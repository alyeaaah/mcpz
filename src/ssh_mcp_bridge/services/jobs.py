"""Persistent bounded job dispatch; interrupted work is never replayed."""
import fcntl
import json
import os
import stat
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.core.ssh_session import ExecutionCancelled, OutcomeUnknown, SshConnectionError
from ssh_mcp_bridge.models.policy import PolicyDenied, TargetDenied
from ssh_mcp_bridge.services.approvals import canonical, validate_consumed_job
from ssh_mcp_bridge.storage.identity import current_subject
from ssh_mcp_bridge.storage.state import StateStore, actor_reference


class JobRunner:
    def __init__(self, manager: SshSessionManager, state: StateStore) -> None:
        self.manager = manager
        self.state = state
        self.lock = threading.RLock()
        self.active: dict[str, threading.Event] = {}
        self.closed = False
        lock_path = state.path.parent / ".worker.lock"
        self.lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(self.lock_fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
                raise ValueError("Insecure worker lock")
            fcntl.flock(self.lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BaseException:
            os.close(self.lock_fd)
            raise ValueError("State volume already has a worker") from None
        self.pool = ThreadPoolExecutor(max_workers=3, thread_name_prefix="mcpz-job")
        # Only one gateway instance may use a state volume. An interrupted
        # running job is uncertain even if it was a read. Never replay.
        try:
            with state.transaction() as conn:
                now = int(time.time())
                conn.execute("UPDATE jobs SET state='outcome_unknown', updated_at=? WHERE state='running'", (now,))
                conn.execute("UPDATE jobs SET state='cancelled', updated_at=? WHERE state='queued'", (now,))
        except BaseException:
            self.pool.shutdown(wait=False)
            os.close(self.lock_fd)
            raise

    def _project(self, row):
        result = {key: row[key] for key in ("id", "host", "operation", "state", "exit_code",
                                             "truncated", "cancel_requested")}
        if row["result_json"] is not None:
            result["result"] = json.loads(row["result_json"])
        return result

    def submit(self, host: str, operation: str, args: dict, idempotency_key: str | None = None):
        subject = current_subject.get()
        validated = self.manager.policy.authorize(subject, host, operation, args)
        if subject is None:
            raise PolicyDenied("Verified identity required")
        try:
            key = str(uuid.UUID(idempotency_key)) if idempotency_key is not None else str(uuid.uuid4())
        except (ValueError, TypeError, AttributeError):
            raise PolicyDenied("Idempotency key must be a UUID") from None
        actor = actor_reference(subject)
        payload = json.dumps(validated.model_dump(), sort_keys=True, separators=(",", ":"))
        job_id = str(uuid.uuid4())
        now = int(time.time())
        with self.lock:
            if self.closed:
                raise PolicyDenied("Job runner unavailable")
            with self.state.transaction() as conn:
                existing = conn.execute("SELECT * FROM jobs WHERE actor=? AND idempotency_key=?",
                                        (actor, key)).fetchone()
                if existing:
                    if (existing["host"], existing["operation"], existing["args_json"]) != (host, operation, payload):
                        raise PolicyDenied("Idempotency key already used for different operation")
                    return self._project(existing)
                active = conn.execute("SELECT count(*) FROM jobs WHERE state IN ('queued','running')").fetchone()[0]
                host_active = conn.execute("SELECT count(*) FROM jobs WHERE host=? AND state IN ('queued','running')",
                                           (host,)).fetchone()[0]
                if active >= 3 or host_active >= 1:
                    raise PolicyDenied("Job capacity reached")
                conn.execute("""INSERT INTO jobs
                    (id,actor,host,operation,idempotency_key,state,created_at,updated_at,args_json)
                    VALUES (?,?,?,?,?,'queued',?,?,?)""", (job_id, actor, host, operation, key, now, now, payload))
                row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
            event = threading.Event()
            self.active[job_id] = event
            self.pool.submit(self._run, job_id, subject, host, operation, validated.model_dump(), event)
            return self._project(row)

    def dispatch_approved(self, job_id, requester, host, operation, args):
        # Only an already-persisted, atomically consumed plan can pass _run.
        event = threading.Event()
        self.active[job_id] = event
        self.pool.submit(self._run, job_id, requester, host, operation, args, event)

    def _run(self, job_id, subject, host, operation, args, event):
        reset = current_subject.set(subject)
        try:
            with self.state.transaction() as conn:
                if not conn.execute("UPDATE jobs SET state='running',updated_at=? WHERE id=? AND state='queued' AND cancel_requested=0",
                                    (int(time.time()), job_id)).rowcount:
                    return
            self.state.audit(subject, host, "job", "attempt", job_id, job_id=job_id)
            code, truncated, summary = None, False, None
            try:
                if event.is_set():
                    outcome = "cancelled"
                else:
                    with self.state.transaction() as conn:
                        row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
                        if (row is None or row["actor"] != actor_reference(subject) or row["host"] != host
                                or row["operation"] != operation or row["args_json"] != canonical(args)):
                            raise PolicyDenied("Job binding mismatch")
                        approved = row["plan_id"] is not None
                        payload = validate_consumed_job(conn, self.manager, job_id, subject, host, operation, args) if approved else None
                    if approved:
                        if payload is None or self.manager.preview_write_precondition(host, operation, args) != payload["preconditions"]["target_state"]:
                            raise PolicyDenied("Target precondition changed")
                        result = self.manager.execute_approved_operation(host, operation, args,
                            preconditions=payload["preconditions"], state=self.state, job_id=job_id, cancel=event)
                    else:
                        result = self.manager.execute_operation(host, operation, args, cancel=event)
                    code, truncated = result["exit_code"], result["truncated"]
                    summary = result.get("summary")
                    outcome = "succeeded" if code == 0 else "failed"
            except TargetDenied as error:
                outcome, summary = "failed", {"status": "denied", "reason": str(error)}
            except (PolicyDenied, SshConnectionError):
                outcome = "failed"
            except ExecutionCancelled:
                outcome = "cancelled"
            except OutcomeUnknown as error:
                outcome, summary = "outcome_unknown", getattr(error, "summary", None)
            except Exception:
                # Conservative: never infer a remote failure if execution may have begun.
                outcome = "outcome_unknown"
            with self.state.transaction() as conn:
                conn.execute("UPDATE jobs SET state=?,exit_code=?,truncated=?,updated_at=?,result_json=? WHERE id=? AND state='running'",
                             (outcome, code, int(truncated), int(time.time()),
                              canonical(summary) if summary is not None else None, job_id))
            self.state.audit(subject, host, "job", "allowed" if outcome == "succeeded" else "failed",
                             job_id, job_id=job_id)
        finally:
            current_subject.reset(reset)
            with self.lock:
                self.active.pop(job_id, None)

    def status(self, job_id: str, *, cancel: bool = False):
        subject = current_subject.get()
        if subject is None:
            raise PolicyDenied("Verified identity required")
        try:
            job_id = str(uuid.UUID(job_id))
        except (ValueError, TypeError, AttributeError):
            raise PolicyDenied("Job unavailable") from None
        with self.lock, self.state.transaction() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE id=? AND actor=?", (job_id, actor_reference(subject))).fetchone()
            if not row or not (self.manager.policy.permits(subject, row["host"], row["operation"]) or self.manager.policy.can_plan(subject, row["host"], row["operation"])):
                raise PolicyDenied("Job unavailable")
            if cancel and row["state"] in {"queued", "running"}:
                conn.execute("UPDATE jobs SET cancel_requested=1,state=CASE WHEN state='queued' THEN 'cancelled' ELSE state END,updated_at=? WHERE id=?",
                             (int(time.time()), job_id))
                event = self.active.get(job_id)
                if event:
                    event.set()
                row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
            result = self._project(row)
        self.state.audit(subject, result["host"], "job", "allowed", str(uuid.uuid4()), job_id=job_id)
        return result

    def stop(self):
        with self.lock:
            if self.closed:
                return
            self.closed = True
            for event in self.active.values():
                event.set()
        self.pool.shutdown(wait=True, cancel_futures=False)
        os.close(self.lock_fd)
