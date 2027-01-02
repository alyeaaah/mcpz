"""Independent decisions, immutable canonical plans and single-use dispatch."""
import hashlib
import hmac
import json
import re
import time
import uuid

from ssh_mcp_bridge.models.operations import TARGET_OPERATIONS
from ssh_mcp_bridge.storage.redaction import redact_data
from ssh_mcp_bridge.models.policy import CATALOG, PolicyDenied
from ssh_mcp_bridge.storage.identity import current_subject
from ssh_mcp_bridge.storage.state import actor_reference


def canonical(data: dict) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def digest(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def target_binding(config, host: str) -> str:
    enrolled = config.get_host(host)
    if enrolled is None:
        raise PolicyDenied("Plan unavailable")
    # Persist a digest, not address, username, or private key path.
    return digest(canonical({"alias": enrolled.name, "destination": enrolled.host,
                             "port": enrolled.port, "user": enrolled.username,
                             "key_path": enrolled.private_key_path, "pin": enrolled.host_key_fingerprint,
                             "privileged_operations": enrolled.privileged_operations}))


def _requester(config, actor_hash: str, host: str, operation: str) -> str:
    candidates = {g.subject for g in config.grants if g.host == host and operation in g.operations
                  and hmac.compare_digest(actor_reference(g.subject), actor_hash)}
    if len(candidates) != 1:
        raise PolicyDenied("Requester grant unavailable")
    return candidates.pop()


def read_verified_plan(conn, policy, plan_id: str, *, check_expiry=True):
    row = conn.execute("SELECT * FROM plans WHERE id=?", (plan_id,)).fetchone()
    if row is None:
        raise PolicyDenied("Plan unavailable")
    try:
        payload = json.loads(row["canonical_payload"])
        if canonical(payload) != row["canonical_payload"] or not hmac.compare_digest(digest(row["canonical_payload"]), row["digest"]):
            raise ValueError
        for field in ("id", "actor", "host", "operation", "risk", "expires_at", "created_at"):
            if payload[field] != row[field]:
                raise ValueError
        if payload["version"] != 1 or payload["risk"] != CATALOG[payload["operation"]].risk:
            raise ValueError
        if check_expiry and payload["expires_at"] <= int(time.time()):
            raise ValueError
        if payload["preconditions"]["inventory_binding"] != target_binding(policy.config, payload["host"]):
            raise ValueError
        subject = _requester(policy.config, payload["actor"], payload["host"], payload["operation"])
        validated = policy.authorize_plan(subject, payload["host"], payload["operation"], payload["args"])
        if validated.model_dump() != payload["args"]:
            raise ValueError
    except (ValueError, TypeError, KeyError, PolicyDenied):
        raise PolicyDenied("Plan invalid, stale or expired") from None
    return row, payload, subject


def validate_consumed_job(conn, manager, job_id: str, subject: str, host: str, operation: str, args: dict):
    job = conn.execute("SELECT * FROM jobs WHERE id=? AND state='running'", (job_id,)).fetchone()
    if job is None or job["plan_id"] is None:
        raise PolicyDenied("Independent approval required")
    row, payload, requester = read_verified_plan(conn, manager.policy, job["plan_id"])
    approval = conn.execute("SELECT * FROM approvals WHERE plan_id=? AND state='consumed'", (row["id"],)).fetchone()
    if (approval is None or approval["digest"] != row["digest"] or approval["approver"] == row["actor"]
            or requester != subject or job["actor"] != row["actor"]
            or job["host"] != host or row["host"] != host or job["operation"] != operation
            or row["operation"] != operation or payload["args"] != args
            or job["args_json"] != canonical(args)):
        raise PolicyDenied("Independent approval required")
    approver = _requester(manager.config, approval["approver"], host, operation)
    if not manager.policy.can_approve(approver, host, operation):
        raise PolicyDenied("Approval grant revoked")
    manager.policy.authorize_write(subject, host, operation, args)
    return payload


class ApprovalService:
    def __init__(self, manager, state, jobs):
        self.manager, self.state, self.jobs = manager, state, jobs

    def preview(self, host: str, operation: str, args: dict):
        subject = current_subject.get()
        validated = self.manager.policy.authorize_plan(subject, host, operation, args)
        if subject is None:
            raise PolicyDenied("Verified identity required")
        # Approval records must bind the exact arguments, so reject recognizable
        # credential material rather than redact and accidentally alter semantics.
        if redact_data(validated.model_dump()) != validated.model_dump():
            raise PolicyDenied("Credentials are not allowed in approval arguments")
        now = int(time.time())
        impact = None
        if operation in TARGET_OPERATIONS:
            target_state, impact = self.manager.preview_target_operation(host, operation, validated.model_dump())
        else:
            target_state = self.manager.preview_write_precondition(host, operation, validated.model_dump())
        if target_state is not None and (not isinstance(target_state, str) or not re.fullmatch(r"[a-f0-9]{64}", target_state)):
            raise PolicyDenied("Invalid target precondition")
        payload = {
            "version": 1, "id": str(uuid.uuid4()), "actor": actor_reference(subject),
            "host": host, "operation": operation, "args": validated.model_dump(),
            "risk": CATALOG[operation].risk, "created_at": now, "expires_at": now + 300,
            "preconditions": {"inventory_binding": target_binding(self.manager.config, host),
                              "target_state": target_state},
        }
        if impact is not None:
            # Computed by the target and covered by the target_state digest.
            payload["preview"] = impact
        encoded = canonical(payload)
        checksum = digest(encoded)
        with self.state.transaction() as conn:
            conn.execute("INSERT INTO plans VALUES (?,?,?,?,?,?,?,?,?)",
                         (payload["id"], payload["actor"], host, operation, encoded, checksum,
                          payload["risk"], payload["expires_at"], now))
        return {"plan": payload, "digest": checksum, "state": "pending"}

    def inspect(self, plan_id: str, operator: str):
        with self.state.transaction() as conn:
            row, payload, _ = read_verified_plan(conn, self.manager.policy, plan_id)
            if (not self.manager.policy.can_approve(operator, row["host"], row["operation"])
                    or actor_reference(operator) == row["actor"]):
                raise PolicyDenied("Plan unavailable")
            approval = conn.execute("SELECT state FROM approvals WHERE plan_id=?", (plan_id,)).fetchone()
            return {"plan": payload, "digest": row["digest"], "state": approval["state"] if approval else "pending"}

    def decide(self, plan_id: str, operator: str, expected_digest: str, decision: str):
        if decision not in {"approve", "reject"} or not re.fullmatch(r"[a-f0-9]{64}", expected_digest):
            raise PolicyDenied("Invalid decision")
        now = int(time.time())
        operator_ref = actor_reference(operator)
        with self.jobs.lock:
            if self.jobs.closed:
                raise PolicyDenied("Job runner unavailable")
            with self.state.transaction() as conn:
                row, payload, requester = read_verified_plan(conn, self.manager.policy, plan_id)
                host, op = row["host"], row["operation"]
                if (not self.manager.policy.can_approve(operator, host, op)
                        or operator_ref == row["actor"] or not hmac.compare_digest(expected_digest, row["digest"])):
                    raise PolicyDenied("Plan unavailable")
                if conn.execute("SELECT 1 FROM approvals WHERE plan_id=?", (plan_id,)).fetchone():
                    raise PolicyDenied("Plan already decided")
                approval_id = str(uuid.uuid4())
                if decision == "reject":
                    conn.execute("INSERT INTO approvals VALUES (?,?,?,?,?,?,?)",
                                 (approval_id, plan_id, operator_ref, row["digest"], "rejected", now, None))
                    job_id = None
                else:
                    self.manager.policy.authorize_write(requester, host, op, payload["args"])
                    if payload["preconditions"]["target_state"] is None:
                        raise PolicyDenied("Target precondition unavailable")
                    count = conn.execute("SELECT count(*) FROM jobs WHERE state IN ('queued','running')").fetchone()[0]
                    host_count = conn.execute("SELECT count(*) FROM jobs WHERE host=? AND state IN ('queued','running')", (host,)).fetchone()[0]
                    if count >= 3 or host_count >= 1:
                        raise PolicyDenied("Job capacity reached")
                    job_id = str(uuid.uuid4())
                    conn.execute("INSERT INTO approvals VALUES (?,?,?,?,?,?,?)",
                                 (approval_id, plan_id, operator_ref, row["digest"], "consumed", now, now))
                    conn.execute("""INSERT INTO jobs
                        (id,plan_id,actor,host,operation,idempotency_key,state,created_at,updated_at,args_json)
                        VALUES (?,?,?,?,?,?,'queued',?,?,?)""",
                                 (job_id, plan_id, row["actor"], host, op, plan_id, now, now, canonical(payload["args"])))
                # Audit and consumption/queue are one transaction, not separate calls.
                conn.execute("INSERT INTO audit_events VALUES (?,?,?,?,?,?,?,?,?)",
                             (str(uuid.uuid4()), operator_ref, host, "approval", "allowed",
                              plan_id, job_id, approval_id, now))
            if job_id is not None:
                self.jobs.dispatch_approved(job_id, requester, host, op, payload["args"])
        return {"plan_id": plan_id, "state": "consumed" if job_id else "rejected", "job_id": job_id}
