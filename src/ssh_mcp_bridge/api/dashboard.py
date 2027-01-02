"""Server-rendered operator dashboard: login, exact plan review, jobs and audit.

No JavaScript, no model access and no second authorization path. Every decision
goes through ApprovalService with the verified human subject. The browser only
holds an opaque session cookie; tokens are discarded after verification.
"""
import base64
import hashlib
import json
import logging
import os
import secrets
import stat
import threading
import time
import unicodedata
import uuid
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from urllib.parse import parse_qsl, urlencode

import httpx
from fastapi import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from ssh_mcp_bridge.api.identity import require_https_url
from ssh_mcp_bridge.api.rate_limiter import SlidingWindowRateLimiter
from ssh_mcp_bridge.models.policy import PolicyDenied
from ssh_mcp_bridge.storage.state import actor_reference

logger = logging.getLogger(__name__)

SESSION, LOGIN = "__Host-mcpz-session", "__Host-mcpz-login"
IDLE_SECONDS, LOGIN_SECONDS, PAGE = 15 * 60, 5 * 60, 25
JOB_STATES = ("queued", "running", "succeeded", "failed", "cancelled", "outcome_unknown")
OUTCOMES = ("attempt", "allowed", "denied", "failed")
HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Cross-Origin-Opener-Policy": "same-origin",
    # no-referrer would make browsers send "Origin: null" on the decision form.
    "Referrer-Policy": "same-origin",
}
STYLE = """
:root{color-scheme:light dark;--line:light-dark(#c9ced6,#3b424d);--soft:light-dark(#f3f5f8,#1c2129);--link:light-dark(#0b57a4,#8ab8f5)}
*{box-sizing:border-box}body{font:16px/1.5 system-ui,sans-serif;margin:0;background:light-dark(#fff,#12161c);color:light-dark(#1a1f27,#e6e9ee)}
a{color:var(--link)}header,main{max-width:72rem;margin:0 auto;padding:1rem}
header{display:flex;flex-wrap:wrap;gap:.5rem 1.25rem;align-items:center;border-bottom:1px solid var(--line)}
header strong{margin-right:auto}nav{display:flex;flex-wrap:wrap;gap:.25rem 1rem}nav a[aria-current]{font-weight:700;text-decoration:none}
h1{font-size:1.5rem;line-height:1.25}h2{font-size:1.15rem;margin-top:2rem}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:.5rem .75rem .5rem 0;border-bottom:1px solid var(--line)}
pre{background:var(--soft);padding:.75rem;overflow:auto;max-height:32rem;white-space:pre-wrap;overflow-wrap:anywhere;font-size:.875rem}
code{overflow-wrap:anywhere}dl{display:grid;grid-template-columns:minmax(8rem,max-content) 1fr;gap:.25rem 1rem}dt{font-weight:600}dd{margin:0;overflow-wrap:anywhere}
button,select,input[type=submit]{font:inherit;min-height:2.75rem;padding:.25rem 1rem}form.inline{display:flex;flex-wrap:wrap;gap:.75rem;align-items:end}
.notice{border:1px solid var(--line);border-left-width:.4rem;padding:.75rem 1rem;margin:1rem 0}.notice.warn{border-left-color:light-dark(#a33a00,#ffab73)}
.skip{position:absolute;left:-999px}.skip:focus{left:1rem}:focus-visible{outline:3px solid var(--link);outline-offset:2px}
""".strip()


def visible(value) -> str:
    """Escape HTML and reveal characters that could disguise what is being approved."""
    shown = []
    for char in str(value):
        hidden = char not in "\n\t" and unicodedata.category(char) in {"Cc", "Cf", "Cs", "Co", "Zl", "Zp"}
        shown.append(f"\\u{{{ord(char):x}}}" if hidden else char)
    return escape("".join(shown))


def when(timestamp) -> str:
    if timestamp is None:
        return "—"
    moment = datetime.fromtimestamp(timestamp, timezone.utc)
    return f'<time datetime="{moment.isoformat()}">{moment:%Y-%m-%d %H:%M:%S} UTC</time>'


def table(caption: str, headings: list[str], rows: list[list[str]]) -> str:
    if not rows:
        return f"<p>No {escape(caption.lower())}.</p>"
    head = "".join(f'<th scope="col">{escape(h)}</th>' for h in headings)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return (f'<div class="scroll" role="region" tabindex="0" aria-label="{escape(caption)}"><table>'
            f"<thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>")


def block(value) -> str:
    """Readable text for diffs and lists, exact JSON for everything else."""
    if isinstance(value, str) and "\n" in value:
        return f'<pre tabindex="0">{visible(value)}</pre>'
    if isinstance(value, (dict, list)) and value:
        return f'<pre tabindex="0">{visible(json.dumps(value, indent=2, ensure_ascii=False))}</pre>'
    return visible({None: "none", True: "yes", False: "no"}.get(value, value) if isinstance(value, (bool, type(None))) else value or "none")


def details(values: dict) -> str:
    return "<dl>" + "".join(f"<dt>{visible(k.replace('_', ' '))}</dt><dd>{block(v)}</dd>" for k, v in values.items()) + "</dl>"


class Sessions:
    """In-memory and bounded; a restart signs everyone out."""

    def __init__(self, lifetime: int, clock=time.time):
        self.lifetime, self.clock, self.lock = lifetime, clock, threading.Lock()
        self.sessions: dict[str, dict] = {}
        self.logins: dict[str, dict] = {}

    @staticmethod
    def _key(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def begin(self) -> tuple[str, dict]:
        token, entry = secrets.token_urlsafe(32), {"state": secrets.token_urlsafe(32), "verifier": secrets.token_urlsafe(64),
                                                   "expires": self.clock() + LOGIN_SECONDS}
        with self.lock:
            self.logins = {k: v for k, v in self.logins.items() if v["expires"] > self.clock()}
            while len(self.logins) >= 200:
                self.logins.pop(next(iter(self.logins)))
            self.logins[self._key(token)] = entry
        return token, entry

    def finish(self, token: str, state: str) -> str | None:
        """Single use: returns the PKCE verifier when this browser started the login."""
        with self.lock:
            entry = self.logins.pop(self._key(token), None)
        if entry is None or entry["expires"] <= self.clock() or not secrets.compare_digest(entry["state"].encode(), state.encode()):
            return None
        return entry["verifier"]

    def create(self, subject: str, token_expiry: float) -> str:
        token, now = secrets.token_urlsafe(32), self.clock()
        with self.lock:
            self.sessions = {k: v for k, v in self.sessions.items() if v["expires"] > now and v["used"] + IDLE_SECONDS > now}
            own = [k for k, v in self.sessions.items() if v["subject"] == subject]
            for stale in own[:-4] if len(own) >= 5 else []:
                self.sessions.pop(stale)
            while len(self.sessions) >= 100:
                self.sessions.pop(next(iter(self.sessions)))
            self.sessions[self._key(token)] = {"subject": subject, "used": now, "expires": min(now + self.lifetime, token_expiry)}
        return token

    def get(self, token: str | None) -> str | None:
        if not token or len(token) > 128:
            return None
        key, now = self._key(token), self.clock()
        with self.lock:
            entry = self.sessions.get(key)
            if entry is None or entry["expires"] <= now or entry["used"] + IDLE_SECONDS <= now:
                self.sessions.pop(key, None)
                return None
            entry["used"] = now
            return entry["subject"]

    def end(self, token: str | None) -> None:
        if token:
            with self.lock:
                self.sessions.pop(self._key(token), None)


def read_secret(path: str | None) -> str | None:
    if path is None:
        return None
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.geteuid():
            raise ValueError("Dashboard client secret file must be private and owned by MCPZ")
        return handle.read(4096).decode("utf-8").strip()


async def exchange_code(settings, redirect_uri: str, code: str, verifier: str) -> str:
    """Trade the one-time code for an access token; responses are never logged."""
    form = {"grant_type": "authorization_code", "client_id": settings.client_id, "code": code,
            "redirect_uri": redirect_uri, "code_verifier": verifier}
    secret = read_secret(settings.client_secret_path)
    if secret:
        form["client_secret"] = secret
    async with httpx.AsyncClient(timeout=10, follow_redirects=False, trust_env=False) as client:
        response = await client.post(settings.token_endpoint, data=form, headers={"Accept": "application/json"})
    if response.status_code != 200 or len(response.content) > 64 * 1024:
        raise ValueError("token exchange failed")
    token = response.json().get("access_token")
    if not isinstance(token, str):
        raise ValueError("token exchange failed")
    return token


class Dashboard:
    def __init__(self, service, gate, settings, rate_limit: int):
        self.service, self.gate, self.settings = service, gate, settings
        self.policy, self.config = service.session_manager.policy, service.session_manager.config
        self.origin = self.config.security.approval_origin
        self.redirect_uri = self.origin + "/dashboard/callback"
        self.sessions = Sessions(settings.session_minutes * 60)
        self.requests, self.logins = SlidingWindowRateLimiter(rate_limit), SlidingWindowRateLimiter(20)
        for name in ("authorization_endpoint", "token_endpoint"):
            require_https_url(getattr(settings, name), "dashboard " + name)
        read_secret(settings.client_secret_path)

    # --- helpers -------------------------------------------------------------------

    def scope(self, subject: str) -> list[tuple[str, str]]:
        """Every host/operation pair this person may approve."""
        return [(grant.host, operation) for grant in self.config.grants if grant.subject == subject and grant.role == "approver"
                for operation in grant.operations if self.policy.can_approve(subject, grant.host, operation)]

    def hosts(self, subject: str) -> list[str]:
        return sorted({host for host, _ in self.scope(subject)})

    def person(self, reference: str, viewer: str) -> str:
        """Configured identity behind an audit reference, or the short reference."""
        if reference == actor_reference(viewer):
            return "you"
        known = next((g.subject for g in self.config.grants if actor_reference(g.subject) == reference), None)
        return visible(known or "unknown " + reference[:12])

    def page(self, title: str, body: str, subject: str | None = None, status: int = 200, current: str = "") -> HTMLResponse:
        nav = ""
        if subject:
            links = (("/dashboard", "Overview"), ("/dashboard/plans", "Plans"), ("/dashboard/jobs", "Jobs"),
                     ("/dashboard/audit", "Audit"), ("/dashboard/keys", "Keys"))
            nav = "<nav aria-label='Main'>" + "".join(
                f'<a href="{href}"{" aria-current=" + chr(34) + "page" + chr(34) if href == current else ""}>{label}</a>'
                for href, label in links) + "</nav>"
            nav += (f'<form method="post" action="/dashboard/logout"><input type="hidden" name="csrf" '
                    f'value="{self.gate.csrf.issue(subject, "logout", "")}"><button>Sign out</button></form>')
        return HTMLResponse(
            f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{escape(title)} · MCPZ</title><link rel="stylesheet" href="/dashboard/style.css"></head><body>'
            f'<a class="skip" href="#main">Skip to content</a><header><strong>MCPZ</strong>{nav}</header>'
            f'<main id="main"><h1>{escape(title)}</h1>{body}</main></body></html>', status_code=status, headers=HEADERS)

    def problem(self, title: str, message: str, status: int, subject: str | None = None) -> HTMLResponse:
        link = '<p><a href="/dashboard/plans">Back to plans</a></p>' if subject else '<p><a href="/dashboard/login">Sign in</a></p>'
        return self.page(title, f"<p>{escape(message)}</p>{link}", subject, status)

    @staticmethod
    def redirect(location: str) -> RedirectResponse:
        return RedirectResponse(location, status_code=303, headers=HEADERS)

    @staticmethod
    def choice(request: Request, name: str, allowed) -> str:
        value = request.query_params.get(name, "")
        return value if value in allowed else ""

    def listing(self, request: Request, query: str, values: list, filters: dict[str, str]):
        """One page of rows plus previous/next links that keep the filters."""
        raw = request.query_params.get("page", "1")
        number = min(max(int(raw), 1), 10000) if raw.isascii() and raw.isdigit() and len(raw) < 6 else 1
        with self.service.state.transaction() as conn:
            rows = [dict(r) for r in conn.execute(query + " LIMIT ? OFFSET ?", (*values, PAGE + 1, (number - 1) * PAGE))]
        links = []
        for target, label, shown in ((number - 1, "Previous page", number > 1), (number + 1, "Next page", len(rows) > PAGE)):
            if shown:
                query_string = urlencode({**{k: v for k, v in filters.items() if v}, "page": target})
                links.append(f'<a href="{escape(request.url.path)}?{escape(query_string)}">{label}</a>')
        pager = f"<nav aria-label='Pages'><span>Page {number}</span>{''.join(links)}</nav>" if links else ""
        return rows[:PAGE], pager

    @staticmethod
    def filter_form(fields: dict[str, tuple[str, tuple]]) -> str:
        parts = []
        for name, (selected, options) in fields.items():
            choices = "".join(f'<option value="{visible(o)}"{" selected" if o == selected else ""}>{visible(o) or "All"}</option>'
                              for o in ("", *options))
            parts.append(f'<label>{name.title()}<br><select name="{name}">{choices}</select></label>')
        return f'<form class="inline" method="get">{"".join(parts)}<button>Filter</button></form>'

    def writes_notice(self) -> str:
        stopped = os.path.lexists(Path(self.config.security.state_path).expanduser().parent / "STOP_WRITES")
        if self.config.security.writes_enabled and not stopped:
            return ""
        reason = "the emergency stop is active" if stopped else "writes are disabled in the configuration"
        return f'<p class="notice warn">Approved changes cannot run: {reason}. You can still reject plans.</p>'

    # --- pages ---------------------------------------------------------------------

    def pending(self, subject: str) -> list[dict]:
        """Undecided plans this person may decide, newest first; each one re-verified."""
        allowed, now = set(self.scope(subject)), int(time.time())
        with self.service.state.transaction() as conn:
            rows = conn.execute("""SELECT id,host,operation FROM plans WHERE expires_at>? AND actor<>?
                AND id NOT IN (SELECT plan_id FROM approvals) ORDER BY created_at DESC LIMIT 500""",
                                (now, actor_reference(subject))).fetchall()
        found = []
        for row in rows:
            if (row["host"], row["operation"]) in allowed:
                try:
                    found.append(self.service.approvals.inspect(row["id"], subject)["plan"])
                except PolicyDenied:
                    continue  # Stale or altered plans cannot be decided.
        return found

    def overview(self, request, subject):
        rows = []
        with self.service.state.transaction() as conn:
            for name in self.hosts(subject):
                host = self.config.get_host(name)
                last = conn.execute("SELECT * FROM jobs WHERE host=? ORDER BY updated_at DESC LIMIT 1", (name,)).fetchone()
                health = conn.execute("""SELECT state,updated_at FROM jobs WHERE host=? AND operation='host.health'
                    ORDER BY updated_at DESC LIMIT 1""", (name,)).fetchone()
                rows.append([f"<strong>{visible(name)}</strong><br>{visible(host.description)}",
                             "enabled" if host.privileged_operations else "read-only",
                             f"{visible(health['state'])}<br>{when(health['updated_at'])}" if health else "never checked",
                             f"{visible(last['operation'])}: {visible(last['state'])}<br>{when(last['updated_at'])}" if last else "none"])
        count = len(self.pending(subject))
        body = (self.writes_notice() + f'<p><a href="/dashboard/plans">{count} plan{"" if count == 1 else "s"} waiting for you</a></p>'
                "<h2>Servers</h2>" + table("Servers", ["Server", "Changes", "Last health check", "Last job"], rows))
        return self.page("Overview", body, subject, current="/dashboard")

    def plans(self, request, subject):
        rows = [[f'<a href="/dashboard/plans/{p["id"]}">{visible(p["operation"])}</a>', visible(p["host"]), visible(p["risk"]),
                 self.person(p["actor"], subject), when(p["expires_at"])] for p in self.pending(subject)]
        body = ("<p>Plans expire five minutes after they are made. Your own plans are not listed: someone else must approve them.</p>"
                + self.writes_notice() + table("Plans waiting", ["Operation", "Server", "Risk", "Requested by", "Expires"], rows[:100]))
        return self.page("Plans", body, subject, current="/dashboard/plans")

    def plan(self, request, subject):
        plan_id = request.path_params["plan_id"]
        try:
            found = self.service.approvals.inspect(plan_id, subject)
        except PolicyDenied:
            self.service.state.audit(subject, None, "approval", "denied", str(uuid.uuid4()))
            return self.problem("Plan unavailable", "It expired, changed, or is not yours to decide.", 403, subject)
        plan, checksum = found["plan"], found["digest"]
        summary = {"server": plan["host"], "operation": plan["operation"], "risk": plan["risk"]}
        body = (self.writes_notice() + details(summary)[:-5]
                + f"<dt>requested by</dt><dd>{self.person(plan['actor'], subject)}</dd><dt>expires</dt><dd>{when(plan['expires_at'])}</dd></dl>"
                + "<h2>Request</h2>" + details(plan["args"])
                + ("<h2>What will change</h2><p>Calculated by the server itself. Names, diffs and commit text come from that system; "
                   "treat them as untrusted.</p>" + details(plan["preview"]) if "preview" in plan else "")
                + f"<details><summary>Exact approved record</summary>{block(plan)}</details>")
        if found["state"] != "pending":
            return self.page("Plan already decided", f'<p class="notice">Decision: {visible(found["state"])}.</p>' + body, subject)
        confirm = ('<p><label><input type="checkbox" name="reviewed" value="yes"> I reviewed this high-risk change '
                   "(needed to approve)</label></p>") if plan["risk"] == "high" else ""
        body += (f'<h2>Decision</h2><p>Your decision covers only the record with this digest:<br><code>{checksum}</code></p>'
                 f'<form method="post" action="/dashboard/plans/{plan["id"]}/decision">'
                 f'<input type="hidden" name="csrf" value="{self.gate.csrf.issue(subject, plan["id"], checksum)}">'
                 f'<input type="hidden" name="digest" value="{checksum}">{confirm}<p class="inline">'
                 '<button name="decision" value="approve">Approve and run</button> '
                 '<button name="decision" value="reject">Reject</button></p></form>')
        return self.page(f"Review {plan['operation']}", body, subject)

    async def decide(self, request, subject):
        plan_id, form = request.path_params["plan_id"], await self.form(request)
        try:
            if form is None or not self.gate.csrf.verify(form.get("csrf"), subject, plan_id, form.get("digest", "")):
                raise PolicyDenied("Operator origin/CSRF rejected")
            if form.get("decision") == "approve":
                plan = self.service.approvals.inspect(plan_id, subject)["plan"]
                if plan["risk"] == "high" and form.get("reviewed") != "yes":
                    return self.problem("Nothing was approved", "Tick the review box to approve a high-risk change.", 400, subject)
            result = self.service.approvals.decide(plan_id, subject, form["digest"], form.get("decision", ""))
        except PolicyDenied:
            self.service.state.audit(subject, None, "approval", "denied", str(uuid.uuid4()))
            return self.problem("Decision not accepted", "Nothing changed. The plan or this page may have expired, writes may be "
                                "stopped, or another job is still running. Open the plan again.", 403, subject)
        return self.redirect(f"/dashboard/jobs/{result['job_id']}" if result["job_id"] else "/dashboard/plans")

    def jobs(self, request, subject):
        hosts = self.hosts(subject)
        state, host = self.choice(request, "state", JOB_STATES), self.choice(request, "server", hosts)
        chosen = [host] if host else hosts
        query = f"SELECT * FROM jobs WHERE host IN ({','.join('?' * len(chosen))})" + (" AND state=?" if state else "")
        rows, pager = self.listing(request, query + " ORDER BY created_at DESC,id", [*chosen, *([state] if state else [])],
                                   {"state": state, "server": host})
        cells = [[f'<a href="/dashboard/jobs/{r["id"]}">{visible(r["operation"])}</a>', visible(r["host"]), visible(r["state"]),
                  self.person(r["actor"], subject), when(r["created_at"]), when(r["updated_at"])] for r in rows]
        return self.page("Jobs", self.filter_form({"state": (state, JOB_STATES), "server": (host, tuple(hosts))})
                         + table("Jobs", ["Operation", "Server", "State", "Requested by", "Created", "Updated"], cells) + pager,
                         subject, current="/dashboard/jobs")

    def job(self, request, subject):
        with self.service.state.transaction() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE id=?", (request.path_params["job_id"],)).fetchone()
            decision = conn.execute("SELECT approver,decided_at FROM approvals WHERE plan_id=?", (row["plan_id"],)).fetchone() if row else None
        if row is None or row["host"] not in self.hosts(subject):
            return self.problem("Job unavailable", "It does not exist or belongs to a server you do not oversee.", 404, subject)
        notes = {"queued": "Waiting to start. Reload this page for the latest state.", "running": "Still running. Reload this page for the latest state.",
                 "outcome_unknown": "The change may be partly applied. Check the server before planning anything else."}
        body = f'<p class="notice{" warn" if row["state"] == "outcome_unknown" else ""}" role="status">State: <strong>{visible(row["state"])}</strong>. ' \
               f'{notes.get(row["state"], "")}</p>'
        body += details({"server": row["host"], "operation": row["operation"]})[:-5]
        body += f"<dt>requested by</dt><dd>{self.person(row['actor'], subject)}</dd>"
        if decision:
            body += f"<dt>approved by</dt><dd>{self.person(decision['approver'], subject)}, {when(decision['decided_at'])}</dd>"
        body += f"<dt>created</dt><dd>{when(row['created_at'])}</dd><dt>updated</dt><dd>{when(row['updated_at'])}</dd></dl>"
        body += "<h2>Request</h2>" + details(json.loads(row["args_json"]))
        if row["result_json"]:
            body += "<h2>Result</h2><p>Reported by the server, with secrets removed.</p>" + details(json.loads(row["result_json"]))
        return self.page("Job", body, subject)

    def audit(self, request, subject):
        hosts = self.hosts(subject)
        host, outcome = self.choice(request, "server", hosts), self.choice(request, "outcome", OUTCOMES)
        query, values = "SELECT * FROM audit_events WHERE ", [host] if host else [*hosts, actor_reference(subject)]
        query += "host=?" if host else f"(host IN ({','.join('?' * len(hosts))}) OR (host IS NULL AND actor=?))"
        if outcome:
            query, values = query + " AND outcome=?", [*values, outcome]
        rows, pager = self.listing(request, query + " ORDER BY created_at DESC,id", values, {"server": host, "outcome": outcome})
        cells = [[when(r["created_at"]), self.person(r["actor"], subject), visible(r["host"] or "—"), visible(r["action"]),
                  visible(r["outcome"]), f'<a href="/dashboard/jobs/{r["job_id"]}">job</a>' if r["job_id"] else "—"] for r in rows]
        return self.page("Audit", self.filter_form({"server": (host, tuple(hosts)), "outcome": (outcome, OUTCOMES)})
                         + table("Audit events", ["Time", "Who", "Server", "Action", "Outcome", "Job"], cells) + pager,
                         subject, current="/dashboard/audit")

    def keys(self, request, subject):
        hosts = self.hosts(subject)
        with self.service.state.transaction() as conn:
            rows = conn.execute(f"""SELECT scope,state,fingerprint,public_key,created_at,verified_at FROM key_metadata
                WHERE purpose='ssh' AND scope IN ({','.join('?' * len(hosts))}) ORDER BY created_at DESC LIMIT 200""", hosts).fetchall()
        cells = [[visible(r["scope"]), visible(r["state"]), f"<code>{visible(r['fingerprint'])}</code>",
                  f"<details><summary>Show</summary><code>{visible(r['public_key'])}</code></details>",
                  when(r["created_at"]), when(r["verified_at"])] for r in rows]
        return self.page("Keys", "<p>Public information only. Private keys are never shown.</p>" + table(
            "SSH keys", ["Server", "State", "Fingerprint", "Public key", "Created", "Verified"], cells), subject, current="/dashboard/keys")

    # --- login ---------------------------------------------------------------------

    async def form(self, request: Request) -> dict | None:
        """Small urlencoded body from our own origin, or None."""
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > 4096:
                return None
        if request.headers.get("origin") != self.origin:
            return None
        try:
            pairs = parse_qsl(body.decode("ascii"), keep_blank_values=True, strict_parsing=True, max_num_fields=8)
        except (UnicodeDecodeError, ValueError):
            return None
        return dict(pairs) if len(dict(pairs)) == len(pairs) else None

    async def login(self, request: Request) -> Response:
        if not self.logins.allow(request.client.host if request.client else "unknown"):
            return self.problem("Too many sign-in attempts", "Wait a minute and try again.", 429)
        token, entry = self.sessions.begin()
        challenge = base64.urlsafe_b64encode(hashlib.sha256(entry["verifier"].encode()).digest()).rstrip(b"=").decode()
        query = {"response_type": "code", "client_id": self.settings.client_id, "redirect_uri": self.redirect_uri,
                 "scope": "openid mcpz:approve", "state": entry["state"], "code_challenge": challenge, "code_challenge_method": "S256"}
        if self.settings.audience_parameter != "none":
            query[self.settings.audience_parameter] = self.config.security.approval_audience
        separator = "&" if "?" in self.settings.authorization_endpoint else "?"
        response = self.redirect(self.settings.authorization_endpoint + separator + urlencode(query))
        response.set_cookie(LOGIN, token, max_age=LOGIN_SECONDS, secure=True, httponly=True, samesite="lax", path="/")
        return response

    async def callback(self, request: Request) -> Response:
        code, state = request.query_params.get("code", ""), request.query_params.get("state", "")
        verifier = self.sessions.finish(request.cookies.get(LOGIN, ""), state[:256])
        if verifier is None or not 0 < len(code) <= 4096:
            return self.problem("Sign-in failed", "This sign-in was not started here, or it expired.", 400)
        try:
            subject, expiry = await self.gate.verify(await exchange_code(self.settings, self.redirect_uri, code, verifier))
        except Exception as error:
            logger.warning("Dashboard sign-in rejected (%s)", type(error).__name__)
            return self.problem("Sign-in failed", "Your identity provider did not confirm approval access.", 403)
        if not self.scope(subject):
            self.service.state.audit(subject, None, "approval", "denied", str(uuid.uuid4()))
            return self.problem("No access", "This account is not an approver for any server.", 403)
        self.service.state.audit(subject, None, "approval", "attempt", str(uuid.uuid4()))
        response = self.redirect("/dashboard")
        response.delete_cookie(LOGIN, path="/", secure=True, httponly=True, samesite="lax")
        response.set_cookie(SESSION, self.sessions.create(subject, expiry), secure=True, httponly=True, samesite="lax", path="/")
        return response

    async def logout(self, request: Request, subject: str) -> Response:
        form = await self.form(request)
        if form is None or not self.gate.csrf.verify(form.get("csrf"), subject, "logout", ""):
            return self.problem("Not signed out", "This page expired. Reload it and try again.", 403, subject)
        self.sessions.end(request.cookies.get(SESSION))
        response = self.page("Signed out", '<p><a href="/dashboard/login">Sign in again</a></p>')
        response.delete_cookie(SESSION, path="/", secure=True, httponly=True, samesite="lax")
        return response

    def guarded(self, handler):
        """Require https, a live session, a current approver grant and rate budget."""
        async def endpoint(request: Request) -> Response:
            subject = self.sessions.get(request.cookies.get(SESSION))
            if request.url.scheme != "https" or subject is None:
                if request.method == "GET" and request.url.path == "/dashboard":
                    return self.page("Sign in", '<p>Review and approve changes to your servers.</p><p><a href="/dashboard/login">Sign in</a></p>')
                return self.problem("Sign in required", "Your session ended or has not started.", 401)
            if not self.scope(subject):
                self.sessions.end(request.cookies.get(SESSION))
                return self.problem("No access", "This account is not an approver for any server.", 403)
            if not self.requests.allow(subject):
                return self.problem("Too many requests", "Wait a minute and try again.", 429, subject)
            result = handler(request, subject)
            return await result if hasattr(result, "__await__") else result
        return endpoint


def register_dashboard(app, service, gate, rate_limit: int) -> Dashboard | None:
    settings = service.session_manager.config.security.dashboard
    if settings is None:
        return None
    if gate is None:
        raise ValueError("The dashboard requires approval_audience and approval_origin")
    board = Dashboard(service, gate, settings, rate_limit)

    async def style(_request: Request) -> Response:
        return Response(STYLE, media_type="text/css", headers={**HEADERS, "Cache-Control": "public, max-age=300"})
    routes = [("/dashboard/style.css", style, "GET"), ("/dashboard/login", board.login, "GET"), ("/dashboard/callback", board.callback, "GET"),
              ("/dashboard/logout", board.guarded(board.logout), "POST")]
    routes += [(path, board.guarded(handler), "GET") for path, handler in (
        ("/dashboard", board.overview), ("/dashboard/plans", board.plans), ("/dashboard/plans/{plan_id}", board.plan),
        ("/dashboard/jobs", board.jobs), ("/dashboard/jobs/{job_id}", board.job), ("/dashboard/audit", board.audit),
        ("/dashboard/keys", board.keys))]
    routes.append(("/dashboard/plans/{plan_id}/decision", board.guarded(board.decide), "POST"))
    for path, endpoint, method in routes:
        app.add_route(path, endpoint, methods=[method], include_in_schema=False)
    return board

