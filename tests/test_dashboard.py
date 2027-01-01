"""Operator dashboard: login, roles, CSRF, exact review and output safety."""
import base64
import hashlib
import json
import re
import time
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from fastmcp.server.auth.providers.jwt import JWTVerifier

from ssh_mcp_bridge.api import dashboard as module
from ssh_mcp_bridge.api.http_server import create_http_server
from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.models.config import Config, DashboardConfig, HostConfig, OAuthConfig, SecurityConfig, ServerConfig
from ssh_mcp_bridge.models.policy import Grant
from ssh_mcp_bridge.services.mcp_service import McpService
from ssh_mcp_bridge.storage.identity import current_subject
from ssh_mcp_bridge.storage.state import StateStore

ORIGIN = "https://ops.example.com"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ARGS = {"service": "demo.service", "action": "restart"}


def token(subject, **change):
    claims = {"sub": subject, "iss": "https://idp.example.com/", "aud": "operator", "scope": "openid mcpz:approve",
              "iat": int(time.time()), "exp": int(time.time()) + 3600, **change}
    return jwt.encode(claims, KEY, algorithm="RS256")


class Site:
    """The real app with a synthetic identity provider and target."""

    def __init__(self, tmp_path, monkeypatch):
        hosts = [HostConfig(name=n, description=f"{n} <b>server</b>", host=f"{n}.invalid", username="mcpz-agent", private_key_path=f"/keys/{n}",
                            host_key_fingerprint="SHA256:" + "A" * 43, privileged_operations=True) for n in ("one", "two")]
        ops = ("services.change", "packages.refresh")
        self.server = ServerConfig(host="0.0.0.0", enable_http=True, auth_mode="oidc", allowed_hosts=["ops.example.com"], rate_limit_per_minute=500,
                                   oauth=OAuthConfig(enabled=True, issuer="https://idp.example.com/", audience="mcp", base_url=ORIGIN,
                                                     jwks_uri="https://idp.example.com/jwks"))
        security = SecurityConfig(writes_enabled=True, state_path=str(tmp_path / "state" / "state.db"), approval_audience="operator", approval_origin=ORIGIN,
                                  dashboard=DashboardConfig("dash", "https://idp.example.com/authorize", "https://idp.example.com/token"))
        self.manager = SshSessionManager(Config(server=self.server, hosts=hosts, security=security, grants=[
            Grant("oidc:requester", "one", "operator", ops), Grant("oidc:requester", "two", "operator", ops),
            Grant("oidc:approver", "one", "approver", ops), Grant("oidc:approver", "two", "operator", ops),
            Grant("oidc:other", "two", "approver", ops)]))
        self.preview = {"diff": "-old\n+new <script>alert(1)</script>\u202eevil", "active": True}
        monkeypatch.setattr(self.manager, "preview_target_operation", lambda *a: ("a" * 64, self.preview))
        monkeypatch.setattr(self.manager, "execute_approved_operation", lambda *a, **k: {
            "exit_code": 0, "truncated": False, "summary": {"status": "succeeded", "detail": {"active": "active"}}})

        async def key(_self, _token):
            return KEY.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
        monkeypatch.setattr(JWTVerifier, "_get_verification_key", key)
        self.issued, self.exchanges = "", []

        async def exchange(settings, redirect_uri, code, verifier):
            self.exchanges.append((redirect_uri, code, verifier))
            return self.issued
        monkeypatch.setattr(module, "exchange_code", exchange)
        self.service = McpService(self.manager, StateStore(tmp_path / "state" / "state.db"))
        self.app = create_http_server(self.service, self.server)

    def browser(self):
        return TestClient(self.app, base_url=ORIGIN, follow_redirects=False)

    def login(self, subject="approver", **claims):
        browser = self.browser()
        query = parse_qs(urlsplit(browser.get("/dashboard/login").headers["location"]).query)
        self.issued = token(subject, **claims)
        self.query, self.result = query, browser.get("/dashboard/callback", params={"code": "c0de", "state": query["state"][0]})
        return browser

    def plan(self, host="one", operation="services.change", args=ARGS, subject="oidc:requester"):
        reset = current_subject.set(subject)
        try:
            return self.service.plan_target(host, operation, args)
        finally:
            current_subject.reset(reset)


@pytest.fixture
def site(tmp_path, monkeypatch):
    built = Site(tmp_path, monkeypatch)
    yield built
    built.service.jobs.stop()


def fields(page):
    return dict(re.findall(r'type="hidden" name="(digest|csrf)" value="([^"]+)"', page[page.index('<main'):]))


def decide(browser, plan_id, form, origin=ORIGIN):
    return browser.post(f"/dashboard/plans/{plan_id}/decision", data=form, headers={"Origin": origin} if origin else {})


def test_login_uses_pkce_and_hardened_cookies(site):
    browser = site.login()
    redirect, code, verifier = site.exchanges[0]
    assert redirect == ORIGIN + "/dashboard/callback" and code == "c0de"
    assert base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode() == site.query["code_challenge"][0]
    assert site.query["audience"] == ["operator"] and site.query["scope"] == ["openid mcpz:approve"]
    cookie = next(c for c in site.result.headers.get_list("set-cookie") if "mcpz-session=" in c)
    assert all(part in cookie for part in ("__Host-", "HttpOnly", "Secure", "SameSite=lax", "Path=/")) and site.issued not in cookie
    page = browser.get("/dashboard")
    assert page.status_code == 200 and "one" in page.text and "two" not in page.text
    assert "default-src 'none'" in page.headers["content-security-policy"] and page.headers["cache-control"] == "no-store"
    assert "<script" not in page.text and "&lt;b&gt;" in page.text


@pytest.mark.parametrize(("subject", "claims"), [
    ("requester", {}), ("nobody", {}), ("approver", {"aud": "mcp"}), ("approver", {"aud": ["operator", "mcp"]}), ("approver", {"scope": "openid"}),
    ("approver", {"exp": 1}), ("approver", {"iss": "https://evil.example.com/"})])
def test_login_rejects_wrong_role_or_token(site, subject, claims):
    browser = site.login(subject, **claims)
    assert site.result.status_code == 403
    assert browser.get("/dashboard/plans").status_code == 401


def test_login_state_is_bound_to_the_browser_and_single_use(site):
    victim, attacker = site.browser(), site.browser()
    state = parse_qs(urlsplit(attacker.get("/dashboard/login").headers["location"]).query)["state"][0]
    victim.get("/dashboard/login")
    site.issued = token("approver")
    assert victim.get("/dashboard/callback", params={"code": "x", "state": state}).status_code == 400
    assert site.exchanges == []
    assert attacker.get("/dashboard/callback", params={"code": "x", "state": state}).status_code == 303
    assert attacker.get("/dashboard/callback", params={"code": "x", "state": state}).status_code == 400


def test_exact_displayed_plan_is_approved_once(site):
    made, browser = site.plan(), site.login()
    assert "1 plan waiting" in browser.get("/dashboard").text
    page = browser.get(f"/dashboard/plans/{made['plan']['id']}").text
    assert made["digest"] in page and "demo.service" in page and "oidc:requester" in page
    # Markup is inert and a direction override cannot disguise the diff.
    assert "<script>" not in page and "&lt;script&gt;" in page and "\u202e" not in page and r"\u{202e}" in page
    form = {**fields(page), "decision": "approve", "reviewed": "yes"}
    done = decide(browser, made["plan"]["id"], form)
    assert done.status_code == 303, done.text
    for _ in range(100):
        job = browser.get(done.headers["location"]).text
        if "succeeded" in job:
            break
        time.sleep(0.02)
    assert "succeeded" in job and "approved by" in job and "you" in job
    assert decide(browser, made["plan"]["id"], form).status_code == 403
    assert "services.change" in browser.get("/dashboard/jobs?state=succeeded").text
    assert "services.change" not in browser.get("/dashboard/jobs?state=failed").text
    assert "approval" in browser.get("/dashboard/audit?outcome=allowed").text


def test_reject_needs_no_review_box_but_high_risk_approval_does(site):
    browser, plan = site.login(), site.plan()
    plan_id = plan["plan"]["id"]
    form = fields(browser.get(f"/dashboard/plans/{plan_id}").text)
    assert plan["plan"]["risk"] == "high"
    assert decide(browser, plan_id, {**form, "decision": "approve"}).status_code == 400
    assert decide(browser, plan_id, {**form, "decision": "reject"}).headers["location"] == "/dashboard/plans"
    assert decide(browser, plan_id, {**form, "decision": "approve", "reviewed": "yes"}).status_code == 403


@pytest.mark.parametrize("attack", ["no-origin", "evil-origin", "null-origin", "no-csrf", "foreign-csrf", "other-plan", "digest", "duplicate", "large"])
def test_cross_site_and_altered_decisions_change_nothing(site, attack):
    browser, plan, second = site.login(), site.plan(), site.plan(operation="packages.refresh", args={})
    plan_id = plan["plan"]["id"]
    form = {**fields(browser.get(f"/dashboard/plans/{plan_id}").text), "decision": "approve", "reviewed": "yes"}
    origin = {"no-origin": None, "evil-origin": "https://evil.example.com", "null-origin": "null"}.get(attack, ORIGIN)
    if attack == "no-csrf":
        form.pop("csrf")
    elif attack == "foreign-csrf":
        foreign = site.plan("two")["plan"]["id"]
        form["csrf"] = fields(site.login("other").get(f"/dashboard/plans/{foreign}").text)["csrf"]
    elif attack == "other-plan":
        form["csrf"] = fields(browser.get(f"/dashboard/plans/{second['plan']['id']}").text)["csrf"]
    elif attack == "digest":
        form["digest"] = second["digest"]
    elif attack == "duplicate":
        form["decision"] = ["reject", "approve"]
    elif attack == "large":
        form["pad"] = "x" * 5000
    assert decide(browser, plan_id, form, origin).status_code == 403
    with site.service.state.transaction() as conn:
        assert conn.execute("SELECT count(*) FROM approvals").fetchone()[0] == 0


def test_roles_hide_own_and_other_servers(site):
    mine, theirs = site.plan("two", subject="oidc:approver"), site.plan("two")
    browser = site.login("approver")
    for plan in (mine, theirs):
        assert plan["plan"]["id"] not in browser.get("/dashboard/plans").text
        assert browser.get(f"/dashboard/plans/{plan['plan']['id']}").status_code == 403
    other = site.login("other")
    assert mine["plan"]["id"] in other.get("/dashboard/plans").text
    form = {**fields(other.get(f"/dashboard/plans/{theirs['plan']['id']}").text), "decision": "approve", "reviewed": "yes"}
    done = decide(other, theirs["plan"]["id"], form)
    assert browser.get(done.headers["location"]).status_code == 404
    assert ">two<" not in browser.get("/dashboard/audit").text and ">two<" not in browser.get("/dashboard/jobs?server=two").text


def test_session_expiry_revocation_logout_and_token_separation(site):
    board = module.Sessions(600, clock=lambda: now[0])
    now = [1000.0]
    session = board.create("oidc:x", 5000)
    now[0] += module.IDLE_SECONDS - 1 if module.IDLE_SECONDS < 600 else 599
    assert board.get(session) == "oidc:x"
    now[0] += 2
    assert board.get(session) is None
    assert board.get(board.create("oidc:x", now[0] - 1)) is None

    browser = site.login()
    page = browser.get("/dashboard").text
    csrf = re.search(r'name="csrf" value="([^"]+)"', page)[1]
    assert browser.post("/dashboard/logout", data={"csrf": "x"}, headers={"Origin": ORIGIN}).status_code == 403
    cookie = dict(browser.cookies)
    assert browser.post("/dashboard/logout", data={"csrf": csrf}, headers={"Origin": ORIGIN}).status_code == 200
    replay = site.browser()
    replay.cookies.update(cookie)
    assert replay.get("/dashboard/plans").status_code == 401
    # Neither a model token nor an operator bearer token opens the dashboard.
    for audience in ("mcp", "operator"):
        header = {"Authorization": "Bearer " + token("approver", aud=audience)}
        assert site.browser().get("/dashboard/plans", headers=header).status_code == 401
    live = site.login()
    site.manager.config.grants[:] = [g for g in site.manager.config.grants if g.subject != "oidc:approver" or g.role != "approver"]
    assert live.get("/dashboard/plans").status_code == 403


def test_stop_switch_is_shown_and_blocks_approval(site):
    browser, plan = site.login(), site.plan()
    (site.service.state.path.parent / "STOP_WRITES").touch(mode=0o600)
    page = browser.get(f"/dashboard/plans/{plan['plan']['id']}").text
    assert "emergency stop is active" in page
    assert decide(browser, plan["plan"]["id"], {**fields(page), "decision": "approve", "reviewed": "yes"}).status_code == 403


def test_pagination_and_hostile_query_values(site):
    for _ in range(60):
        site.service.state.audit("oidc:requester", "one", "list_hosts", "allowed", "c")
    browser = site.login()
    first, last = browser.get("/dashboard/audit").text, browser.get("/dashboard/audit?page=3").text
    assert "Next page" in first and "Previous page" not in first and first.count("<tr>") == module.PAGE + 1
    assert "Previous page" in last and "Next page" not in last
    hostile = browser.get("/dashboard/audit", params={"page": "-1 OR 1=1", "server": "two' --", "outcome": "<script>"})
    assert hostile.status_code == 200 and "<script>" not in hostile.text


def test_keys_show_public_metadata_only(site):
    created = site.service.key_store.generate("ssh", "one")
    site.service.key_store.generate("ssh", "two")
    page = site.login().get("/dashboard/keys").text
    private = site.service.key_store.path(created["id"]).read_text()
    assert created["fingerprint"] in page and "PRIVATE" not in page and private[60:100] not in page
    assert page.count("SHA256:") == 1


def test_model_surface_has_no_dashboard(site):
    assert not any("dashboard" in path or "operator" in path for path in site.app.openapi()["paths"])
    assert json.dumps(site.plan()).find("csrf") == -1


@pytest.mark.parametrize("change", [
    {"authorization_endpoint": "http://idp.example.com/a"}, {"token_endpoint": "https://u:p@idp.example.com/t"}])
def test_insecure_identity_endpoints_are_rejected(site, change):
    for name, value in change.items():
        setattr(site.manager.config.security.dashboard, name, value)
    with pytest.raises(ValueError):
        create_http_server(site.service, site.server)
