"""Real dashboard on loopback with a synthetic identity provider and targets.

For browser checks only: python ci/dashboard-fixture/serve.py [port]
The TLS front of a real deployment is imitated by rewriting the scheme, because
browsers accept Secure cookies on http://localhost. Nothing leaves this machine.
"""
import re
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

import jwt
import uvicorn
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastmcp.server.auth.providers.jwt import JWTVerifier
from starlette.responses import HTMLResponse

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from ssh_mcp_bridge.api import dashboard  # noqa: E402
from ssh_mcp_bridge.api.http_server import create_http_server  # noqa: E402
from ssh_mcp_bridge.core.session_manager import SshSessionManager  # noqa: E402
from ssh_mcp_bridge.models.config import Config, DashboardConfig, HostConfig, OAuthConfig, SecurityConfig, ServerConfig  # noqa: E402
from ssh_mcp_bridge.models.policy import Grant  # noqa: E402
from ssh_mcp_bridge.services.mcp_service import McpService  # noqa: E402
from ssh_mcp_bridge.storage.identity import current_subject  # noqa: E402
from ssh_mcp_bridge.storage.state import StateStore  # noqa: E402

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
HOST, IDP = f"localhost:{PORT}", "https://idp.example.invalid"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OPERATIONS = ("nginx.site", "compose.deploy", "packages.refresh")
DIFF = """--- current
+++ planned
@@ -3,7 +3,7 @@
     server_name app.example.test;
-    client_max_body_size 10m;
+    client_max_body_size 25m;
     location / {
-        proxy_pass http://127.0.0.1:8080;
+        proxy_pass http://127.0.0.1:8081;"""


def build(directory):
    hosts = [HostConfig(name=name, description=text, host=f"{name}.invalid", username="mcpz-agent", private_key_path=f"/keys/{name}",
                        host_key_fingerprint="SHA256:" + "A" * 43, privileged_operations=True)
             for name, text in (("web-1", "Synthetic web server"), ("db-1", "Synthetic database server"))]
    server = ServerConfig(host="127.0.0.1", enable_http=True, auth_mode="oidc", allowed_hosts=[HOST], rate_limit_per_minute=600, oauth=OAuthConfig(
        enabled=True, issuer=IDP + "/", audience="mcp", base_url="https://" + HOST, jwks_uri=IDP + "/jwks"))
    security = SecurityConfig(writes_enabled=True, state_path=str(Path(directory).resolve() / "state" / "state.db"), approval_audience="operator",
                              approval_origin="https://" + HOST, dashboard=DashboardConfig("fixture", IDP + "/authorize", IDP + "/token"))
    manager = SshSessionManager(Config(server=server, hosts=hosts, security=security, grants=[
        Grant("oidc:assistant@example.test", "web-1", "operator", OPERATIONS), Grant("oidc:operator@example.test", "web-1", "approver", OPERATIONS),
        Grant("oidc:operator@example.test", "db-1", "approver", OPERATIONS)]))
    manager.preview_target_operation = lambda host, operation, args: ("a" * 64, {
        "action": "put", "file": "/etc/nginx/sites-available/mcpz-app.conf", "enabled_after": True, "diff": DIFF,
        "rollback": "Restored automatically if validation, reload or the health check fails."})

    def execute(*_args, **_kwargs):
        time.sleep(2)
        return {"exit_code": 0, "truncated": False, "summary": {"status": "succeeded", "detail": {"changed": True, "enabled": True, "status": 200}}}
    manager.execute_approved_operation = execute
    service = McpService(manager, StateStore(Path(security.state_path)))
    return service, create_http_server(service, server)


def patch_identity():
    async def key(_self, _token):
        return KEY.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()

    async def exchange(_settings, _redirect, code, _verifier):
        now = int(time.time())
        return jwt.encode({"sub": code, "iss": IDP + "/", "aud": "operator", "scope": "mcpz:approve", "iat": now, "exp": now + 3600}, KEY, "RS256")
    JWTVerifier._get_verification_key = key
    dashboard.exchange_code = exchange


class Front:
    """Imitates the TLS proxy and the provider's account chooser."""

    def __init__(self, service, app):
        self.service, self.app = service, app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        if scope["path"] == "/fixture/idp":
            state = urllib.parse.parse_qs(scope["query_string"].decode())["state"][0]
            links = "".join(f'<p><a href="/dashboard/callback?{urllib.parse.urlencode({"code": who, "state": state})}">Continue as {who}</a></p>'
                            for who in ("operator@example.test", "assistant@example.test"))
            return await HTMLResponse(f"<!doctype html><html lang=en><title>Synthetic sign-in</title><h1>Synthetic sign-in</h1>{links}")(scope, receive, send)
        if scope["path"] == "/fixture/plan":
            reset = current_subject.set("oidc:assistant@example.test")
            try:
                made = self.service.plan_target("web-1", "nginx.site", {"action": "put", "site": "app", "config": {
                    "domain": "app.example.test", "upstream": "127.0.0.1:8081", "max_body_mb": 25}})
            finally:
                current_subject.reset(reset)
            return await HTMLResponse(made["plan"]["id"])(scope, receive, send)
        headers = [(k, v.replace(b"http://", b"https://") if k == b"origin" else v) for k, v in scope["headers"]]

        async def rewrite(message):
            if message["type"] == "http.response.start":
                message["headers"] = [(k, re.sub(rb"^https://idp\.example\.invalid/authorize", b"/fixture/idp", v) if k == b"location" else v)
                                      for k, v in message["headers"]]
            await send(message)
        await self.app({**scope, "scheme": "https", "headers": headers}, receive, rewrite)


def main():
    patch_identity()
    with tempfile.TemporaryDirectory() as directory:
        service, app = build(directory)
        try:
            uvicorn.run(Front(service, app), host="127.0.0.1", port=PORT, log_level="warning", proxy_headers=False)
        finally:
            service.jobs.stop()


if __name__ == "__main__":
    main()
