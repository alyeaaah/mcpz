"""Disposable no-target private UAT; never use this test fixture as a service."""
import asyncio
import ssl
import time

import httpx
import httpx2
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.exceptions import ToolError
from https_gateway import ISSUER, gateway


def main():
    # The existing fixture substitutes only the JWKS verification-key lookup;
    # RS256 signature/claims, auth middleware and real TLS still run normally.
    # No real endpoints, targets or grants. The invoking container has no network.
    with gateway([], [], writes_enabled=False) as site:
        context = ssl.create_default_context(cafile=str(site.pem))
        token = site.token("fixture-viewer")
        wrong_signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        wrong_signature = jwt.encode({"sub": "fixture-viewer", "iss": ISSUER + "/", "aud": "mcpz-test",
                                      "scope": "mcp:read", "exp": int(time.time()) + 60}, wrong_signer, algorithm="RS256")
        with httpx.Client(base_url=site.base, verify=context, trust_env=False) as client:
            assert client.get("/health").json()["auth_enabled"] is True
            assert client.get("/ready").status_code == 200
            path = "/api/v1/hosts"
            assert client.get(path).status_code == 401
            for bad in (wrong_signature, site.token("fixture-viewer", audience="wrong"), site.token("fixture-viewer", lifetime=-60)):
                assert client.get(path, headers={"Authorization": "Bearer " + bad}).status_code == 401
            assert client.get(path, headers={"Authorization": "Bearer " + token}).json() == []
            assert client.get("/ready", headers={"X-Forwarded-For": "127.0.0.1"}).status_code == 404
            assert client.post("/mcp", json={}, headers={"Accept": "application/json, text/event-stream"}).status_code == 401

        async def exercise():
            transport = StreamableHttpTransport(site.base + "/mcp", headers={"Authorization": "Bearer " + token},
                                               httpx_client_factory=lambda **kw: httpx2.AsyncClient(verify=context, trust_env=False, **kw))
            async with Client(transport) as client:
                names = {tool.name for tool in await client.list_tools()}
                assert names == {"list_hosts"}, names
                result = await client.call_tool("list_hosts", {})
                assert result.structured_content == {"result": []}, result.structured_content
                try:
                    await client.call_tool("plan_services_change", {"host": "not-enrolled", "args": {"service": "demo.service", "action": "restart"}})
                except ToolError:
                    pass
                else:
                    raise AssertionError("Write plan was accepted without targets/grants")
        asyncio.run(exercise())
        with site.service.state.transaction() as conn:
            assert conn.execute("SELECT count(*) FROM plans").fetchone()[0] == 0
            assert conn.execute("SELECT count(*) FROM jobs").fetchone()[0] == 0
        print("Private probe: local readiness, real TLS, verified synthetic RS256 token, empty inventory; anonymous/wrong signature/audience/expired denied; no plan/jobs")
        print("Test-only JWKS key injection; actual IdP discovery and consent are not tested")


if __name__ == "__main__":
    main()
