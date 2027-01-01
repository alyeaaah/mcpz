"""HTTP transport authentication and safe-default tests."""

import asyncio
import time
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient as ASGITestClient
from fastmcp.server.auth import MultiAuth, RemoteAuthProvider
from fastmcp.server.auth.providers.jwt import JWTVerifier, StaticTokenVerifier

from ssh_mcp_bridge.api.http_server import create_fastmcp_auth, create_http_server
from ssh_mcp_bridge.models.config import Config, HostConfig, OAuthConfig, ServerConfig
from ssh_mcp_bridge.models.results import CommandResult


def TestClient(app, **kwargs):
    kwargs.setdefault("base_url", "http://localhost")
    kwargs.setdefault("client", ("127.0.0.1", 50000))
    return ASGITestClient(app, **kwargs)


class FakeService:
    """Minimal service used to exercise the mounted MCP and REST surfaces."""

    def __init__(self, config: Config | None = None):
        self.session_manager = SimpleNamespace(config=config or Config())

    def visible_tools(self, subject):
        return {"list_hosts", "host_health"}

    def host_health(self, host, check, idempotency_key=None):
        return {"host": host, "check": check, "healthy": True}

    def list_hosts(self):
        return []

    def execute_command(self, host, command):
        return CommandResult(host=host, output="done", success=True, exit_status=0)

    def get_working_directory(self, host):
        return {"host": host, "working_directory": "/srv/app"}

    def get_file_transfer_config(self):
        return {"mode": "server-side"}

    def stat_remote_path(self, host, remote_path):
        return {"host": host, "path": remote_path, "type": "file", "success": True}

    def list_remote_directory(self, host, remote_path, limit):
        return {"host": host, "path": remote_path, "entries": [], "limit": limit}

    def download_file(self, host, remote_path, offset, length):
        return {"host": host, "remote_path": remote_path, "offset": offset, "length": length}

    def upload_file(self, host, local_path, remote_path, overwrite):
        return {"host": host, "local_path": local_path, "remote_path": remote_path}

    def close_session(self, host):
        return {"host": host, "message": "closed"}

    def get_session_stats(self):
        return {"total_sessions": 0}


def mcp_tools_list_request() -> dict:
    """Return a modern, stateless MCP tools/list request."""
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {},
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"},
            "io.modelcontextprotocol/clientCapabilities": {},
        },
    }


def mcp_headers(token: str = "test-secret", **extra) -> dict:
    """Return headers for a Streamable HTTP MCP request."""
    return {
        "Accept": "application/json, text/event-stream",
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        **extra,
    }


def test_server_defaults_to_loopback(monkeypatch):
    monkeypatch.delenv("AUTH_MODE", raising=False)
    monkeypatch.delenv("API_KEY", raising=False)
    monkeypatch.delenv("SSH_MCP_API_KEY", raising=False)
    assert ServerConfig().host == "127.0.0.1"


def test_api_key_uses_fastmcp_token_verifier():
    auth = create_fastmcp_auth(ServerConfig(auth_mode="api_key", api_key="test-secret"))  # pragma: allowlist secret (synthetic test fixture)

    assert isinstance(auth, StaticTokenVerifier)
    assert asyncio.run(auth.verify_token("test-secret")) is not None
    assert asyncio.run(auth.verify_token("wrong")) is None


def test_explicit_api_key_mode_fails_closed_without_key(monkeypatch):
    monkeypatch.delenv("API_KEY", raising=False)
    monkeypatch.delenv("SSH_MCP_API_KEY", raising=False)

    with pytest.raises(ValueError, match="requires api_key"):
        create_fastmcp_auth(ServerConfig(auth_mode="api_key"))


@pytest.mark.parametrize(
    ("oauth", "message"),
    [
        (
            OAuthConfig(
                enabled=True,
                provider="jwt",
                audience="api",
                jwks_uri="https://idp/jwks",
                base_url="https://mcp.example.com",
            ),
            "issuer and audience",
        ),
        (
            OAuthConfig(
                enabled=True,
                provider="jwt",
                issuer="https://idp",
                audience="api",
                base_url="https://mcp.example.com",
            ),
            "requires jwks_uri",
        ),
        (
            OAuthConfig(
                enabled=True,
                provider="jwt",
                issuer="https://idp",
                audience="api",
                jwks_uri="https://idp/jwks",
            ),
            "requires oauth.base_url",
        ),
    ],
)
def test_explicit_oidc_mode_fails_closed_for_incomplete_config(oauth, message):
    with pytest.raises(ValueError, match=message):
        create_fastmcp_auth(ServerConfig(auth_mode="oidc", oauth=oauth))


def test_jwt_verifier_checks_signature_issuer_audience_and_scope():
    auth = create_fastmcp_auth(
        ServerConfig(
            auth_mode="oidc",
            oauth=OAuthConfig(
                enabled=True,
                provider="jwt",
                issuer="https://identity.example/",
                audience="ssh-api",
                jwks_uri="https://identity.example/jwks",
                base_url="https://mcp.example.com",
                required_scopes=["mcp:execute"],
            ),
        )
    )
    assert isinstance(auth, RemoteAuthProvider)
    verifier = auth.token_verifier
    assert isinstance(verifier, JWTVerifier)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    async def verification_key(_token):
        return public_key

    verifier._get_verification_key = verification_key
    claims = {
        "iss": "https://identity.example/",
        "aud": "ssh-api",
        "sub": "client-1",
        "scope": "mcp:execute",
        "exp": int(time.time()) + 300,
    }
    valid_token = jwt.encode(claims, private_key, algorithm="RS256")
    wrong_audience_token = jwt.encode(
        {**claims, "aud": "other-api"}, private_key, algorithm="RS256"
    )
    wrong_issuer_token = jwt.encode(
        {**claims, "iss": "https://other.example"}, private_key, algorithm="RS256"
    )
    missing_scope_token = jwt.encode(
        {**claims, "scope": "mcp:read"}, private_key, algorithm="RS256"
    )
    expired_token = jwt.encode(
        {**claims, "exp": int(time.time()) - 1}, private_key, algorithm="RS256"
    )
    other_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    bad_signature_token = jwt.encode(claims, other_private_key, algorithm="RS256")

    access_token = asyncio.run(auth.verify_token(valid_token))
    assert access_token is not None
    assert access_token.client_id == "client-1"
    assert asyncio.run(auth.verify_token(wrong_audience_token)) is None
    assert asyncio.run(auth.verify_token(wrong_issuer_token)) is None
    assert asyncio.run(auth.verify_token(missing_scope_token)) is None
    assert asyncio.run(auth.verify_token(expired_token)) is None
    assert asyncio.run(auth.verify_token(bad_signature_token)) is None


def test_jwt_mode_publishes_rfc9728_protected_resource_metadata():
    app = create_http_server(
        FakeService(),
        ServerConfig(
            auth_mode="oidc",
            allowed_hosts=["mcp.example.com"],
            oauth=OAuthConfig(
                enabled=True,
                provider="jwt",
                issuer="https://identity.example/",
                audience="ssh-api",
                jwks_uri="https://identity.example/jwks",
                base_url="https://mcp.example.com",
                required_scopes=["mcp:execute"],
            ),
        ),
    )

    with TestClient(app, base_url="https://mcp.example.com") as client:
        challenge = client.post(
            "/mcp",
            headers={
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
            json=mcp_tools_list_request(),
        )
        metadata = client.get("/.well-known/oauth-protected-resource/mcp")

    assert challenge.status_code == 401
    challenge_header = challenge.headers["www-authenticate"]
    assert challenge_header.startswith("Bearer ")
    assert 'scope="mcp:execute"' in challenge_header
    assert (
        'resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"'
        in challenge_header
    )
    assert metadata.status_code == 200
    assert metadata.json() == {
        "resource": "https://mcp.example.com/mcp",
        "authorization_servers": ["https://identity.example/"],
        "scopes_supported": ["mcp:execute"],
        "bearer_methods_supported": ["header"],
        "resource_name": "MCPZ",
    }


def test_auto_mode_combines_api_key_and_jwt_verifiers():
    auth = create_fastmcp_auth(
        ServerConfig(
            auth_mode="auto",
            api_key="test-secret",  # pragma: allowlist secret (synthetic example or test fixture)
            oauth=OAuthConfig(
                enabled=True,
                provider="jwt",
                issuer="https://identity.example",
                audience="ssh-api",
                jwks_uri="https://identity.example/jwks",
                base_url="https://mcp.example.com",
            ),
        )
    )

    assert isinstance(auth, MultiAuth)
    assert isinstance(auth.server, RemoteAuthProvider)
    assert isinstance(auth.server.token_verifier, JWTVerifier)
    assert [type(verifier) for verifier in auth.verifiers] == [StaticTokenVerifier]
    assert asyncio.run(auth.verify_token("test-secret")) is not None


def test_auth0_provider_uses_framework_configuration(monkeypatch):
    import fastmcp.server.auth.providers.auth0 as auth0_module

    captured = {}

    class FakeAuth0Provider:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    monkeypatch.setattr(auth0_module, "Auth0Provider", FakeAuth0Provider)
    monkeypatch.setenv("AUTH0_CLIENT_ID", "client-id")
    monkeypatch.setenv("AUTH0_CLIENT_SECRET", "client-secret")
    monkeypatch.setenv("JWT_SIGNING_KEY", "stable-signing-key")

    auth = create_fastmcp_auth(
        ServerConfig(
            auth_mode="oidc",
            oauth=OAuthConfig(
                enabled=True,
                provider="auth0",
                issuer="https://tenant.auth0.com/",
                audience="ssh-api",
                base_url="https://mcp.example.com",
                required_scopes=["mcp:execute"],
            ),
        )
    )

    assert isinstance(auth, FakeAuth0Provider)
    assert captured == {
        "config_url": "https://tenant.auth0.com/.well-known/openid-configuration",
        "client_id": "client-id",
        "client_secret": "client-secret",  # pragma: allowlist secret (synthetic example or test fixture)
        "audience": "ssh-api",
        "base_url": "https://mcp.example.com",
        "required_scopes": ["mcp:execute"],
        "jwt_signing_key": "stable-signing-key",
    }


def test_auth0_provider_fails_closed_without_client_credentials(monkeypatch):
    monkeypatch.delenv("AUTH0_CLIENT_ID", raising=False)
    monkeypatch.delenv("AUTH0_CLIENT_SECRET", raising=False)

    with pytest.raises(ValueError, match="AUTH0_CLIENT_ID"):
        create_fastmcp_auth(
            ServerConfig(
                auth_mode="oidc",
                oauth=OAuthConfig(
                    enabled=True,
                    provider="auth0",
                    issuer="https://tenant.auth0.com",
                    audience="ssh-api",
                    base_url="https://mcp.example.com",
                ),
            )
        )


def test_non_loopback_anonymous_http_is_rejected():
    config = ServerConfig(
        host="0.0.0.0",
        auth_mode="none",
        allowed_hosts=["mcp.example.com"],
    )

    with pytest.raises(ValueError, match="Unauthenticated HTTP"):
        create_http_server(FakeService(), config)


def test_non_loopback_requires_explicit_allowed_hosts():
    config = ServerConfig(host="0.0.0.0", auth_mode="api_key", api_key="test-secret")  # pragma: allowlist secret (synthetic test fixture)

    with pytest.raises(ValueError, match="allowed_hosts"):
        create_http_server(FakeService(), config)


def test_remote_wildcard_host_and_origin_are_rejected():
    with pytest.raises(ValueError, match="allowed_hosts"):
        create_http_server(
            FakeService(),
            ServerConfig(
                host="0.0.0.0",
                auth_mode="api_key",
                api_key="test-secret",  # pragma: allowlist secret (synthetic test fixture)
                allowed_hosts=["*"],
            ),
        )


def test_anonymous_http_is_rejected_even_with_legacy_opt_in():
    for host in ("127.0.0.1", "0.0.0.0"):
        with pytest.raises(ValueError, match="Unauthenticated HTTP"):
            create_http_server(FakeService(), ServerConfig(host=host, auth_mode="none",
                allowed_hosts=["mcp.example.com"], allow_unauthenticated_http=True))
    with pytest.raises(ValueError, match="cors_origins"):
        create_http_server(FakeService(), ServerConfig(host="0.0.0.0", auth_mode="api_key",
            api_key="test-secret", allowed_hosts=["mcp.example.com"], cors_origins=["*"]))  # pragma: allowlist secret


def test_http_rejects_shared_shell_sessions_by_default():
    app_config = Config(hosts=[HostConfig(name="shell-host", host="fixture.invalid", username="fixture", private_key_path="/tmp/shell-key", host_key_fingerprint="SHA256:" + "A" * 43, execution_mode="shell")])
    server_config = ServerConfig(auth_mode="api_key", api_key="test-secret")  # pragma: allowlist secret (synthetic test fixture)

    with pytest.raises(ValueError, match="shared shell sessions"):
        create_http_server(FakeService(app_config), server_config)


def test_explicit_single_principal_shell_opt_in_is_rejected():
    app_config = Config(hosts=[HostConfig(name="shell-host", host="fixture.invalid", username="fixture", private_key_path="/tmp/shell-key", host_key_fingerprint="SHA256:" + "A" * 43, execution_mode="shell")])
    with pytest.raises(ValueError, match="shared shell sessions"):
        create_http_server(FakeService(app_config), ServerConfig(auth_mode="api_key",
            api_key="test-secret", allow_shared_shell_sessions=True))  # pragma: allowlist secret


def test_mcp_endpoint_requires_configured_api_key():
    app = create_http_server(
        FakeService(),
        ServerConfig(auth_mode="api_key", api_key="test-secret"),  # pragma: allowlist secret (synthetic test fixture)
    )
    headers = mcp_headers()

    with TestClient(app) as client:
        assert (
            client.post(
                "/mcp",
                headers={key: value for key, value in headers.items() if key != "Authorization"},
                json=mcp_tools_list_request(),
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/mcp",
                headers=mcp_headers("wrong"),
                json=mcp_tools_list_request(),
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/mcp",
                headers=headers,
                json=mcp_tools_list_request(),
            ).status_code
            == 200
        )


def test_mcp_endpoint_rejects_untrusted_browser_origin():
    app = create_http_server(
        FakeService(),
        ServerConfig(
            auth_mode="api_key",
            api_key="test-secret",  # pragma: allowlist secret (synthetic test fixture)
            cors_origins=["https://trusted.example"],
        ),
    )

    with TestClient(app) as client:
        response = client.post(
            "/mcp",
            headers=mcp_headers(Origin="https://evil.example"),
            json=mcp_tools_list_request(),
        )

    assert response.status_code == 403


def test_mcp_endpoint_rejects_untrusted_host_and_accepts_trusted_origin():
    app = create_http_server(FakeService(), ServerConfig(auth_mode="api_key",
        api_key="test-secret", allowed_hosts=["localhost"],  # pragma: allowlist secret
        cors_origins=["https://trusted.example"]))
    with TestClient(app) as client:
        rejected = client.post("/mcp", headers=mcp_headers(Host="evil.example"),
                               json=mcp_tools_list_request())
        accepted = client.post("/mcp", headers=mcp_headers(Origin="https://trusted.example"),
                               json=mcp_tools_list_request())
    assert rejected.status_code in {403, 421}
    assert accepted.status_code == 200


def test_rate_limit_is_applied_per_authenticated_client():
    app = create_http_server(
        FakeService(),
        ServerConfig(
            auth_mode="api_key",
            api_key="test-secret",  # pragma: allowlist secret (synthetic test fixture)
            rate_limit_per_minute=1,
        ),
    )

    with TestClient(app) as client:
        first = client.post("/mcp", headers=mcp_headers(), json=mcp_tools_list_request())
        second_request = mcp_tools_list_request()
        second_request["id"] = 2
        second = client.post("/mcp", headers=mcp_headers(), json=second_request)

    assert first.status_code == 200
    assert "Rate limit exceeded" in second.text
    assert "configured-api-key" in second.text


def test_rest_rate_limit_is_applied_per_authenticated_client():
    app = create_http_server(
        FakeService(),
        ServerConfig(
            auth_mode="api_key",
            api_key="test-secret",  # pragma: allowlist secret (synthetic test fixture)
            rate_limit_per_minute=1,
        ),
    )
    auth = {"Authorization": "Bearer test-secret"}

    with TestClient(app) as client:
        first = client.get("/api/v1/hosts", headers=auth)
        second = client.get("/api/v1/hosts", headers=auth)

    assert first.status_code == 200
    assert second.status_code == 429
    assert second.json() == {"detail": "Rate limit exceeded"}


def test_anonymous_rest_cannot_be_enabled():
    with pytest.raises(ValueError, match="Unauthenticated HTTP"):
        create_http_server(FakeService(), ServerConfig(auth_mode="none", rate_limit_per_minute=1))


def test_mcp_preserves_expected_error_details_for_the_client():
    class FailingService(FakeService):
        def host_health(self, host, check, idempotency_key=None):
            raise ValueError(f"Host not found: {host}")

    app = create_http_server(
        FailingService(),
        ServerConfig(auth_mode="api_key", api_key="test-secret"),  # pragma: allowlist secret (synthetic test fixture)
    )
    request = mcp_tools_list_request()
    request.update(
        {
            "method": "tools/call",
            "params": {
                "name": "host_health",
                "arguments": {"host": "typo-host", "check": "uptime"},
            },
        }
    )

    with TestClient(app) as client:
        response = client.post("/mcp", headers=mcp_headers(), json=request)

    assert response.status_code == 200
    assert "Host not found: typo-host" in response.text


def test_mcp_masks_unexpected_tool_error_details_from_client():
    class FailingService(FakeService):
        def host_health(self, host, check, idempotency_key=None):
            raise RuntimeError("sensitive-backend-error")

    app = create_http_server(
        FailingService(),
        ServerConfig(auth_mode="api_key", api_key="test-secret"),  # pragma: allowlist secret (synthetic test fixture)
    )
    request = mcp_tools_list_request()
    request.update(
        {
            "method": "tools/call",
            "params": {
                "name": "host_health",
                "arguments": {"host": "test-host", "check": "ssh"},
            },
        }
    )

    with TestClient(app) as client:
        response = client.post("/mcp", headers=mcp_headers(), json=request)

    assert response.status_code == 200
    assert "Error calling tool" in response.text
    assert "sensitive-backend-error" not in response.text
    assert "secret-command" not in response.text


def test_rest_masks_unexpected_error_details_from_client_and_logs(caplog):
    class FailingService(FakeService):
        def execute_command(self, host, command):
            raise RuntimeError("sensitive-backend-error")

    app = create_http_server(
        FailingService(),
        ServerConfig(auth_mode="api_key", api_key="test-secret"),  # pragma: allowlist secret (synthetic test fixture)
    )

    with caplog.at_level("ERROR"), TestClient(app) as client:
        response = client.post(
            "/api/v1/execute",
            headers={"Authorization": "Bearer test-secret"},
            json={"host": "test-host", "command": "secret-command"},
        )

    assert response.status_code == 500
    assert response.json() == {"detail": "Internal server error"}
    assert "RuntimeError" in caplog.text
    assert "sensitive-backend-error" not in caplog.text
    assert "secret-command" not in caplog.text


def test_rest_compatibility_routes_share_auth_and_serialize_results():
    app = create_http_server(
        FakeService(),
        ServerConfig(auth_mode="api_key", api_key="test-secret"),  # pragma: allowlist secret (synthetic test fixture)
    )
    auth = {"Authorization": "Bearer test-secret"}

    with TestClient(app) as client:
        assert client.get("/api/v1/hosts", headers=auth).json() == []
        command = client.post(
            "/api/v1/execute",
            headers=auth,
            json={"host": "test-host", "command": "secret-command"},
        ).json()
        assert command == {
            "host": "test-host",
            "output": "done",
            "success": True,
            "exit_status": 0,
            "truncated": False,
        }
        assert (
            client.post(
                "/api/v1/working-directory",
                headers=auth,
                json={"host": "test-host"},
            ).status_code
            == 200
        )
        assert client.get("/api/v1/file-transfer-config", headers=auth).status_code == 200
        assert (
            client.post(
                "/api/v1/remote/stat",
                headers=auth,
                json={"host": "test-host", "remote_path": "/tmp/file"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/remote/list",
                headers=auth,
                json={"host": "test-host", "remote_path": "/tmp", "limit": 10},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/download",
                headers=auth,
                json={
                    "host": "test-host",
                    "remote_path": "/tmp/file",
                    "offset": 0,
                    "length": 1024,
                },
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/upload",
                headers=auth,
                json={
                    "host": "test-host",
                    "local_path": "/tmp/file",
                    "remote_path": "/tmp/file",
                },
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/close-session",
                headers=auth,
                json={"host": "test-host"},
            ).status_code
            == 200
        )
        assert client.get("/api/v1/stats", headers=auth).status_code == 200


def test_mcpz_http_identity(monkeypatch):
    monkeypatch.delenv("AUTH_MODE", raising=False)
    app = create_http_server(FakeService(), ServerConfig(auth_mode="api_key", api_key="test-secret"))  # pragma: allowlist secret

    with TestClient(app, base_url="http://localhost") as client:
        response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["service"] == "mcpz"
    assert app.title == "MCPZ API"


@pytest.fixture
def remote_oidc(monkeypatch):
    from ssh_mcp_bridge.api.identity import SubjectJWTVerifier

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = key.public_key().public_bytes(serialization.Encoding.PEM,
                                               serialization.PublicFormat.SubjectPublicKeyInfo)

    async def verification_key(self, _token):
        return public_key

    monkeypatch.setattr(SubjectJWTVerifier, "_get_verification_key", verification_key)
    config = ServerConfig(host="0.0.0.0", auth_mode="oidc",
        allowed_hosts=["mcp.example.com"], cors_origins=["https://trusted.example"],
        oauth=OAuthConfig(enabled=True, issuer="https://id.example/", audience="mcpz-api",
            jwks_uri="https://id.example/jwks", base_url="https://mcp.example.com",
            required_scopes=["mcp:read"]))
    claims = {"iss": "https://id.example/", "aud": "mcpz-api", "sub": "operator-a",
              "azp": "client-a", "exp": int(time.time()) + 300, "scope": "mcp:read"}
    return config, key, claims


def test_remote_oidc_lists_tools_and_rest_rejects_spoofing(remote_oidc):
    config, key, claims = remote_oidc
    bearer = jwt.encode(claims, key, algorithm="RS256")
    app = create_http_server(FakeService(), config)
    with TestClient(app, base_url="https://mcp.example.com", client=("192.0.2.1", 1234)) as client:
        assert client.get("/api/v1/hosts", headers=mcp_headers(bearer)).status_code == 200
        response = client.post("/mcp", headers=mcp_headers(bearer), json=mcp_tools_list_request())
        assert response.status_code == 200 and "list_hosts" in response.text
        assert client.get("/api/v1/hosts").status_code == 401
        assert client.get("/api/v1/hosts", headers=mcp_headers(bearer, Origin="https://evil.example")).status_code == 403
        assert client.get("/api/v1/hosts", headers=mcp_headers(bearer, Host="evil.example")).status_code == 421
    with TestClient(app, base_url="http://mcp.example.com") as client:
        assert client.get("/api/v1/hosts", headers=mcp_headers(bearer, **{"X-Forwarded-Proto": "https"})).status_code == 400


@pytest.mark.parametrize("claim, value", [("sub", None), ("sub", ""), ("exp", None),
    ("exp", 1), ("nbf", 4_000_000_000), ("iss", "https://id.example"),
    ("aud", "other-api")])
def test_remote_oidc_rejects_missing_or_invalid_signed_claims(remote_oidc, claim, value):
    config, key, claims = remote_oidc
    if value is None:
        claims.pop(claim, None)
    else:
        claims[claim] = value
    bearer = jwt.encode(claims, key, algorithm="RS256")
    app = create_http_server(FakeService(), config)
    with TestClient(app, base_url="https://mcp.example.com") as client:
        assert client.get("/api/v1/hosts", headers=mcp_headers(bearer)).status_code == 401
        assert client.post("/mcp", headers=mcp_headers(bearer), json=mcp_tools_list_request()).status_code == 401


def test_remote_rate_limits_use_subject_not_client_id(remote_oidc):
    config, key, claims = remote_oidc
    config.rate_limit_per_minute = 1
    app = create_http_server(FakeService(), config)
    one = jwt.encode(claims, key, algorithm="RS256")
    two = jwt.encode({**claims, "sub": "operator-b"}, key, algorithm="RS256")
    alternate_client = jwt.encode({**claims, "azp": "other-client"}, key, algorithm="RS256")
    with TestClient(app, base_url="https://mcp.example.com") as client:
        for endpoint in ("/api/v1/hosts", "/mcp"):
            def send(token):
                if endpoint == "/mcp":
                    return client.post(endpoint, headers=mcp_headers(token), json=mcp_tools_list_request())
                return client.get(endpoint, headers=mcp_headers(token))
            assert send(one).status_code == 200
            denied = send(alternate_client)
            assert denied.status_code == 429 or "Rate limit exceeded" in denied.text
            allowed = send(two)
            assert allowed.status_code == 200 and "Rate limit exceeded" not in allowed.text


def test_remote_static_key_and_wildcard_proxy_rejected():
    with pytest.raises(ValueError, match="OIDC JWT"):
        create_http_server(FakeService(), ServerConfig(host="0.0.0.0", auth_mode="api_key",
            api_key="test-secret", allowed_hosts=["mcp.example.com"]))  # pragma: allowlist secret
    with pytest.raises(ValueError):
        ServerConfig(trusted_proxy_ips=["*"])
    app = create_http_server(FakeService(), ServerConfig(auth_mode="api_key",
        api_key="test-secret"))  # pragma: allowlist secret
    with TestClient(app, client=("192.0.2.1", 1234)) as client:
        assert client.get("/api/v1/hosts", headers=mcp_headers()).status_code == 403


def test_real_service_audit_links_http_and_mcp_verified_subject(remote_oidc, tmp_path):
    from ssh_mcp_bridge.core.session_manager import SshSessionManager
    from ssh_mcp_bridge.services.mcp_service import McpService
    from ssh_mcp_bridge.storage.state import StateStore, actor_reference

    config, key, claims = remote_oidc
    bearer = jwt.encode(claims, key, algorithm="RS256")
    state = StateStore(tmp_path / "state" / "state.db")
    service = McpService(SshSessionManager(Config()), state)
    app = create_http_server(service, config)
    with TestClient(app, base_url="https://mcp.example.com", client=("192.0.2.1", 1234)) as client:
        assert client.get("/api/v1/hosts", headers=mcp_headers(bearer)).status_code == 200
        request = mcp_tools_list_request()
        request["method"] = "tools/call"
        request["params"] = {"name": "list_hosts", "arguments": {}}
        assert client.post("/mcp", headers=mcp_headers(bearer), json=request).status_code == 200
        assert client.post("/api/v1/execute", headers=mcp_headers(bearer),
                           json={"host": "not-enrolled", "command": "untrusted input"}).status_code == 403
    rows = state.export_audit()
    assert len(rows) == 6
    assert {row["actor"] for row in rows} == {actor_reference("oidc:" + claims["sub"])}
    assert sum(row["outcome"] == "allowed" for row in rows) == 2
    assert sum(row["outcome"] == "denied" for row in rows) == 1
    assert "untrusted input" not in state.path.read_bytes().decode("latin-1")
    assert bearer.encode() not in state.path.read_bytes()


def test_actual_policy_filters_remote_tools_and_denies_legacy_routes(remote_oidc, tmp_path, monkeypatch):
    from ssh_mcp_bridge.core.session_manager import SshSessionManager
    from ssh_mcp_bridge.models.policy import Grant
    from ssh_mcp_bridge.services.mcp_service import McpService
    from ssh_mcp_bridge.storage.state import StateStore

    server, key, claims = remote_oidc
    hosts = [HostConfig(name=name, host="fixture.invalid", username="fixture",
                        private_key_path="/private/" + name, host_key_fingerprint="SHA256:" + "A"*43)
             for name in ("one", "two")]
    manager = SshSessionManager(Config(hosts=hosts, grants=[
        Grant("oidc:operator-a", "one", "viewer", ("host.health",))]))
    calls = []
    monkeypatch.setattr(manager, "_get_or_create_session", lambda alias: SimpleNamespace(
        execute_command=lambda command, **kwargs: calls.append((alias, command)) or SimpleNamespace(exit_status=0)))
    service = McpService(manager, StateStore(tmp_path / "state" / "state.db"))
    bearer = jwt.encode(claims, key, algorithm="RS256")
    other = jwt.encode({**claims, "sub": "operator-b"}, key, algorithm="RS256")
    app = create_http_server(service, server)
    with TestClient(app, base_url="https://mcp.example.com", client=("192.0.2.1", 1234)) as client:
        allowed, denied = mcp_headers(bearer), mcp_headers(other)
        assert client.get("/api/v1/hosts", headers=allowed).json() == [{"name": "one"}]
        assert client.get("/api/v1/hosts", headers=denied).json() == []
        assert "host_health" in client.post("/mcp", headers=allowed, json=mcp_tools_list_request()).text
        assert "host_health" not in client.post("/mcp", headers=denied, json=mcp_tools_list_request()).text
        job = client.post("/api/v1/host-health", headers=allowed, json={"host": "one"}).json()
        assert job["state"] == "queued"
        for _ in range(100):
            status = client.get("/api/v1/jobs/" + job["id"], headers=allowed).json()
            if status["state"] not in {"queued", "running"}:
                break
            time.sleep(0.01)
        assert status["state"] == "succeeded"
        assert client.get("/api/v1/jobs/" + job["id"], headers=denied).status_code == 403
        assert client.post("/api/v1/host-health", headers=denied, json={"host": "one"}).status_code == 403
        assert client.post("/api/v1/host-health", headers=allowed, json={"host": "two"}).status_code == 403
        assert client.post("/api/v1/host-health", headers=allowed, json={"host": "one", "check": "ssh;id"}).status_code == 422
        assert client.post("/api/v1/execute", headers=allowed, json={"host": "one", "command": "id"}).status_code == 403
        assert client.post("/api/v1/download", headers=allowed, json={"host": "one", "remote_path": "/etc/shadow", "offset": 0}).status_code == 403
        req = mcp_tools_list_request()
        req["method"] = "tools/call"
        req["params"] = {"name": "host_health", "arguments": {"host": "one", "check": "ssh", "command": "id"}}
        response = client.post("/mcp", headers=allowed, json=req)
        assert "denied" in response.text
        req["params"] = {"name": "host_health", "arguments": {"host": "one", "check": "uptime"}}
        assert "queued" in client.post("/mcp", headers=allowed, json=req).text
        assert "denied" in client.post("/mcp", headers=denied, json=req).text
    for _ in range(100):
        if len(calls) == 2:
            break
        time.sleep(0.01)
    service.jobs.stop()
    assert calls == [("one", "/bin/true"), ("one", "/usr/bin/uptime")]


def test_operator_approval_uses_separate_audience_csrf_and_origin(remote_oidc, tmp_path):
    from ssh_mcp_bridge.core.session_manager import SshSessionManager
    from ssh_mcp_bridge.models.policy import Grant
    from ssh_mcp_bridge.models.config import SecurityConfig
    from ssh_mcp_bridge.services.mcp_service import McpService
    from ssh_mcp_bridge.storage.state import StateStore

    server, key, claims = remote_oidc
    host = HostConfig(name="one", host="fixture.invalid", username="fixture",
                      private_key_path="/private/one", host_key_fingerprint="SHA256:"+"A"*43)
    manager = SshSessionManager(Config(hosts=[host], grants=[
        Grant("oidc:operator-a", "one", "operator", ("service.restart",)),
        Grant("oidc:human", "one", "approver", ("service.restart",)),
    ], security=SecurityConfig(approval_audience="operator-api", approval_origin="https://trusted.example")))
    service = McpService(manager, StateStore(tmp_path / "state" / "state.db"))
    model = jwt.encode(claims, key, algorithm="RS256")
    operator_claims = {**claims, "sub": "human", "aud": "operator-api", "scope": "mcpz:approve"}
    operator = jwt.encode(operator_claims, key, algorithm="RS256")
    dual = jwt.encode({**operator_claims, "aud": ["operator-api", "mcpz-api"]}, key, algorithm="RS256")
    app = create_http_server(service, server)
    with TestClient(app, base_url="https://mcp.example.com", client=("192.0.2.1", 1234)) as client:
        req = {"host": "one", "operation": "service.restart", "service": "mcpz"}
        assert client.post("/api/v1/plans", headers=mcp_headers(model), json={**req, "confirmed": True}).status_code == 422
        preview = client.post("/api/v1/plans", headers=mcp_headers(model), json=req)
        assert preview.status_code == 200
        path = "/operator/plans/" + preview.json()["plan"]["id"]
        assert client.get(path, headers=mcp_headers(model)).status_code == 401
        assert client.get(path, headers=mcp_headers(dual)).status_code == 401
        assert client.get("/api/v1/hosts", headers=mcp_headers(operator)).status_code == 401
        inspection = client.get(path, headers=mcp_headers(operator))
        assert inspection.status_code == 200 and inspection.headers["cache-control"] == "no-store"
        data = inspection.json()
        body = {"digest": data["digest"], "decision": "reject"}
        assert client.post(path+"/decision", headers=mcp_headers(operator), json=body).status_code == 403
        headers = mcp_headers(operator, Origin="https://trusted.example", **{"X-CSRF-Token": data["csrf_token"]})
        # Even authenticated, valid CSRF token cannot enable an unavailable mutation.
        assert client.post(path+"/decision", headers=headers, json={**body, "decision": "approve"}).status_code == 403
        assert client.post(path+"/decision", headers=headers, json=body).json()["state"] == "rejected"
        assert client.post(path+"/decision", headers=headers, json=body).status_code == 403
    service.jobs.stop()
