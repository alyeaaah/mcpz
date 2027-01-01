# Remote MCP identity and transport (#3)

Remote HTTP (including OIDC on a loopback listener behind ingress) requires `auth_mode: oidc`, `oauth.provider: jwt`, an HTTPS issuer/JWKS/resource URL, explicit allowed hosts and origins, and a signed RS256 access token with exact issuer, configured audience, nonempty `sub`, finite unexpired `exp`, applicable scopes and valid `nbf`. The same verifier handles REST and MCP Streamable HTTP; rate limits use the authenticated subject rather than a shared OAuth client ID. Limits are applied on both surfaces with separate budgets. The legacy `auth0` proxy provider and combined key/JWT mode are not supported for remote HTTP; use the actual IdP JWT/JWKS endpoint (including Auth0's JWKS endpoint) instead.

```yaml
server:
  host: '0.0.0.0'
  enable_http: true
  enable_stdio: false
  auth_mode: oidc
  allowed_hosts: ['mcp.example.invalid']
  cors_origins: ['https://client.example.invalid']
  trusted_proxy_ips: ['127.0.0.1', '::1']
  oauth:
    enabled: true
    provider: jwt
    issuer: 'https://identity.example.invalid/'
    audience: 'mcpz-api'
    jwks_uri: 'https://identity.example.invalid/jwks'
    base_url: 'https://mcp.example.invalid'
    required_scopes: ['mcp:read']
```

These are synthetic configuration examples, not a deployment. TLS must terminate at an authenticated, operator-managed ingress that strips client-supplied forwarding headers and sets its own `X-Forwarded-Proto` and `X-Forwarded-For`. Set `trusted_proxy_ips` to the actual specific ingress IP(s) on a private network; no wildcard or subnet is accepted. Keep Compose's published port bound to loopback, prevent direct access to the gateway, and preserve the configured public Host. MCPZ checks the ASGI scheme, Host and Origin before processing HTTP requests. Plain HTTP or spoofed forwarding headers cannot authorize access on an untrusted connection. No production ingress has been deployed or tested in this issue.

Discovery: `GET /.well-known/oauth-protected-resource/mcp`; the MCP client connects to `https://<configured-host>/mcp` using OAuth and Bearer tokens. `GET /api/v1/hosts` requires the same bearer identity. Anonymous HTTP and shared shells are rejected even with inherited override flags. Legacy API key HTTP is loopback-only for isolated tests; stdio is development-only and must not be exposed via a network/proxy. Do not use real target credentials in either mode until the remaining policy, SSH trust, approval and execution security workstreams are validated.

Tests: `PYTHONPATH=src python -m pytest tests/test_http_security.py tests/test_application.py`; synthetic RSA keys test discovery, signed token acceptance, rejection for expired/missing subject/audience/issuer/nbf, incorrect signature, Host/Origin spoofing, non-HTTPS, remote API key, and per-subject rate limits. The MCP protocol tests exercise `tools/list` directly. The isolated Inspector 2.21.0 CLI smoke also authenticated with a synthetic signed bearer over verified TLS and listed tools. Reproduce with `npx --yes @modelcontextprotocol/inspector@2.21.0 --cli --version` then `PYTHONPATH=src python ci/inspector_smoke.py` in the locked environment. Interactive login against a configured external IdP and production TLS ingress remain part of deployment/client interoperability acceptance; no real IdP is contacted.

Migration: configure OIDC values and exact proxy IP before enabling HTTP on a non-loopback listener; legacy anonymous, API-key remote and shared-shell deployments intentionally refuse to start. Rollback only in isolated test environments; do not enable previously unsafe remote modes.
