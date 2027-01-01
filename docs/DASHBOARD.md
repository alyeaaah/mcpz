# Operator dashboard

`/dashboard` is where a person reviews and decides plans. It is server-rendered
HTML without JavaScript, served by the gateway, and off until configured.

| Page | Shows |
| --- | --- |
| Overview | Servers you oversee, last health check and job, plans waiting |
| Plans | Undecided plans you may decide; expired ones disappear |
| Plan | Request, target-calculated impact and diff, exact record and digest |
| Jobs, Audit | History with filters and pages; results are already redacted |
| Keys | Public SSH key metadata |

## Set up

Register a separate application for people at your identity provider, not the one
AI clients use:

- Authorization code flow with PKCE (S256), redirect URI
  `https://<gateway>/dashboard/callback`.
- An RS256 access token whose only audience is `approval_audience`, with the
  scope `mcpz:approve`. Grant that scope to approvers only, and require MFA there.

```yaml
security:
  approval_audience: operator-api
  approval_origin: https://mcpz.example.invalid
  dashboard:
    client_id: mcpz-dashboard
    authorization_endpoint: https://idp.example.invalid/authorize
    token_endpoint: https://idp.example.invalid/oauth/token
    client_secret_path: /run/secrets/dashboard_client_secret  # only for confidential clients
    audience_parameter: audience   # audience (Auth0), resource (RFC 8707) or none
    session_minutes: 30            # 5 to 480; idle limit is always 15 minutes
```

`approval_origin` must be the address in the browser, and its host must be in
`allowed_hosts`. The person also needs an `approver` grant per server; see
[approval gate](APPROVAL_GATE.md).

## Security properties

- The browser holds only an opaque `__Host-` cookie (Secure, HttpOnly,
  SameSite=Lax). The access token is verified and discarded.
- Sessions end at the configured limit, token expiry, 15 idle minutes, sign-out
  or gateway restart, and when the approver grant is removed. Revoking someone at
  the identity provider takes effect at their next sign-in, so remove the grant
  and restart for an immediate cut-off.
- A decision needs the exact origin, a two-minute CSRF token bound to person,
  plan and digest, and a tick box for high-risk approvals. It then passes the
  same checks as every other approval: no self-approval, one decision, unchanged
  plan, writes enabled.
- Text from servers is escaped, and invisible or direction-changing characters
  are shown as codes, so a diff cannot disguise itself.
- AI clients cannot use it: bearer tokens are not accepted, and it is absent from
  the MCP tools and OpenAPI.

If a decision page says it expired, open the plan again. To turn the dashboard
off, remove the `dashboard` section and restart.

## Check it locally

`PYTHONPATH=src python ci/dashboard-fixture/serve.py` starts the real dashboard on
`http://localhost:8765/dashboard` with synthetic people and servers. Opening
`/fixture/plan` creates a plan to review. Automated tests: `tests/test_dashboard.py`.
The flow against a real identity provider has not been tested.
