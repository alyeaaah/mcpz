# MCP client compatibility

MCPZ speaks MCP Streamable HTTP at `https://<gateway>/mcp` and accepts OAuth
bearer tokens. It needs no OpenAI or other model API key. Results distinguish the initial 2027-01-01 developer-machine run from the
validated staging batch [53179696842](https://github.com/alyeaaah/mcpz/actions/runs/53179696842)
(commit `e440a3df50c6b4ef239aa0767b54a7e8ec1d53f6`, subsequently merged
into main in PR #44) and the 2027-01-02 cloud recheck. All used verified TLS
and synthetic tokens. They do not establish real identity-provider sign-in.

| Client | Version | Connect and discover | Read | Plan, human approval, job polling |
| --- | --- | --- | --- | --- |
| FastMCP Python client | 4.1.2 / MCP SDK 2.2.0 | Passed (batch + local) | Passed | Passed (dashboard fixture) |
| MCP Inspector CLI | 2.21.0 | Passed (initial run only) | Passed (initial run) | Passed (initial run) |
| Gemini CLI | 0.74.1 | Passed | Not tested | Not tested |
| Claude Code | 2.0.15 | Passed | Not tested | Not tested |
| ChatGPT custom connector | – | Not tested | Not tested | Not tested |
| Claude custom connector (web) | – | Not tested | Not tested | Not tested |

Why some cells are not tested:

- **Gemini CLI and Claude Code** call tools only through a signed-in model. The
  checks used an empty home directory, so no account or model usage was involved.
- **ChatGPT and Claude connectors** run in the vendor's cloud. They need an
  eligible workspace, a public HTTPS endpoint and a real identity provider, none
  of which exist in development.
- **Interactive sign-in** of any client against a real provider. Discovery
  metadata (RFC 9728) was verified; clients were given a signed test token.

Treat "not tested" as unsupported until someone completes the steps below.

## Reproduce

```bash
PYTHONPATH=src python ci/interop_smoke.py
```

With the optional clients, install the pinned versions in an empty directory and
pass it. `--claude` takes the path of an installed Claude Code.

```bash
npm install --prefix ./clients --ignore-scripts @modelcontextprotocol/inspector@2.21.0 @google/gemini-cli@0.74.1
```

```bash
PYTHONPATH=src python ci/interop_smoke.py --clients ./clients --claude "$(command -v claude)"
```

The same run checks that operator, expired and wrong-scope tokens are refused,
that no approval tool is offered, that an authenticated viewer can read but
cannot discover or directly call the write tool, and that planning alone starts
no job. The loopback-only Python fixture ignores environment proxies while
retaining certificate verification; this does not change production transport. The SSH
target is synthetic there; `ci/operations-fixture` covers a real one.

## Connect a client

1. Set up [remote authentication](REMOTE_AUTH.md). The identity provider must
   support how the client registers: dynamic registration, client metadata
   documents, or a client you register in advance. MCPZ does not proxy sign-in.
2. Add the browser origin of a web client to `cors_origins` if it needs one.
3. Give the signed-in subject a `viewer` grant first. Add `operator` grants only
   after the read-only stage in [the rollout runbook](DEPLOYMENT.md).
4. In the client, add a custom MCP server with URL `https://<gateway>/mcp`.
5. Check: `list_hosts` shows only granted servers, a read works, a `plan_*` tool
   returns a pending plan, and nothing runs until a different person approves it
   in the [dashboard](DASHBOARD.md). Then `job_status` shows the result.

To record a new result, add the client's exact version, date and outcome to the
table. To disconnect a client, remove its grants and restart, and revoke it at
the identity provider.

## Owner-led UAT sign-off (Refs #25)

Run against an explicitly approved isolated gateway and disposable target only.
Do not use a real managed server for connector acceptance. Do not log bearer
tokens, actual target names, private endpoints, keys or screenshots containing
secrets.

For each eligible client, record date, client/version or workspace edition,
identity-provider registration method, and PASS/FAIL/unavailable reason for:

- Interactive OAuth discovery, consent and login; wrong audience/scope rejected.
- Viewer sees only assigned aliases, performs a read, cannot plan a write.
- Separate operator can plan a reversible change; no target job before approval.
- Different human approves exact plan in dashboard; original operator polls
  final status. Explicit rejection and replay leave target unchanged.
- Revocation, disconnect, and removal of temporary permissions.

Use one disposable service or container as the write target; restore its initial
state and revoke temporary credentials after each session. Record sanitized
results in issue #25. If no account, public HTTPS hostname or real provider is
available, mark the affected client unsupported/unverified, not passed. No
model-provider API key is required by MCPZ itself.
