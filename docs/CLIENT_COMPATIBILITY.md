# MCP client compatibility

MCPZ speaks MCP Streamable HTTP at `https://<gateway>/mcp` and accepts OAuth
bearer tokens. It needs no OpenAI or other model API key. Results below are from
2027-01-01, with MCPZ built from this repository, FastMCP 4.1.2 and the MCP
Python SDK 2.2.0, over verified TLS with a synthetic identity provider.

| Client | Version | Connect and discover | Read | Plan, human approval, job polling |
| --- | --- | --- | --- | --- |
| FastMCP Python client | 4.1.2 | Passed | Passed | Passed |
| MCP Inspector CLI | 2.21.0 | Passed | Passed | Passed |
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
that no approval tool is offered, and that planning alone starts no job. The SSH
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
