# MCP client compatibility

MCPZ speaks MCP Streamable HTTP at `https://<gateway>/mcp` and accepts OAuth
bearer tokens. It needs no OpenAI or other model API key. Results distinguish the initial 2027-01-01 developer-machine run from the
validated staging batch [53179696842](https://github.com/alyeaaah/mcpz/actions/runs/53179696842)
(commit `e440a3df50c6b4ef239aa0767b54a7e8ec1d53f6`, subsequently merged
into main in PR #44) and the 2027-01-02 cloud rechecks. The successful connections used verified TLS
and synthetic tokens. They do not establish real identity-provider sign-in.

| Client | Version | Connect and discover | Read | Plan, human approval, job polling |
| --- | --- | --- | --- | --- |
| FastMCP Python client | 4.1.2 / MCP SDK 2.2.0 | Passed (batch + local) | Passed | Passed (dashboard fixture) |
| MCP Inspector CLI | 2.21.0 | Passed (initial + local recheck) | Passed | Passed (dashboard fixture) |
| Gemini CLI | 0.74.1 | Passed (local recheck) | Not tested | Not tested |
| Claude Code | 2.0.15 | Passed (local recheck) | Not tested | Not tested |
| Codex CLI (cloud) | 0.172.0-alpha.2 | Unavailable (nested runtime with original fixture) | Not tested | Not tested |
| Codex CLI (Mac) | 0.155.1 | Passed (local signed-token UAT) | Passed | Passed (patched fixture / status annotation) |
| ChatGPT custom connector | – | Not tested | Not tested | Not tested |
| Claude custom connector (web) | – | Not tested | Not tested | Not tested |

Why some cells are not tested:

- **Gemini CLI and Claude Code** call tools only through a signed-in model. The
  checks used an empty home directory, so no account or model usage was involved.
- **Codex CLI** was also attempted via its native app-server MCP status and
  tool-call interfaces; the original self-signed CA-as-server fixture failed
  strict TLS and the cloud nested runtime prevented the complete flow. Mac UAT
  with the corrected local fixture passed. See the recheck below.
- **ChatGPT and Claude connectors** run in the vendor's cloud. They need an
  eligible workspace, a reachable HTTPS endpoint (or approved supported private
  tunnel) and a real identity provider, none of which were set up for this test.
- **Interactive sign-in** of any client against a real provider. Discovery
  metadata (RFC 9728) was verified; clients were given a signed test token.

Treat "not tested" as unverified for that client or configuration; it is not a
claim of incompatibility.

## Reproduce

```bash
PYTHONPATH=src python ci/interop_smoke.py
```

With the optional clients, install the pinned versions in an empty directory and
pass it. `--claude` takes the path of an installed Claude Code.

```bash
npm install --prefix ./clients --ignore-scripts \
  @modelcontextprotocol/inspector@2.21.0 @google/gemini-cli@0.74.1 \
  @anthropic-ai/claude-code@2.0.15
```

```bash
PYTHONPATH=src python ci/interop_smoke.py --clients ./clients \
  --claude "$PWD/clients/node_modules/.bin/claude"
```

The same run checks that operator, expired and wrong-scope tokens are refused,
that no approval tool is offered, that an authenticated viewer can read but
cannot discover or directly call the write tool, and that planning alone starts
no job. The loopback-only Python fixture ignores environment proxies while
retaining certificate verification; this does not change production transport. The SSH
target is synthetic there; `ci/operations-fixture` covers a real one.

## Local client recheck (2027-01-02, Refs #25)

Cloud Linux, Python 3.12, exact staging commit `e670b3534d0c7003546eb9e966e11c19574d9c12`
([staging batch 53255642381](https://github.com/alyeaaah/mcpz/actions/runs/53255642381)).
Ran the pinned-client reproduction above with disposable homes, synthetic
identities and signed tokens, a temporary TLS certificate trusted only for the
fixture, and the real loopback MCP gateway with simulated SSH operations. No
model login, model API call, public endpoint, live credentials or actual VPS was
used. The command completed successfully for the four requested fixture clients.

- FastMCP and Inspector: verified connection, tool discovery, typed read of the
  synthetic service, pending plan without a job, separate fixture dashboard
  approval, and polling to `succeeded`.
- OAuth protected-resource discovery: correct local resource metadata; wrong
  audience, missing scope and expired signed tokens denied. FastMCP viewer:
  read succeeded, write-plan tool hidden and direct write call refused without
  creating a plan or job. No AI approval tool was advertised.
- Gemini CLI and Claude Code: verified `mcp list` shows connected over fixture
  TLS, with no model/API call. Their pinned `mcp --help` exposes configuration
  and listing, not a standalone tool-call command; a signed-in model session
  is needed to exercise those clients' read/write conversations.
- Codex CLI: `codex --version` returned `0.172.0-alpha.2`. In isolated temporary
  `HOME` and `CODEX_HOME` directories, an app-server configured with a loopback
  MCP URL and a synthetic bearer-token environment variable reported an HTTP
  transport error during MCP initialization via `mcpServerStatus/list`. The
  direct `mcpServer/tool/call` path requires `thread/start`, which was refused
  by the nested cloud filesystem sandbox (app-server socket directory ownership
  / mode 0700 requirement). Setting private directory permissions and passing
  the fixture CA did not make the test succeed. This is an unavailable/failed
  local environment check, not evidence of a MCPZ protocol incompatibility;
  no sandbox or TLS verification was weakened to continue.

Focused regression: `PYTHONPATH=src python -m pytest -q tests/test_http_security.py
tests/test_application.py tests/test_dashboard.py` (run as one command): 76 passed.
The isolated pytest environment emitted a non-blocking warning for the missing
asyncio fixture-loop configuration option.

Real interactive identity-provider login, signed-in coding-agent tool calls,
ChatGPT and Claude web connector UAT remain unverified. The local tests did not satisfy the original all-client acceptance scope. See
the owner-approved MVP scope below.

## Mac local UAT (2027-01-02, Refs #25)

User-approved Mac test (Apple silicon, Python 3.12.7, Codex CLI `0.155.1`,
ChatGPT subscription sign-in). No API key or real target was used; no persistent
MCP configuration installed. The original fixture certificate was a CA used as
a TLS server leaf; strict Rust TLS rejected it even though Python/Node accepted
it. The fixture now generates a temporary root CA and distinct signed server
leaf. Trust stays scoped to the test, without changing system trust.

Native Codex app-server viewer discovery returned only `list_hosts` and
`services_list`. On the corrected fixture, real model tool-call events confirmed
`services_list` completed and `plan_services_change` completed; DB inspection
confirmed zero jobs existed for the immutable plan before the distinct simulated
human dashboard approval. Codex then correctly requested an additional local tool
approval when polling the previously unannotated `job_status`. Marking the poll
accurately read-only (authorization and ordinary audit unchanged; cancellation
and write tools remain non-read-only) let native `job_status` complete. The
fixture job reached `succeeded`. This evidence used actual Codex with ephemeral
CLI sessions, read-only sandbox, synthetic token environment variable, and the
fixture CA. No live managed endpoint was accessed.

Mac Claude Code `2.1.20` was installed, but signed-in status could not be
confirmed; Gemini CLI was not installed. Their prior cloud connection-only
results remain the limit of verified use. Real OAuth consent and ChatGPT/Claude
web connectors remain untested.

The final Mac retest on 2027-01-02 used the published PR #49 candidate
`e2c8d0cbb822cb82713af8f93bc1628a8d02cd66` (tree
`3f040c8e71e9fa393784b447367e141f697f38ac`) with a clean checkout and no
local patches. Native `services_list`, `plan_services_change`, and `job_status`
all completed. The job status result and fixture database both reported
`succeeded`; no job existed before separate fixture approval. The temporary
fixture and checkout were removed.

## Owner-approved Codex-first MVP scope (Refs #25)

On 2027-01-02 the owner explicitly selected Codex first and authorized work
on #26 after #25 acceptance. The release client requirement is the verified
local Codex CLI approval-gated flow plus FastMCP/Inspector protocol regressions.
This supersedes the original requirement that all eligible model clients
complete authenticated tool calls for the initial MVP. The exact-candidate Mac
UAT above satisfies this revised client scope; it does not authorize real
server access or claim real OAuth consent. Remaining client UAT is deferred
to [#50](https://github.com/alyeaaah/mcpz/issues/50) (Claude Code),
[#51](https://github.com/alyeaaah/mcpz/issues/51) (Gemini CLI), and
[#52](https://github.com/alyeaaah/mcpz/issues/52) (real OAuth, ChatGPT and
Claude web connectors). These are unverified, not dropped compatibility goals.
#26 exact staging release gate and #27 staged rollout remain separate; no real
deployment or external connector configuration has been authorized.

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

## Owner-led UAT sign-off (Refs #25, #50–#52)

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
results in the relevant client acceptance issue (#25 or #50–#52). If no account,
reachable HTTPS endpoint or real provider is available, mark the affected client
unverified, not passed. No
model-provider API key is required by MCPZ itself.
