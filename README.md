# MCPZ — MCP for VPS via SSH

**Your Servers. One MCP.**

MCPZ is a self-hosted, vendor-independent MCP gateway for centralized VPS management over SSH. Connect an MCP-compatible AI client to one gateway and manage registered servers without handing private SSH keys to the client.

> **Release candidate, not yet run on a real server.** Everything here was tested on disposable local targets. Read the [open items](docs/RELEASE_EVIDENCE.md) and follow the [staged rollout](docs/DEPLOYMENT.md).

## What it does

| Area | Available |
| --- | --- |
| Reads | Health, inventory, logs, scoped files, packages, services, Docker, Compose, Nginx, certificates, Git |
| Approved changes | Packages and services, Docker Engine and resources, Compose projects, Nginx sites, certificates, pinned Git revisions, file replacement, key rotation |
| Approval | Server-calculated plan with diff, decided by a second person in the dashboard, applied once |
| Recovery | Automatic rollback where possible, emergency stop, audit, backup and restore |

There is no tool for arbitrary commands. Each server also keeps its own root-owned allowlist.

MCPZ does not run an LLM and does not require an OpenAI API key. Compatibility depends on the client being able to connect to custom MCP servers and invoke the required tools.

## Development setup

Use an isolated development machine or disposable environment. Do not configure real production credentials at this stage.

```sh
git clone https://github.com/alyeaaah/mcpz.git
cd mcpz
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
mcpz --version
mcpz --help
```

For automated tests:

```sh
python -m pip install pytest pytest-asyncio
python -m pytest
```

Build the local container image without running it:

```sh
docker build -t mcpz:dev .
docker run --rm mcpz:dev --version
```

No MCPZ image or package publication is configured. Do not use `pip install mcpz` or pull a similarly named image from a registry. Install from this repository only. The original internal Python package `ssh_mcp_bridge` and legacy CLI entry point are retained for compatibility. 

## Architecture

```text
MCP-compatible AI client
         |
  Authenticated HTTPS / MCP
         |
        MCPZ
   Policy + approval + SSH manager
         |
   Registered SSH targets
```

One central gateway is intended to run using Docker Compose. No extra management agent is required on each target, and no privileged container or Docker socket is intended for the gateway.

## Documentation

- [Deployment and staged rollout](docs/DEPLOYMENT.md)
- [Release evidence and open items](docs/RELEASE_EVIDENCE.md)
- [Typed target operations](docs/TARGET_OPERATIONS.md) and [target setup](docs/LEAST_PRIVILEGE.md)
- [Operator dashboard](docs/DASHBOARD.md) and [approval gate](docs/APPROVAL_GATE.md)
- [Client compatibility](docs/CLIENT_COMPATIBILITY.md)
- [MCPZ foundation and roadmap](docs/MCPZ_FOUNDATION.md)
- [Upstream architecture reference](docs/ARCHITECTURE.md)
- [Upstream configuration reference](docs/CONFIGURATION.md)
- [Upstream security reference](docs/SECURITY.md)
- [Contributing](CONTRIBUTING.md)

The inherited guides and release notes are references only; use the MCPZ documentation for current instructions.

## License and attribution

MCPZ is a fork of [SSH MCP Bridge](https://github.com/shashikanth-gs/mcp-ssh-bridge), created by Shashi Kanth G S and contributors. It retains the original MIT [LICENSE](LICENSE), [contributors](CONTRIBUTORS.md), and commit history.

Upstream baseline: `1a7c3393aac1224d659331359e8d7d5c73510d85` (v2.2.0).
