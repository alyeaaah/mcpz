# MCPZ — MCP for VPS via SSH

**Your Servers. One MCP.**

MCPZ is a self-hosted, vendor-independent MCP gateway for centralized VPS management over SSH. Connect an MCP-compatible AI client to one gateway and manage registered servers without handing private SSH keys to the client.

> **Development baseline, not production-ready.** This fork starts from SSH MCP Bridge v2.2.0. SSH host verification, command approvals, authorization boundaries, secret protection, output limits and live client compatibility must be hardened and validated before exposing it to remote clients or managing production.

## Current baseline vs target

| Capability | Inherited baseline | MCPZ MVP target |
| --- | --- | --- |
| MCP | STDIO and Streamable HTTP | ChatGPT, Claude, Gemini-compatible clients tested |
| Multi-VPS | Configured host aliases, SSH execution | Restricted per-server identities and permission policies |
| System and packages | Generic SSH command execution | Health, logs, safe package and service tools |
| Docker | SSH command execution | Engine/Compose installation, containers, images, logs, networks, volumes |
| Nginx and SSL | SSH command execution | Config preview, test, rollback, reload, certificates |
| SSH and deployment | Configured credentials, SFTP | Dedicated keys, deployment keys, Git and CI/CD setup |
| Security | Existing HTTP authentication | Strict host verification, human approval, sanitized audit, emergency stop |
| Dashboard | Not included | Basic server registry, approvals and execution history |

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

No MCPZ image or package publication is configured. Do not use `pip install mcpz` or pull a similarly named image from a registry. Install from this repository only. The original internal Python package `ssh_mcp_bridge` and legacy CLI entry point are retained for compatibility. The inherited version stays at 2.2.0 until MCPZ defines its own release version.

## Architecture

```text
MCP-compatible AI client
         |
  Authenticated HTTPS / MCP
         |
        MCPZ
   Policy + SSH manager (policy improvements planned)
         |
   Registered SSH targets
```

One central gateway is intended to run using Docker Compose. No extra management agent is required on each target, and no privileged container or Docker socket is intended for the gateway.

## Documentation

- [MCPZ foundation and roadmap](docs/MCPZ_FOUNDATION.md)
- [Upstream architecture reference](docs/ARCHITECTURE.md)
- [Upstream configuration reference](docs/CONFIGURATION.md)
- [Upstream security reference](docs/SECURITY.md)
- [Contributing](CONTRIBUTING.md)

The inherited guides and release notes are references only; use the MCPZ documentation for current instructions.

## License and attribution

MCPZ is a fork of [SSH MCP Bridge](https://github.com/shashikanth-gs/mcp-ssh-bridge), created by Shashi Kanth G S and contributors. It retains the original MIT [LICENSE](LICENSE), [contributors](CONTRIBUTORS.md), and commit history.

Upstream baseline: `1a7c3393aac1224d659331359e8d7d5c73510d85` (v2.2.0).
