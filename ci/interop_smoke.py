"""Real MCP clients against the real gateway over verified TLS and signed tokens.

The SSH target is synthetic here; ci/operations-fixture covers the real one.
Usage: PYTHONPATH=src python ci/interop_smoke.py [--clients DIR] [--claude PATH]
DIR holds node_modules with the pinned Inspector and Gemini CLI. Clients run with
an empty home directory: no personal account, settings or model call is used.
"""
import argparse
import asyncio
import json
import os
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import ssl
from importlib.metadata import version
from pathlib import Path

import httpx2
from fastmcp import Client
from fastmcp.exceptions import ToolError
from fastmcp.client.transports import StreamableHttpTransport
from https_gateway import ISSUER, gateway

from ssh_mcp_bridge.models.config import HostConfig
from ssh_mcp_bridge.models.policy import Grant

OPERATIONS = ("host.health", "services.list", "services.change")
CHANGE = {"service": "demo.service", "action": "restart"}


def adapt(manager):
    manager.execute_operation = lambda host, operation, args, **_: {"services": [{"service": "demo.service", "active": "active"}]}
    manager.preview_target_operation = lambda host, operation, args: ("a" * 64, {"service": args["service"], "before": "active"})
    manager.execute_approved_operation = lambda *a, **k: {"exit_code": 0, "truncated": False, "summary": {"status": "succeeded"}}


def check_oauth(site):
    """Unauthenticated discovery, and refusal of the wrong kinds of token."""
    context = ssl.create_default_context(cafile=str(site.pem))
    # Only this disposable, loopback fixture is contacted; never inherit a proxy.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))

    def post(token=None):
        request = urllib.request.Request(site.base + "/mcp", data=b"{}", headers={
            "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
            **({"Authorization": "Bearer " + token} if token else {})})
        try:
            return opener.open(request).status, ""
        except urllib.error.HTTPError as error:
            return error.code, error.headers.get("WWW-Authenticate", "")
    status, challenge = post()
    assert status == 401 and "resource_metadata=" in challenge, challenge
    metadata_url = challenge.split('resource_metadata="')[1].split('"')[0]
    assert urlsplit(metadata_url).netloc == urlsplit(site.base).netloc and urlsplit(metadata_url).scheme == "https"
    metadata = json.load(opener.open(metadata_url))
    assert metadata["resource"] == site.base + "/mcp" and metadata["authorization_servers"] == [ISSUER + "/"]
    for bad in (site.token("assistant", "operator", "mcpz:approve"), site.token("assistant", scope="other"), site.token("assistant", lifetime=-60)):
        assert post(bad)[0] in {401, 403}
    print("oauth: RFC 9728 discovery works; operator, scope-less and expired tokens are refused")


def flow(site, name, call):
    """Discover, read, plan, have a person approve in the dashboard, then poll."""
    tools = call("tools/list", None, {})
    assert {"services_list", "plan_services_change", "job_status"} <= set(tools), tools
    assert not any("approve" in tool or "packages" in tool for tool in tools), tools
    assert "demo.service" in json.dumps(call("tools/call", "services_list", {"host": "web"}))
    plan = call("tools/call", "plan_services_change", {"host": "web", "args": CHANGE})
    plan_id = plan["plan"]["id"]
    with site.service.state.transaction() as conn:
        assert conn.execute("SELECT count(*) FROM jobs WHERE plan_id=?", (plan_id,)).fetchone()[0] == 0
    browser = site.operator("person")
    job = site.decide(browser, plan_id)
    browser.close()
    for _ in range(50):
        status = call("tools/call", "job_status", {"job_id": job})
        if status["state"] not in {"queued", "running"}:
            break
        time.sleep(0.1)
    assert status["state"] == "succeeded", status
    print(f"{name}: discovery, read, pending plan, human approval and job polling passed")


def python_client(site):
    def call(method, tool, args, subject="assistant"):
        async def run():
            context = ssl.create_default_context(cafile=str(site.pem))
            transport = StreamableHttpTransport(
                site.base + "/mcp", headers={"Authorization": "Bearer " + site.token(subject)},
                httpx_client_factory=lambda **kwargs: httpx2.AsyncClient(verify=context, trust_env=False, **kwargs),
            )
            async with Client(transport) as client:
                if method == "tools/list":
                    return [tool.name for tool in await client.list_tools()]
                return (await client.call_tool(tool, args)).structured_content
        return asyncio.run(run())
    # Check an authenticated viewer before any operator plan is created.
    viewer_tools = call("tools/list", None, {}, "viewer")
    assert "services_list" in viewer_tools and not any(tool.startswith("plan_") for tool in viewer_tools)
    assert "demo.service" in json.dumps(call("tools/call", "services_list", {"host": "web"}, "viewer"))
    with site.service.state.transaction() as conn:
        before = tuple(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in ("plans", "jobs"))
    try:
        call("tools/call", "plan_services_change", {"host": "web", "args": CHANGE}, "viewer")
    except ToolError:
        pass
    else:
        raise AssertionError("viewer obtained a write plan")
    with site.service.state.transaction() as conn:
        assert tuple(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in ("plans", "jobs")) == before
    print("viewer: authorized read succeeded; write tool hidden and direct call refused")
    flow(site, f"FastMCP {version('fastmcp')} / MCP Python SDK {version('mcp')}", call)


def isolated(site, home, token):
    return {"PATH": os.environ["PATH"], "HOME": home, "NODE_EXTRA_CA_CERTS": str(site.pem), "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1",
            "DISABLE_AUTOUPDATER": "1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "MCPZ_TEST_TOKEN": token, "NO_COLOR": "1", "CI": "1"}


def run(command, env, home, token):
    result = subprocess.run(command, env=env, cwd=home, capture_output=True, text=True, timeout=90, stdin=subprocess.DEVNULL)
    output = (result.stdout + "\n" + result.stderr).replace(token, "[redacted]")
    return result.returncode, result.stdout, output


def inspector(site, binary):
    token = site.token("assistant")
    with tempfile.TemporaryDirectory() as home:
        env = isolated(site, home, token)
        found = run([binary, "--cli", "--version"], env, home, token)[1].strip()

        def call(method, tool, args):
            command = [binary, "--cli", "--server-url", site.base + "/mcp", "--transport", "http", "--header", f"Authorization: Bearer {token}",
                       "--method", method]
            if tool:
                command += ["--tool-name", tool]
                for key, value in args.items():
                    command += ["--tool-arg", f"{key}={value if isinstance(value, str) else json.dumps(value)}"]
            code, stdout, output = run(command, env, home, token)
            assert code == 0, output
            payload = json.loads(stdout)
            payload = payload.get("result", payload)
            if method == "tools/list":
                return [tool["name"] for tool in payload["tools"]]
            return payload.get("structuredContent") or json.loads(payload["content"][0]["text"])
        flow(site, f"MCP Inspector {found} CLI", call)


def connection_only(site, label, binary, prepare):
    """Coding agents connect and discover without an account; tool calls need their model."""
    token = site.token("assistant")
    with tempfile.TemporaryDirectory() as home:
        env = isolated(site, home, token)
        found = run([binary, "--version"], env, home, token)[1].strip()
        command = prepare(home, site.base + "/mcp", token, env)
        output = run(command, env, home, token)[2]
        assert "mcpz" in output and "connected" in output.lower() and "disconnected" not in output.lower() and "failed" not in output.lower(), output
    print(f"{label} {found}: connected over TLS with a signed token (connection only)")


def prepare_claude(binary):
    def prepare(home, url, token, env):
        code, _, output = run([binary, "mcp", "add", "--scope", "user", "--transport", "http", "mcpz", url, "--header",
                               "Authorization: Bearer " + token], env, home, token)
        assert code == 0, output
        return [binary, "mcp", "list"]
    return prepare


def prepare_gemini(binary):
    def prepare(home, url, token, _env):
        settings = Path(home) / ".gemini"
        settings.mkdir(exist_ok=True)
        (settings / "settings.json").write_text(json.dumps({"mcpServers": {"mcpz": {
            "httpUrl": url, "headers": {"Authorization": "Bearer $MCPZ_TEST_TOKEN"}}}, "privacy": {"usageStatisticsEnabled": False}}))
        (settings / "trustedFolders.json").write_text(json.dumps({str(Path(home).resolve()): "TRUST_FOLDER", home: "TRUST_FOLDER"}))
        return [binary, "mcp", "list"]
    return prepare


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clients", type=Path)
    parser.add_argument("--claude")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as keys:
        key = Path(keys).resolve() / "web"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        host = HostConfig(name="web", host="web.invalid", username="mcpz-agent", private_key_path=str(key),
                          host_key_fingerprint="SHA256:" + "A" * 43, privileged_operations=True)
        grants = [Grant("oidc:assistant", "web", "operator", OPERATIONS), Grant("oidc:person", "web", "approver", ("services.change",)),
                  Grant("oidc:viewer", "web", "viewer", ("services.list",))]
        with gateway([host], grants, adapt=adapt) as site:
            check_oauth(site)
            python_client(site)
            if options.clients:
                binaries = options.clients.resolve() / "node_modules" / ".bin"
                inspector(site, str(binaries / "mcp-inspector"))
                connection_only(site, "Gemini CLI", str(binaries / "gemini"), prepare_gemini(str(binaries / "gemini")))
            if options.claude:
                connection_only(site, "Claude Code", options.claude, prepare_claude(options.claude))


if __name__ == "__main__":
    main()
