"""Only the typed and grant-filtered MCP operations are exposed."""
import asyncio
from types import SimpleNamespace

from ssh_mcp_bridge.api.mcp_server import create_mcp_server
from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.models.config import Config, HostConfig
from ssh_mcp_bridge.models.policy import Grant
from ssh_mcp_bridge.services.mcp_service import McpService
from ssh_mcp_bridge.storage.state import StateStore


def test_local_grants_filter_tools_and_hosts(tmp_path, monkeypatch):
    host = HostConfig(name="one", host="fixture.invalid", username="fixture",
                      private_key_path="/private/one", host_key_fingerprint="SHA256:" + "A"*43)
    config = Config(hosts=[host], grants=[Grant("local-stdio", "one", "viewer", (
        "host.health", "system.inventory", "files.read"))])
    mgr = SshSessionManager(config)
    calls = []

    def execute(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(exit_status=0, output="untrusted output")

    monkeypatch.setattr(mgr, "_get_or_create_session", lambda alias: SimpleNamespace(execute_command=execute))
    service = McpService(mgr, StateStore(tmp_path / "state" / "state.db"))
    mcp = create_mcp_server(service)

    async def exercise():
        assert {t.name for t in await mcp.list_tools()} == {
            "list_hosts", "host_health", "system_inventory", "stat_remote_path",
            "list_remote_directory", "download_file", "job_status", "cancel_job"}
        result = await mcp.call_tool("host_health", {"host": "one", "check": "uptime"})
        job = result.structured_content
        for _ in range(100):
            status = await mcp.call_tool("job_status", {"job_id": job["id"]})
            if status.structured_content["state"] not in {"queued", "running"}:
                break
            await asyncio.sleep(0.01)
        assert status.structured_content["state"] == "succeeded"
        config.grants.clear()
        assert {t.name for t in await mcp.list_tools()} == {"list_hosts"}

    asyncio.run(exercise())
    service.jobs.stop()
    assert calls == ["/usr/bin/uptime"]
