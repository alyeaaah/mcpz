"""#26: MCP client → gateway → human approval → SSH → root helper → live service, plus attacks."""
import asyncio
import json
import re
import resource
import ssl
import time
from concurrent.futures import ThreadPoolExecutor

import paramiko
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.exceptions import ToolError
from https_gateway import gateway

from harness import ALIAS
from smoke_nginx import CONFIG, fetch
from ssh_mcp_bridge.core.ssh_session import fingerprint
from ssh_mcp_bridge.models.config import HostConfig
from ssh_mcp_bridge.models.operations import TARGET_OPERATIONS
from ssh_mcp_bridge.models.policy import Grant


def main():
    pin = fingerprint(paramiko.HostKeys("/keys/known_hosts")["fixture"]["ssh-ed25519"])
    host = HostConfig(name=ALIAS, host="fixture", username="mcpz-agent", private_key_path="/keys/privileged",
                      host_key_fingerprint=pin, privileged_operations=True)
    writes = tuple(name for name, spec in TARGET_OPERATIONS.items() if spec.writes)
    grants = [Grant("oidc:assistant", ALIAS, "operator", (*TARGET_OPERATIONS, "host.health")), Grant("oidc:person", ALIAS, "approver", writes),
              Grant("oidc:viewer", ALIAS, "viewer", ("services.list",))]
    with gateway([host], grants, signer="/keys/approval-signer.pem") as site:
        def call(tool, subject="assistant", **args):
            async def run():
                transport = StreamableHttpTransport(site.base + "/mcp", headers={"Authorization": "Bearer " + site.token(subject)},
                                                    verify=ssl.create_default_context(cafile=str(site.pem)))
                async with Client(transport) as client:
                    return (await client.call_tool(tool, args)).structured_content
            return asyncio.run(run())

        def refused(tool, **args):
            try:
                result = call(tool, **args)
            except ToolError as error:
                assert "PRIVATE" not in str(error) and "/keys" not in str(error)
                return str(error)
            raise AssertionError(f"{tool} accepted {args}: {result}")

        def finish(job):
            for _ in range(600):
                status = call("job_status", job_id=job)
                if status["state"] not in {"queued", "running"}:
                    return status
                time.sleep(0.1)
            raise AssertionError("job did not finish")

        person = site.operator("person")
        if call("nginx_sites", host=ALIAS)["active"] != "active":
            plan = call("plan_services_change", host=ALIAS, args={"service": "nginx.service", "action": "start"})
            assert finish(site.decide(person, plan["plan"]["id"]))["state"] == "succeeded"
        site_args = {"action": "put", "site": "e2e", "config": {**CONFIG, "domain": "e2e.example.test"}}
        plan = call("plan_nginx_site", host=ALIAS, args=site_args)
        assert fetch("e2e.example.test")[1] != "app e2e.example.test"
        # Keep one genuine approval form and send it twice.
        address = f"/dashboard/plans/{plan['plan']['id']}"
        page = person.get(address).text
        form = {**dict(re.findall(r'type="hidden" name="(csrf|digest)" value="([^"]+)"', page[page.index("<main"):])),
                "decision": "approve", "reviewed": "yes"}
        first = person.post(address + "/decision", data=form, headers={"Origin": site.base})
        assert first.status_code == 303, first.status_code
        assert finish(first.headers["location"].rsplit("/", 1)[-1])["state"] == "succeeded"
        assert fetch("e2e.example.test") == (200, "app e2e.example.test")
        print("End to end: client plan, dashboard approval and signed SSH apply changed the live site")

        # The same approval cannot run twice, and a viewer cannot plan.
        def jobs():
            with site.service.state.transaction() as conn:
                return conn.execute("SELECT count(*) FROM jobs WHERE plan_id IS NOT NULL").fetchone()[0]
        before = jobs()
        replay = person.post(address + "/decision", data=form, headers={"Origin": site.base})
        assert replay.status_code >= 400 and jobs() == before, (replay.status_code, before, jobs())
        refused("plan_nginx_site", subject="viewer", host=ALIAS, args=site_args)
        for tool, args in (("services_list", {"host": "other"}), ("plan_services_change", {"host": ALIAS, "args": {"service": "ssh.service; id", "action": "stop"}}),
                           ("plan_packages_change", {"host": ALIAS, "args": {"action": "install", "packages": ["-oDebug=1"]}}),
                           ("plan_git_fetch", {"host": ALIAS, "args": {"repository": "app", "branch": "--upload-pack=id"}}),
                           ("plan_nginx_site", {"host": ALIAS, "args": {**site_args, "config": {**site_args["config"], "upstream": "169.254.169.254:80"}}}),
                           ("plan_nginx_site", {"host": ALIAS, "args": {**site_args, "config": {**site_args["config"], "domain": "x.test;include /etc/shadow"}}}),
                           ("execute_command", {"host": ALIAS, "command": "id"})):
            refused(tool, **args)
        # Even with the agent's key, SSH offers no shell, SFTP or forwarding.
        client = paramiko.SSHClient()
        client.load_host_keys("/keys/known_hosts")
        client.connect("fixture", username="mcpz-agent", key_filename="/keys/privileged", allow_agent=False, look_for_keys=False)
        _, out, _ = client.exec_command("id; cat /etc/shadow")
        assert out.channel.recv_exit_status() != 0 and b"uid=" not in out.read()
        for attempt in (client.open_sftp, lambda: client.get_transport().open_channel("direct-tcpip", ("127.0.0.1", 22), ("127.0.0.1", 1))):
            try:
                attempt()
                raise AssertionError("SSH channel was allowed")
            except (paramiko.SSHException, EOFError):
                pass
        client.close()
        print("End to end: replay, role, host, injection, raw SSH, SFTP and forwarding attempts refused")

        # Emergency stop between planning and approval.
        plan = call("plan_nginx_site", host=ALIAS, args={"action": "disable", "site": "e2e", "config": None})
        stop = site.service.state.path.parent / "STOP_WRITES"
        stop.touch(mode=0o600)
        try:
            site.decide(person, plan["plan"]["id"])
            raise SystemExit("emergency stop ignored")
        except AssertionError:
            pass
        assert fetch("e2e.example.test")[0] == 200
        stop.unlink()
        assert finish(site.decide(person, plan["plan"]["id"]))["state"] == "succeeded"

        # Parallel readers: excess load is refused, never queued without bound.
        def reader(_):
            try:
                return bool(call("services_list", host=ALIAS)["services"])
            except ToolError:
                return None
        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=12) as pool:
            outcomes = list(pool.map(reader, range(48)))
        assert outcomes.count(True) >= 4 and all(o in (True, None) for o in outcomes)
        assert call("services_list", host=ALIAS)["services"]
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024
        print(f"End to end: emergency stop held; 48 reads from 12 clients in {time.monotonic() - started:.1f}s "
              f"({outcomes.count(True)} served, {outcomes.count(None)} refused by limits); peak {peak} MiB including test clients")
        with site.service.state.transaction() as conn:
            stored = json.dumps([list(map(str, row)) for table in ("plans", "jobs", "audit_events", "approvals")
                                 for row in conn.execute(f"SELECT * FROM {table}")])
        assert "PRIVATE KEY" not in stored and "eyJ" not in stored and "oidc:" not in stored


if __name__ == "__main__":
    main()
