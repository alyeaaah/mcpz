"""Bounded noninteractive SSH result tests with synthetic channels."""
import threading
from types import SimpleNamespace

import pytest

from ssh_mcp_bridge.core.ssh_session import OutcomeUnknown, SshSession


class FakeChannel:
    def __init__(self, out=b"done", err=b"", status=0, stall=False):
        self.out, self.err, self.status = out, err, status
        self.stall, self.closed = stall, False

    def settimeout(self, _timeout): pass
    def exec_command(self, _command): pass
    def shutdown_write(self): pass
    def recv_ready(self): return bool(self.out)
    def recv_stderr_ready(self): return bool(self.err)
    def recv(self, size):
        data, self.out = self.out[:size], self.out[size:]
        return data

    def recv_stderr(self, size):
        data, self.err = self.err[:size], self.err[size:]
        return data

    def exit_status_ready(self): return not self.stall
    def recv_exit_status(self): return self.status
    def close(self): self.closed = True


def make_session(channel, mode="exec"):
    session = SshSession(SimpleNamespace(name="one"), execution_mode=mode, disable_pager=False)
    session.connected = True
    session.client = SimpleNamespace(close=lambda: None, get_transport=lambda: SimpleNamespace(
        is_active=lambda: True, open_session=lambda **kw: channel))
    return session


def test_large_dual_streams_drain_with_caps():
    channel = FakeChannel(b"a"*500000, b"b"*500000, 23)
    result = make_session(channel).execute_command("/bin/true")
    assert result.exit_status == 23 and not result.success and result.truncated
    assert len(result.output) <= 65537
    assert not channel.out and not channel.err and channel.closed


def test_timeout_and_unknown_status_close_channel():
    channel = FakeChannel(stall=True)
    with pytest.raises(OutcomeUnknown):
        make_session(channel).execute_command("/bin/true", timeout=0.03)
    assert channel.closed
    channel = FakeChannel(status=-1)
    with pytest.raises(OutcomeUnknown):
        make_session(channel).execute_command("/bin/true")
    assert channel.closed


def test_cancel_and_shell_rejected():
    event = threading.Event()
    channel = FakeChannel(stall=True)
    timer = threading.Timer(0.03, event.set)
    timer.start()
    try:
        with pytest.raises(OutcomeUnknown):
            make_session(channel).execute_command("/bin/true", cancel=event)
    finally:
        timer.join()
    assert channel.closed
    with pytest.raises(ValueError, match="Shared shell"):
        make_session(FakeChannel(), mode="shell").execute_command("/bin/true")


def test_service_rejects_raw_command_without_logging_or_ssh(caplog, tmp_path):
    from ssh_mcp_bridge.models.policy import PolicyDenied
    from ssh_mcp_bridge.services.mcp_service import McpService
    from ssh_mcp_bridge.storage.identity import current_subject
    from ssh_mcp_bridge.storage.state import StateStore
    secret_command = "deploy --token service-secret"  # pragma: allowlist secret (synthetic example or test fixture)
    manager = SimpleNamespace(config=SimpleNamespace(get_host=lambda host: SimpleNamespace(name=host)))
    service = McpService(manager, StateStore(tmp_path / "private" / "state.db"))
    reset = current_subject.set("verified-test")
    try:
        with caplog.at_level("INFO"), pytest.raises(PolicyDenied):
            service.execute_command("test-host", secret_command)
    finally:
        current_subject.reset(reset)
        service.jobs.stop()
    assert secret_command not in caplog.text
