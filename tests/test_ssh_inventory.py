"""Synthetic SSH handshakes: verify the pin before sending authentication."""
import socket
import threading
from dataclasses import replace

import paramiko
import pytest

from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.core.ssh_session import SshConnectionError, SshSession, fingerprint
from ssh_mcp_bridge.models.config import Config, HostConfig, load_config


def host(**changes):
    return replace(HostConfig(name="one", host="fixture.invalid", username="fixture",
                              private_key_path="/private/one", host_key_fingerprint="SHA256:" + "A"*43),
                   **changes)


def test_alias_discovery_and_unknown_alias(monkeypatch):
    from ssh_mcp_bridge.models.policy import Grant
    manager = SshSessionManager(Config(hosts=[host(description="hidden"),
        host(name="two", private_key_path="/private/two"),
        host(name="three", private_key_path="/private/three")], grants=[
            Grant("local-stdio", name, "viewer", ("host.health",))
            for name in ("one", "two", "three")]))
    from ssh_mcp_bridge.storage.identity import current_subject
    token = current_subject.set("local-stdio")
    try:
        assert manager.list_hosts() == [{"name": "one"}, {"name": "two"}, {"name": "three"}]
    finally:
        current_subject.reset(token)
    monkeypatch.setattr(SshSession, "connect", lambda self: pytest.fail("Unexpected SSH"))
    with pytest.raises(ValueError, match="Raw commands are disabled"):
        manager.execute_command("fixture.invalid", "test")


@pytest.mark.parametrize("fields", [
    {"name": "bad/name"}, {"host": "ssh://fixture.invalid"}, {"port": True},
    {"port": 65536}, {"username": ""}, {"private_key_path": "relative"},  # pragma: allowlist secret (synthetic invalid path)
    {"host_key_fingerprint": ""}, {"host_key_fingerprint": "SHA256:" + "B"*43},
])
def test_malformed_entry(fields):
    with pytest.raises(ValueError):
        host(**fields)


def test_duplicate_alias_and_key_path():
    with pytest.raises(ValueError, match="Duplicate host alias"):
        Config(hosts=[host(), host(private_key_path="/private/two")])
    with pytest.raises(ValueError, match="distinct private key"):
        Config(hosts=[host(), host(name="two")])


@pytest.mark.parametrize("yaml_text", [
    "hosts: [{name: one}]", "inventory_version: 2\nhosts: []",
    "inventory_version: true\nhosts: []", "hosts: []\nhosts: []",
    "inventory_version: 1\nhosts: [{name: one, password: placeholder}]",
])
def test_malformed_yaml(tmp_path, yaml_text):
    path = tmp_path / "inventory.yaml"
    path.write_text(yaml_text)
    with pytest.raises(ValueError):
        load_config(path)


class FixtureServer(paramiko.ServerInterface):
    def __init__(self, expected):
        self.expected = expected
        self.auth_attempts = []

    def check_auth_publickey(self, username, key):
        self.auth_attempts.append((username, fingerprint(key)))
        return (paramiko.AUTH_SUCCESSFUL if key == self.expected and username == "fixture"
                else paramiko.AUTH_FAILED)


@pytest.mark.parametrize("pin_case", ["correct", "wrong", "rotated"])
def test_real_ssh_host_key_precedes_authentication(tmp_path, pin_case):
    server_key = paramiko.RSAKey.generate(2048)
    client_key = paramiko.RSAKey.generate(2048)
    keyfile = tmp_path / "client"
    client_key.write_private_key_file(str(keyfile))
    pin = fingerprint(server_key if pin_case == "correct" else paramiko.RSAKey.generate(2048))
    fixture = FixtureServer(client_key)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)
        port = listener.getsockname()[1]
        finished = threading.Event()

        def serve():
            conn, _ = listener.accept()
            with paramiko.Transport(conn) as transport:
                transport.add_server_key(server_key)
                try:
                    transport.start_server(server=fixture)
                    finished.wait(5)
                except (paramiko.SSHException, EOFError, OSError):
                    pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        session = SshSession(host(host="127.0.0.1", port=port, private_key_path=str(keyfile),
                                  host_key_fingerprint=pin))
        try:
            if pin_case == "correct":
                session.connect()
                assert session.connected
                assert fixture.auth_attempts == [("fixture", fingerprint(client_key))]
            else:
                with pytest.raises(SshConnectionError, match="SSH trust or protocol error"):
                    session.connect()
                assert not fixture.auth_attempts
                assert session.client is None
        finally:
            session.close()
            finished.set()
            thread.join(6)
        assert not thread.is_alive()


def test_duplicate_key_material_prevents_startup(tmp_path):
    key = paramiko.RSAKey.generate(2048)
    first, second = tmp_path / "first", tmp_path / "second"
    for path in (first, second):
        key.write_private_key_file(str(path))
    manager = SshSessionManager(Config(hosts=[host(private_key_path=str(first)),
        host(name="two", private_key_path=str(second))]))
    with pytest.raises(ValueError, match="distinct SSH key material"):
        manager.start()
    assert not manager.running


def test_insecure_key_file_rejected_before_network(tmp_path, monkeypatch):
    key = paramiko.RSAKey.generate(2048)
    path = tmp_path / "client"
    key.write_private_key_file(str(path))
    path.chmod(0o644)
    monkeypatch.setattr(paramiko.SSHClient, "connect", lambda *a, **kw: pytest.fail("Unexpected SSH"))
    with pytest.raises(SshConnectionError):
        SshSession(host(private_key_path=str(path))).connect()


def test_real_dual_streams_exceed_window_without_deadlock(tmp_path):
    server_key = paramiko.RSAKey.generate(2048)
    client_key = paramiko.RSAKey.generate(2048)
    keyfile = tmp_path / "client"
    client_key.write_private_key_file(str(keyfile))

    class OutputServer(FixtureServer):
        def check_channel_request(self, kind, chanid):
            return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

        def check_channel_exec_request(self, channel, command):
            def send():
                try:
                    for _ in range(48):
                        channel.sendall(b"a"*32768)
                        channel.sendall_stderr(b"b"*32768)
                    channel.send_exit_status(0)
                    channel.shutdown_write()
                finally:
                    channel.close()
            threading.Thread(target=send, daemon=True).start()
            return True

    done = threading.Event()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)
        port = listener.getsockname()[1]

        def serve():
            conn, _ = listener.accept()
            with paramiko.Transport(conn) as transport:
                transport.add_server_key(server_key)
                transport.start_server(server=OutputServer(client_key))
                channel = transport.accept(5)
                if channel is not None:
                    done.wait(10)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        session = SshSession(host(host="127.0.0.1", port=port, private_key_path=str(keyfile),
                                  host_key_fingerprint=fingerprint(server_key)))
        try:
            result = session.execute_command("/bin/true", timeout=8)
            assert result.exit_status == 0 and result.truncated
            assert len(result.output) <= 65537
        finally:
            session.close()
            done.set()
            thread.join(10)
        assert not thread.is_alive()
