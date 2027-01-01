"""Private runtime key generation, scoped metadata and offline host pin checks."""

import pytest

from ssh_mcp_bridge.models.policy import PolicyDenied
from ssh_mcp_bridge.storage.keys import KeyStore, verify_host_pin
from ssh_mcp_bridge.storage.state import StateStore


def test_key_generation_distinct_scope_and_no_private_material(tmp_path):
    state = StateStore(tmp_path / "state" / "state.db")
    store = KeyStore(state)
    ssh = store.generate("ssh", "fixture")
    repo = store.generate("repository", "example/deploy")
    ci = store.generate("ci", "example/deploy")
    assert len({r["fingerprint"] for r in (ssh, repo, ci)}) == 3
    for row in (ssh, repo, ci):
        path = store.path(row["id"])
        assert path.stat().st_mode & 0o777 == 0o600
        assert row["public_key"].startswith("ssh-ed25519 ")
        assert path.read_bytes() not in state.path.read_bytes()
        assert "PRIVATE KEY" not in str(row)
    assert store.ssh_key(ssh["id"], "fixture", "pending")["id"] == ssh["id"]
    for key_id, alias in ((ssh["id"], "other"), (repo["id"], "fixture"), (ci["id"], "fixture")):
        with pytest.raises(PolicyDenied):
            store.ssh_key(key_id, alias, "pending")
    store.path(ssh["id"]).chmod(0o644)
    with pytest.raises(ValueError):
        store.ssh_key(ssh["id"], "fixture", "pending")


def test_adopt_and_independent_host_pin(tmp_path):
    first = KeyStore(StateStore(tmp_path / "one" / "state.db"))
    key = first.generate("ssh", "fixture")
    second = KeyStore(StateStore(tmp_path / "two" / "state.db"))
    adopted = second.adopt_ssh(first.path(key["id"]), "fixture")
    assert adopted["fingerprint"] == key["fingerprint"]
    public = tmp_path / "host.pub"
    public.write_text(key["public_key"])
    assert verify_host_pin(public, key["fingerprint"]) == key["fingerprint"]
    with pytest.raises(ValueError, match="mismatch"):
        verify_host_pin(public, "SHA256:" + "A"*43)


def test_no_revocation_until_replacement_verified_and_selected(tmp_path, monkeypatch):
    from ssh_mcp_bridge.core.session_manager import SshSessionManager
    from ssh_mcp_bridge.models.config import Config, HostConfig

    state = StateStore(tmp_path / "state" / "state.db")
    store = KeyStore(state)
    old, new = store.generate("ssh", "fixture"), store.generate("ssh", "fixture")
    store.mark_verified(old["id"])
    host = HostConfig(name="fixture", host="fixture.invalid", username="mcpz-agent",
        private_key_path=str(store.path(old["id"])), host_key_fingerprint="SHA256:"+"A"*43,
        privileged_operations=True)
    manager = SshSessionManager(Config(hosts=[host]))
    manager.key_store = store
    args = {"key_id": old["id"], "replacement_id": new["id"]}
    with pytest.raises(PolicyDenied):
        manager._rotation_fields(host, "key.revoke", args)
    store.mark_verified(new["id"])
    with pytest.raises(PolicyDenied, match="select replacement"):
        manager._rotation_fields(host, "key.revoke", args)
    from dataclasses import replace
    switched = replace(host, private_key_path=str(store.path(new["id"])))
    monkeypatch.setattr(store, "verify_target", lambda *args: (_ for _ in ()).throw(PolicyDenied("New key failed")))
    with pytest.raises(PolicyDenied, match="New key failed"):
        manager._rotation_fields(switched, "key.revoke", args)
    assert store.info(old["id"])["state"] == "active"
