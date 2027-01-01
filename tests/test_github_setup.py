"""Generated GitHub files are pinned, least-privilege and never deploy."""
import re
from pathlib import Path

import pytest
import yaml

from ssh_mcp_bridge import github_setup

EXAMPLE = Path(__file__).resolve().parents[1] / "deploy" / "github"
VALUES = {"repository": "example/app", "project": "app", "compose_file": "compose.yaml", "host": "vps.example.com",
          "host_key": "ssh-ed25519 " + "A" * 68, "deploy_key": "ssh-ed25519 " + "B" * 68 + " mcpz-deploy-app"}


def test_checked_in_example_matches_generator():
    for name, text in github_setup.build(**VALUES).items():
        assert (EXAMPLE / Path(name).name).read_text() == text


def test_workflow_is_manual_pinned_and_least_privilege():
    text = github_setup.build(**VALUES, port=2222)[".github/workflows/verify-deployment.yml"]
    workflow = yaml.safe_load(text)
    assert set(workflow[True]) == {"workflow_dispatch"} and workflow["permissions"] == {}
    assert workflow["jobs"]["validate"]["permissions"] == {"contents": "read"}
    assert "permissions" not in workflow["jobs"]["status"] and workflow["jobs"]["status"]["environment"] == "production"
    steps = [step for job in workflow["jobs"].values() for step in job["steps"]]
    assert all(re.fullmatch(r"[\w/-]+@[a-f0-9]{40}", step["uses"]) for step in steps if "uses" in step)
    # Inputs and secrets reach scripts only as environment variables.
    assert all("${{" not in step.get("run", "") for step in steps)
    assert "StrictHostKeyChecking=yes" in text and "[vps.example.com]:2222 ssh-ed25519" in text and "-p 2222 mcpz-ci@vps" in text


@pytest.mark.parametrize("change", [
    {"host": "x; id"}, {"host_key": "ssh-ed25519 AAA' > x"}, {"repository": "a/b/c"}, {"project": "../x"}, {"port": 0},
    {"deploy_key": "-----BEGIN OPENSSH PRIVATE KEY-----"}, {"compose_file": "$(id).yaml"}])  # pragma: allowlist secret (synthetic example or test fixture)
def test_generator_rejects_unsafe_values(change):
    with pytest.raises(ValueError):
        github_setup.build(**{**VALUES, **change})


def test_cli_writes_new_directory_only(tmp_path, capsys):
    argv = [part for key, value in VALUES.items() for part in ("--" + key.replace("_", "-"), value)]
    assert github_setup.main([*argv, "--output", str(tmp_path / "out")]) == 0
    assert '"sent_to_github": false' in capsys.readouterr().out
    with pytest.raises(SystemExit):
        github_setup.main([*argv, "--output", str(tmp_path / "out")])


@pytest.mark.parametrize(("state", "healthy"), [("running", True), ("exited", False)])
def test_ci_status_prints_only_revision_and_health(monkeypatch, tmp_path, capsys, state, healthy):
    import importlib

    from tests.target_support import load_target
    operations, _ = load_target(monkeypatch, tmp_path, {"projects": {}})
    helper, real = importlib.reload(importlib.import_module("ci_status")), operations.ops_compose.status
    monkeypatch.setattr(helper.ops_compose, "status", lambda args: {
        "project": "app", "revision": "a" * 40, "release": "internal", "containers": [{"state": state, "health": "none", "name": "private"}]})
    assert helper.main(["app"]) == 0
    printed = yaml.safe_load(capsys.readouterr().out)
    assert printed == {"status": "ok", "project": "app", "revision": "a" * 40, "healthy": healthy}
    monkeypatch.setattr(helper.ops_compose, "status", real)
    assert helper.main(["other"]) == 65 and helper.main([]) == 65
