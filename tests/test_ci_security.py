"""Regression tests for staging release verification and secret scan failure."""
import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    ("overrides", "allowed"),
    [({}, True), ({"HEAD_REF": "issue/untrusted"}, False),
     ({"HEAD_REPO": "other/repo"}, False), ({"STAGING_SHA": "changed"}, False),
     ({"COMPARE": "diverged"}, False), ({"RUN_ID": ""}, False),
     ({"JOB_ID": ""}, False)],
)
def test_release_gate(tmp_path, overrides, allowed):
    workflow = yaml.load((ROOT / ".github/workflows/tests.yml").read_text(), Loader=yaml.BaseLoader)
    assert workflow["on"]["pull_request"]["branches"] == ["main", "staging"]
    assert workflow["on"]["push"]["paths"] == ["ci/batch-request.txt"]
    assert workflow["permissions"] == {"contents": "read", "actions": "read"}
    script = workflow["jobs"]["release-gate"]["steps"][0]["run"]
    gh = tmp_path / "gh"
    gh.write_text('''#!/bin/bash
case "$*" in
 *git/ref/heads/staging*) echo "$STAGING_SHA";;
 *compare*) echo "$COMPARE";;
 *workflow*/runs*) echo "$RUN_ID";;
 *runs/*/jobs*) echo "$JOB_ID";;
 *) exit 1;;
esac
''')
    gh.chmod(0o755)
    env = dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}", REPO="org/repo",
               HEAD_REPO="org/repo", HEAD_REF="staging", HEAD_SHA="abc", BASE_SHA="def",
               STAGING_SHA="abc", COMPARE="ahead", RUN_ID="42", JOB_ID="43") | overrides
    result = subprocess.run(["bash", "-c", script], env=env, capture_output=True)
    assert (result.returncode == 0) == allowed


def test_secret_scan_fails_for_synthetic_secret(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    env = dict(os.environ)
    source = tmp_path / "config.py"
    source.write_text("x = 1\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "config.py"], check=True)
    scanner = ROOT / "ci/scan_secrets.py"
    assert subprocess.run(["python", str(scanner)], cwd=tmp_path, env=env,
                          capture_output=True).returncode == 0
    # Synthetic high-entropy value assembled at runtime, never a real credential.
    value = "AK" + "IA" + "BCDEFGHIJKLMNO12"
    source.write_text(f'aws_access_key_id = "{value}"\n')
    result = subprocess.run(["python", str(scanner)], cwd=tmp_path, env=env,
                            capture_output=True, text=True)
    assert result.returncode == 1
    assert value not in result.stdout

def test_mvp_integration_and_image_scan_gate():
    workflow = yaml.load((ROOT / ".github/workflows/tests.yml").read_text(), Loader=yaml.BaseLoader)
    batch = workflow["jobs"]["batch-validation"]
    assert "github.head_ref == 'feat/mvp-completion'" in batch["if"]
    assert "github.event.pull_request.head.repo.full_name == github.repository" in batch["if"]
    assert "github.base_ref == 'main'" in workflow["jobs"]["release-gate"]["if"]
    scan = next(step for step in batch["steps"] if step.get("uses", "").startswith("aquasecurity/trivy-action@"))
    assert len(scan["uses"].split("@")[1]) == 40
    assert scan["with"]["exit-code"] == "1"
    assert scan["with"]["ignore-unfixed"] == "false"
    assert scan["with"]["image-ref"] == "mcpz-ci:local"
    assert scan["with"]["scanners"] == "vuln,secret"
    assert scan["with"]["vuln-type"] == "os,library"
