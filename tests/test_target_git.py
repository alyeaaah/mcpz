"""Real git against local repositories; SSH transport is covered by the fixture."""
import os
import subprocess
from types import SimpleNamespace

import pytest

from tests.target_support import load_target, write_policy

HOST = "git.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAA"
ENV = {"PATH": os.environ["PATH"], "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
       **{f"GIT_{r}_{k}": v for r in ("AUTHOR", "COMMITTER") for k, v in (("NAME", "t"), ("EMAIL", "t@example.test"))}}


@pytest.fixture
def target(monkeypatch, tmp_path):
    root = tmp_path.resolve()
    upstream = root / "upstream"

    def sh(*argv):
        return subprocess.run(["git", "-C", str(upstream), *argv], check=True, capture_output=True, text=True, env=ENV).stdout.strip()

    def commit(name, text):
        (upstream / name).write_text(text)
        sh("add", "-A")
        sh("commit", "-qm", "change " + name)
        return sh("rev-parse", "HEAD")
    upstream.mkdir()
    sh("init", "-q", "-b", "main")
    policy = {"repositories": {"app": {"url": "git@git.example.com:team/app.git", "branches": ["main", "dev"], "known_hosts": [HOST]}}}
    operations, common = load_target(monkeypatch, tmp_path, policy)
    git = operations.ops_git
    monkeypatch.setattr(git, "BASE", root / "base")
    monkeypatch.setattr(git, "PROTOCOL", "file")
    monkeypatch.setattr(git, "URL", r"file:///.*|git@.*")
    monkeypatch.setattr(git, "account", lambda: SimpleNamespace(pw_uid=os.geteuid(), pw_gid=os.getegid()))
    real = common.run
    monkeypatch.setattr(git, "run", lambda argv, user=None, **kw: real(argv, **kw))
    policy["repositories"]["app"]["url"] = f"file://{upstream}"
    write_policy(tmp_path, policy)
    return SimpleNamespace(ops=operations, git=git, common=common, commit=commit, sh=sh, root=root)


def apply(t, operation, **args):
    _, digest = t.ops.build_plan(operation, args)
    return t.ops.apply(operation, args, digest, os.urandom(16).hex())


def cloned(t):
    first = t.commit("a.txt", "1")
    assert apply(t, "git.deploy_key", repository="app", action="create")[0] == 0
    assert apply(t, "git.fetch", repository="app", branch="main")[0] == 0
    assert apply(t, "git.advance", repository="app", branch="main", revision=first)[0] == 0
    return first


def test_fetch_keeps_files_and_advance_moves_to_exact_commit(target):
    first = cloned(target)
    second, third = target.commit("b.txt", "2"), target.commit("c.txt", "3")
    apply(target, "git.fetch", repository="app", branch="main")
    tree = target.git.tree("app")
    assert not (tree / "b.txt").exists()
    assert apply(target, "git.advance", repository="app", branch="main", revision=second)[1]["result"]["from"] == first
    assert (tree / "b.txt").exists() and not (tree / "c.txt").exists()
    with pytest.raises(target.common.Denied, match="fast-forward"):
        target.ops.build_plan("git.advance", {"repository": "app", "branch": "main", "revision": first})
    assert target.git.status({"repository": "app"})["fetched"] == {"main": third, "dev": None}


@pytest.mark.parametrize("setting", [
    ("core.fsmonitor", "touch pwned"), ("core.sshCommand", "touch pwned"), ("filter.x.smudge", "touch pwned"),
    ("include.path", "/tmp/evil"), ("url.ssh://evil/.insteadOf", "file://"), ("remote.origin.url", "ssh://git@evil/x"),
    ("remote.origin.uploadpack", "touch pwned"), ("core.worktree", "/"), ("alias.status", "!touch pwned"),
    ("branch.main.mergeoptions", "--no-ff")])
def test_modified_checkout_configuration_is_refused(target, setting):
    cloned(target)
    subprocess.run(["git", "-C", str(target.git.tree("app")), "config", *setting], check=True, env=ENV)
    with pytest.raises(target.common.Denied, match="configuration was modified"):
        target.git.status({"repository": "app"})


def test_checkout_hooks_and_filters_never_run(target):
    cloned(target)
    marker, hooks = target.root / "pwned", target.git.tree("app") / ".git" / "hooks"
    hooks.mkdir()
    for hook in ("post-merge", "post-checkout", "reference-transaction", "pre-merge-commit"):
        (hooks / hook).write_text(f"#!/bin/sh\ntouch {marker}\n")
        (hooks / hook).chmod(0o755)
    revision = target.commit(".gitattributes", "* filter=evil diff=evil\n")
    apply(target, "git.fetch", repository="app", branch="main")
    assert apply(target, "git.advance", repository="app", branch="main", revision=revision)[0] == 0
    assert not marker.exists()


def test_rewritten_history_dirty_tree_and_stale_approval_are_refused(target):
    first = cloned(target)
    second = target.commit("b.txt", "2")
    apply(target, "git.fetch", repository="app", branch="main")
    args = {"repository": "app", "branch": "main", "revision": second}
    _, digest = target.ops.build_plan("git.advance", args)
    (target.git.tree("app") / "a.txt").write_text("operator edit")
    assert target.ops.apply("git.advance", args, digest, "a" * 32)[0] == 65
    assert (target.git.tree("app") / "a.txt").read_text() == "operator edit"
    target.sh("reset", "-q", "--hard", first)
    target.commit("b.txt", "rewritten")
    code, outcome = apply(target, "git.fetch", repository="app", branch="main")
    assert code == 70 and "rewritten" in outcome["reason"]


@pytest.mark.parametrize("url", [
    "https://token@github.com/a/b.git", "ext::sh -c id", "file:///etc", "git@-oProxyCommand=x:a", "ssh://git@host/../x",
    "git@host:-x", "http://host/a", "git@host:a b"])
def test_policy_urls_are_ssh_only(monkeypatch, tmp_path, url):
    operations, common = load_target(monkeypatch, tmp_path, {
        "repositories": {"app": {"url": url, "branches": ["main"], "known_hosts": [HOST]}}})
    with pytest.raises(common.Denied):
        operations.ops_git.configured("app")


@pytest.mark.parametrize("branch", ["-x", "a..b", "a//b", "x.lock", "a/", "a@{1}", "HEAD:refs"])
def test_branch_names_cannot_carry_syntax(target, branch):
    with pytest.raises(target.common.Denied):
        target.ops.build_plan("git.fetch", {"repository": "app", "branch": branch})


def test_export_is_exact_root_only_copy_of_fetched_revision(target):
    first = cloned(target)
    second = target.commit("b.txt", "2")
    store = target.common.private_dir(target.common.STATE / "sources")
    with pytest.raises(target.common.Denied, match="not on an approved"):
        target.git.export("app", second, store)
    apply(target, "git.fetch", repository="app", branch="main")
    (target.git.tree("app") / "a.txt").write_text("operator edit")
    exported = target.git.export("app", second, store)
    assert sorted(p.name for p in exported.iterdir()) == ["a.txt", "b.txt"] and (exported / "a.txt").read_text() == "1"
    assert target.git.export("app", first, store) != exported
    (target.root / "upstream" / "link").symlink_to("/etc/passwd")
    linked = target.commit("c.txt", "3")
    apply(target, "git.fetch", repository="app", branch="main")
    with pytest.raises(target.common.Denied, match="symbolic links"):
        target.git.export("app", linked, store)
    assert [p for p in store.iterdir() if p.name.startswith(".")] == []
