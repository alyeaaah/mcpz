"""Read-only, pinned Git deployments. Git always runs as an unprivileged account.

Fetching never touches the working tree; advancing it to an exact revision is a
separate approval that shows the commits. Repository content is untrusted.
"""
import os
from pathlib import Path
import pwd
import re
import shutil
import subprocess
import tarfile
import tempfile

from ops_common import (Denied, Failed, Uncertain, atomic_write, clip_text, fields, policy, run, trusted)

GIT, KEYGEN = "/usr/bin/git", "/usr/bin/ssh-keygen"
USER = "mcpz-git"
BASE = Path("/var/lib/mcpz-git")
PROTOCOL = "ssh"
REPOSITORY = r"[a-z0-9][a-z0-9_-]{0,49}"
BRANCH = r"(?!.*(\.\.|//|@\{|\.lock(/|$)))[A-Za-z0-9][A-Za-z0-9._/-]{0,99}(?<![./])"
REVISION = r"[a-f0-9]{40}"
URL = (r"(ssh://[a-z_][a-z0-9_-]{0,31}@[A-Za-z0-9][A-Za-z0-9.-]{0,252}(:[0-9]{2,5})?/[A-Za-z0-9._~/-]{1,200}"
       r"|[a-z_][a-z0-9_-]{0,31}@[A-Za-z0-9][A-Za-z0-9.-]{0,252}:[A-Za-z0-9_~][A-Za-z0-9._~/-]{0,200})")
MIN_FREE = 1024 ** 3
MAX_FILES, MAX_BYTES, KEEP_EXPORTS = 10000, 200 * 1024 * 1024, 5


def configured(name):
    entry = policy("repositories", {}).get(name)
    if entry is None:
        raise Denied("repository is not approved in the target policy")
    if (not isinstance(entry, dict) or set(entry) != {"url", "branches", "known_hosts"}
            or not isinstance(entry["url"], str) or not re.fullmatch(URL, entry["url"]) or ".." in entry["url"]
            or not isinstance(entry["branches"], list) or not entry["branches"]
            or not all(isinstance(b, str) and re.fullmatch(BRANCH, b) for b in entry["branches"])
            or not isinstance(entry["known_hosts"], list) or not entry["known_hosts"]
            or not all(isinstance(k, str) and re.fullmatch(r"[^\s@|#][^\s]* (ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) [A-Za-z0-9+/=]+", k)
                       for k in entry["known_hosts"])):
        raise Denied("invalid operations policy")
    return entry


def account():
    try:
        found = pwd.getpwnam(USER)
    except KeyError:
        raise Denied("create the unprivileged mcpz-git account on the target first") from None
    if found.pw_uid == 0:
        raise Denied("the mcpz-git account must not be root")
    return found


def home(name):
    return BASE / name


def tree(name):
    return home(name) / "tree"


def key(name):
    return home(name) / "id_ed25519"


def ssh_command(name):
    options = ["IdentitiesOnly=yes", "IdentityAgent=none", "BatchMode=yes", "StrictHostKeyChecking=yes",
               f"UserKnownHostsFile={home(name)}/known_hosts", "GlobalKnownHostsFile=/dev/null", "UpdateHostKeys=no",
               "ForwardAgent=no", "ClearAllForwardings=yes", "PermitLocalCommand=no", "ConnectTimeout=15",
               "ServerAliveInterval=15", "ServerAliveCountMax=2"]
    return " ".join(["/usr/bin/ssh", "-F", "/dev/null", "-i", str(key(name)), *(f"-o {o}" for o in options)])


def git(name, *argv, timeout=30, **kwargs):
    """Fixed hardening on every call: no hooks, prompts, helpers, system or user configuration."""
    command = [GIT, "--no-pager", "--literal-pathspecs", "-C", str(tree(name)),
               "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.attributesFile=/dev/null",
               "-c", "core.excludesFile=/dev/null", "-c", "submodule.recurse=false", "-c", "fetch.recurseSubmodules=false",
               "-c", "transfer.fsckObjects=true", "-c", "credential.helper=", "-c", "gc.auto=0", "-c", "maintenance.auto=false",
               "-c", "merge.verifySignatures=false", "-c", "log.showSignature=false", "-c", "diff.external=", *argv]
    env = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": PROTOCOL,
           "GIT_OPTIONAL_LOCKS": "0", "GIT_SSH_COMMAND": ssh_command(name), "GIT_ASKPASS": "/bin/false", "GIT_NO_REPLACE_OBJECTS": "1",
           "GIT_CEILING_DIRECTORIES": str(home(name)), "GIT_ATTR_NOSYSTEM": "1"}
    return run(command, timeout=timeout, env=env, user=USER, **kwargs)


def ask(name, *argv, **kwargs):
    try:
        result = git(name, *argv, **kwargs)
    except (OSError, subprocess.SubprocessError):
        raise Denied("repository cannot be read") from None
    if result.code != 0:
        raise Denied("repository cannot be read")
    return result.text


def verify(name, entry):
    """Refuse a checkout whose own configuration could run code or redirect the remote."""
    root, dot = tree(name), tree(name) / ".git"
    for path in (BASE, home(name)):
        trusted(path, directory=True)
    for path in (root, dot):
        if path.is_symlink() or not path.is_dir() or path.stat().st_uid != account().pw_uid:
            raise Denied("checkout has an unexpected owner or layout")
    for forbidden in ("objects/info/alternates", "objects/info/http-alternates", "commondir", "config.worktree", "shallow"):
        if os.path.lexists(dot / forbidden):
            raise Denied("checkout has an unsafe layout")
    try:
        output = run([GIT, "config", "--file", str(dot / "config"), "--no-includes", "--list", "-z"], user=USER,
                     env={"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}, cap=64 * 1024)
    except (OSError, subprocess.SubprocessError):
        raise Denied("checkout configuration cannot be read") from None
    if output.code != 0:
        raise Denied("checkout configuration cannot be read")
    fixed = {"core.repositoryformatversion": {"0"}, "core.filemode": {"true"}, "core.bare": {"false"},
             "core.logallrefupdates": {"true"}, "remote.origin.url": {entry["url"]}}
    found = [item.partition("\n") for item in output.text.split("\0") if item]
    if (any(value not in fixed.get(setting, ()) for setting, _, value in found)
            or "remote.origin.url" not in {setting for setting, _, _ in found}):
        raise Denied("checkout configuration was modified; an operator must review it")


def changes(name):
    """Every difference from HEAD, ignored files excluded."""
    output = ask(name, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=none", "--no-renames",
                 cap=1024 * 1024)
    return [item for item in output.split("\0") if item]


def resolve(name, ref):
    """Full commit id or None."""
    try:
        result = git(name, "rev-parse", "--verify", "--quiet", "--end-of-options", ref + "^{commit}")
    except (OSError, subprocess.SubprocessError):
        raise Denied("repository cannot be read") from None
    value = result.text.strip()
    return value if result.code == 0 and re.fullmatch(REVISION, value) else None


def remote_ref(branch):
    return "refs/remotes/origin/" + branch


def ancestor(name, older, newer):
    return git(name, "merge-base", "--is-ancestor", older, newer).code == 0


def checked_out(name):
    return ask(name, "symbolic-ref", "--short", "HEAD").strip()


def public_key(name):
    path = Path(str(key(name)) + ".pub")
    if not key(name).exists() or not path.exists():
        return None
    trusted(path)
    return path.read_text(encoding="ascii").strip()


def status(args):
    fields(args, repository=REPOSITORY)
    name = args["repository"]
    entry = configured(name)
    result = {"repository": name, "url": entry["url"], "branches": entry["branches"], "deploy_key": public_key(name),
              "cloned": os.path.lexists(tree(name))}
    if result["cloned"]:
        verify(name, entry)
        changed = changes(name)
        result.update({"branch": checked_out(name), "revision": resolve(name, "HEAD"), "clean": not changed,
                       "changed_files": [clip_text(c, 200) for c in changed[:50]], "changed_count": len(changed),
                       "fetched": {b: resolve(name, remote_ref(b)) for b in entry["branches"]}})
    return result


# --- deploy key ------------------------------------------------------------------------

def key_plan(args):
    fields(args, repository=REPOSITORY, action=("create", "rotate"))
    name = args["repository"]
    entry, current = configured(name), public_key(args["repository"])
    account()
    if (args["action"] == "create") != (current is None):
        raise Denied("a deploy key already exists" if current else "no deploy key exists yet")
    return {"repository": name, "url": entry["url"], "action": args["action"], "current_public_key": current,
            "note": "The private key is generated on the target and never leaves it. Register the returned public key "
                    "as a read-only deploy key; fetches fail until then."}, None


def key_apply(args, preview, job):
    name, owner = args["repository"], account()
    BASE.mkdir(mode=0o755, exist_ok=True)
    home(name).mkdir(mode=0o755, exist_ok=True)
    for path in (BASE, home(name)):
        trusted(path, directory=True)
    fresh = home(name) / (".new-" + job)
    try:
        result = run([KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", f"mcpz-deploy-{name}", "-f", str(fresh)])
        if result.code != 0:
            raise Failed("the deploy key could not be generated; nothing changed")
        os.chown(fresh, owner.pw_uid, owner.pw_gid)
        os.chmod(fresh, 0o400)
        os.chmod(str(fresh) + ".pub", 0o644)
        # Public half first: a crash in between is visible and repaired by another rotation.
        os.replace(str(fresh) + ".pub", str(key(name)) + ".pub")
        os.replace(fresh, key(name))
    finally:
        fresh.unlink(missing_ok=True)
        Path(str(fresh) + ".pub").unlink(missing_ok=True)
    return {"public_key": public_key(name), "next": "Register this as a read-only deploy key, then plan git.fetch."}


# --- fetch -----------------------------------------------------------------------------

def fetch_plan(args):
    fields(args, repository=REPOSITORY, branch=BRANCH)
    name, branch = args["repository"], args["branch"]
    entry = configured(name)
    account()
    if branch not in entry["branches"]:
        raise Denied("branch is not approved in the target policy")
    if public_key(name) is None:
        raise Denied("create and register a deploy key first")
    cloned = os.path.lexists(tree(name))
    if cloned:
        verify(name, entry)
    if shutil.disk_usage(home(name)).free < MIN_FREE:
        raise Denied("less than 1 GiB of disk space is free")
    return {"repository": name, "url": entry["url"], "branch": branch, "first_clone": not cloned,
            "known_hosts": entry["known_hosts"], "fetched_before": resolve(name, remote_ref(branch)) if cloned else None,
            "effect": "Downloads commits only. Working files do not change."}, None


def fetch_apply(args, preview, job):
    name, branch = args["repository"], args["branch"]
    entry, owner = configured(name), account()
    atomic_write(home(name) / "known_hosts", ("\n".join(entry["known_hosts"]) + "\n").encode())
    if preview["first_clone"]:
        staging = home(name) / (".tree-" + job)
        staging.mkdir(mode=0o750)
        os.chown(staging, owner.pw_uid, owner.pw_gid)
        try:
            for command in (["init", "--quiet", "--template=", "--initial-branch=" + branch, str(staging)],
                            ["config", "--file", str(staging / ".git" / "config"), "remote.origin.url", entry["url"]]):
                if run([GIT, *command], user=USER, env={"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}).code != 0:
                    raise Failed("the repository could not be prepared")
            os.replace(staging, tree(name))
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        verify(name, entry)
    try:
        result = git(name, "fetch", "--no-progress", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head", "--no-auto-gc",
                     "--end-of-options", "origin", f"refs/heads/{branch}:{remote_ref(branch)}", timeout=240, clip=True)
    except subprocess.TimeoutExpired:
        raise Uncertain("the fetch timed out; working files did not change") from None
    if result.code != 0:
        rewritten = b"non-fast-forward" in result.stderr
        raise Failed("the remote branch history was rewritten; an operator must review it" if rewritten else
                     "the fetch failed; check that the deploy key is registered and the host key and branch are correct")
    return {"branch": branch, "before": preview["fetched_before"], "after": resolve(name, remote_ref(branch))}


# --- advance ---------------------------------------------------------------------------

def advance_plan(args):
    fields(args, repository=REPOSITORY, branch=BRANCH, revision=REVISION)
    name, branch, revision = args["repository"], args["branch"], args["revision"]
    entry = configured(name)
    if branch not in entry["branches"]:
        raise Denied("branch is not approved in the target policy")
    if not os.path.lexists(tree(name)):
        raise Denied("fetch the repository first")
    verify(name, entry)
    require_fetched(name, entry, revision, branch)
    if checked_out(name) != branch:
        raise Denied("another branch is checked out")
    changed = changes(name)
    if changed:
        raise Denied("the working tree has local changes; they were not touched")
    head = resolve(name, "HEAD")
    if head and not ancestor(name, head, revision):
        raise Denied("the revision is not a fast-forward of the checked-out commit")
    span = f"{head}..{revision}" if head else revision
    count = int(ask(name, "rev-list", "--count", span))
    log = ask(name, "log", "--max-count=30", "--no-color", "--format=%h %cI %s", span, "--", clip=True)
    base = head or ask(name, "hash-object", "-t", "tree", "/dev/null").strip()
    stat = ask(name, "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--stat=100", "--stat-count=60", base, revision, "--",
               clip=True)
    return {"repository": name, "branch": branch, "from": head, "to": revision, "commit_count": count,
            "commits": clip_text(log, 5000), "files": clip_text(stat, 6000), "no_changes": head == revision,
            "submodules": bool(ask(name, "ls-tree", revision, "--", ".gitmodules").strip()),
            "note": "Commit text is written by repository authors. Submodules, hooks and filters are never run."}, None


def advance_apply(args, preview, job):
    name, revision = args["repository"], args["revision"]
    if preview["no_changes"]:
        return {"changed": False, "revision": revision}
    try:
        code = git(name, "merge", "--quiet", "--ff-only", "--no-edit", "--no-autostash", "--end-of-options", revision,
                   timeout=120, clip=True).code
    except subprocess.TimeoutExpired:
        code = None
    head, changed = resolve(name, "HEAD"), changes(name)
    if code == 0 and head == revision and not changed:
        return {"changed": True, "from": preview["from"], "revision": revision}
    if head == preview["from"] and not changed:
        raise Failed("git refused the fast-forward; the working tree is unchanged")
    raise Uncertain("the working tree is in an unexpected state", changed_count=len(changed))


def require_fetched(name, entry, revision, branch=None):
    """The revision must be reachable from an approved branch that was fetched."""
    branches = [branch] if branch else entry["branches"]
    if resolve(name, revision) != revision or not any(
            resolve(name, remote_ref(b)) and ancestor(name, revision, remote_ref(b)) for b in branches):
        raise Denied("the revision is not on an approved fetched branch; fetch it first")


def export(name, revision, destination):
    """Copy one fetched revision into a root-only directory, ignoring the checkout's files."""
    if not isinstance(name, str) or not re.fullmatch(REPOSITORY, name) or not re.fullmatch(REVISION, revision):
        raise Denied("invalid operations policy")
    entry = configured(name)
    if not os.path.lexists(tree(name)):
        raise Denied("fetch the repository first")
    verify(name, entry)
    require_fetched(name, entry, revision)
    target = destination / revision
    if target.exists():
        os.utime(target)
        return target
    total, count = 0, 0
    for item in ask(name, "ls-tree", "-r", "-l", "-z", "--full-tree", revision, cap=4 * 1024 * 1024).split("\0"):
        if item:
            mode, _, _, size = item.split("\t", 1)[0].split()
            if mode not in {"100644", "100755"}:
                raise Denied("the revision contains symbolic links or submodules")
            total, count = total + int(size), count + 1
    if count > MAX_FILES or total > MAX_BYTES:
        raise Denied("the revision is too large to deploy")
    staging = Path(tempfile.mkdtemp(prefix=".export-", dir=destination))
    try:
        with tempfile.TemporaryFile() as archive:
            if git(name, "archive", "--format=tar", revision, timeout=120, sink=archive, sink_limit=MAX_BYTES + MAX_FILES * 4096).code != 0:
                raise Denied("the revision cannot be exported")
            archive.seek(0)
            with tarfile.open(fileobj=archive, mode="r:") as bundle:
                for member in bundle:
                    path = staging / member.name
                    if not (member.isreg() or member.isdir()) or not path.resolve().is_relative_to(staging.resolve()):
                        raise Denied("the revision contains unsafe paths")
                    if member.isdir():
                        path.mkdir(mode=0o755, parents=True, exist_ok=True)
                        continue
                    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                    with open(path, "xb") as handle:
                        shutil.copyfileobj(bundle.extractfile(member), handle)
                    path.chmod(0o755 if member.mode & 0o100 else 0o644)
        os.replace(staging, target)
    except tarfile.TarError:
        raise Denied("the revision cannot be exported") from None
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    for stale in sorted(destination.glob("[a-f0-9]*"), key=lambda p: p.stat().st_mtime)[:-KEEP_EXPORTS]:
        shutil.rmtree(stale, ignore_errors=True)
    return target


READS = {"git.status": status}
WRITES = {"git.deploy_key": (key_plan, key_apply), "git.fetch": (fetch_plan, fetch_apply),
          "git.advance": (advance_plan, advance_apply)}
