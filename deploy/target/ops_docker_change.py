"""Approved Docker mutations. Every affected resource is named in the plan."""
import os
from pathlib import Path
import subprocess

import ops_common
from ops_common import Denied, Failed, Uncertain, boolean, fields, private_dir, run
from ops_docker import (MANAGED, NAME, PROJECT_LABEL, ask, docker, in_scope, inspect_all, labels_of, listing, project,
                        projects_or_none, scoped, settings)

LABEL = f"{MANAGED}=true"
VOLUMES_ROOT = Path("/var/lib/docker/volumes")
TAR = "/usr/bin/tar"
MAX_VOLUME_ARCHIVES = 128
MAX_VOLUME_BACKUPS = 2 * 1024 * 1024 * 1024


def exists(kind, name):
    result = docker(kind, "inspect", "--format", "{{json .}}", name, cap=8 * 1024 * 1024)
    if result.code not in {0, 1}:
        raise Denied("docker is unavailable")
    return result.code == 0


def mutate(*argv, reason, timeout=60):
    """Run one mutation. A timeout leaves the daemon's progress unknown."""
    try:
        result = docker(*argv, timeout=timeout, clip=True)
    except subprocess.TimeoutExpired:
        raise Uncertain("docker timed out; inspect the resource on the target") from None
    if result.code != 0:
        raise Failed(reason)
    return result


def network_plan(args):
    fields(args, action=("create", "remove"), name=NAME, internal=boolean)
    if args["name"] in {"bridge", "host", "none"}:
        raise Denied("built-in networks cannot be changed")
    if args["action"] == "create":
        ask("version", "--format", "{{.Server.Version}}")
        if exists("network", args["name"]):
            raise Denied("a network with this name already exists")
        return {"action": "create", "name": args["name"], "driver": "bridge", "internal": args["internal"]}, None
    item = scoped("network", args["name"])
    compose_owned("network", item)
    if item.get("Containers") or args["name"] in attached_networks():
        raise Denied("network has connected containers")
    return {"action": "remove", "resource": project("network", item)}, item["Id"]


def attached_networks():
    """Names referenced by any container, including stopped ones the engine omits."""
    return {name for item in listing("container") for name in item["NetworkSettings"].get("Networks") or {}}


def compose_owned(kind, item):
    """Compose project resources follow the project's own deploy and down plans."""
    if labels_of(kind, item).get(PROJECT_LABEL):
        raise Denied("resource belongs to a compose project; change the project instead")


def network_apply(args, preview, job):
    if args["action"] == "create":
        flags = ["--internal"] if args["internal"] else []
        mutate("network", "create", "--driver", "bridge", "--label", LABEL, *flags, args["name"],
               reason="network could not be created")
        return {"created": args["name"]}
    mutate("network", "rm", args["name"], reason="network could not be removed")
    return {"removed": args["name"]}


def users_of(volume):
    identifiers = ask("container", "ls", "-aq", "--no-trunc", "--filter", f"volume={volume}").text.split()
    return sorted(item["Name"].lstrip("/") for item in inspect_all("container", identifiers)) if identifiers else []


def mountpoint(item):
    path = Path(item["Mountpoint"])
    if item["Driver"] != "local" or item.get("Options") or path != VOLUMES_ROOT / item["Name"] / "_data":
        raise Denied("only plain local volumes can be backed up and removed")
    return path


def measure(path):
    output = run(["/usr/bin/du", "-sb", "--", str(path)], timeout=60)
    if output.code != 0:
        raise Denied("volume cannot be measured")
    return int(output.text.split()[0])


def backup_budget():
    directory = private_dir(ops_common.STATE / "volume-backups")
    total, count = 0, 0
    for item in directory.iterdir():
        info = ops_common.trusted(item, private=True)
        total += info.st_size
        count += 1
    if count >= MAX_VOLUME_ARCHIVES or total >= MAX_VOLUME_BACKUPS:
        raise Denied("volume backup quota exceeded; export and prune backups")
    return MAX_VOLUME_BACKUPS - total


def volume_plan(args):
    fields(args, action=("create", "remove"), name=NAME)
    if args["action"] == "create":
        ask("version", "--format", "{{.Server.Version}}")
        if exists("volume", args["name"]):
            raise Denied("a volume with this name already exists")
        return {"action": "create", "name": args["name"], "driver": "local"}, None
    if args["name"] in settings().get("protected_volumes", []):
        raise Denied("volume is protected by the target policy")
    item = scoped("volume", args["name"])
    if users_of(args["name"]):
        raise Denied("volume is used by a container")
    size, limit = measure(mountpoint(item)), settings().get("max_backup_mb", 1024) * 1024 * 1024
    free = os.statvfs(ops_common.STATE)
    if size > limit or size > backup_budget() or size * 2 > free.f_bavail * free.f_frsize:
        raise Denied("volume is too large for the required backup")
    return {"action": "remove", "resource": project("volume", item), "bytes": size,
            "warning": "Permanently deletes this volume after writing a root-only backup archive on the target.",
            "backup_directory": str(ops_common.STATE / "volume-backups")}, item.get("CreatedAt")


def volume_apply(args, preview, job):
    name = args["name"]
    if args["action"] == "create":
        mutate("volume", "create", "--driver", "local", "--label", LABEL, name, reason="volume could not be created")
        return {"created": name}
    remaining = backup_budget()
    limit = min(remaining, settings().get("max_backup_mb", 1024) * 1024 * 1024)
    archive = private_dir(ops_common.STATE / "volume-backups") / f"{job}-{name}.tar"
    source = mountpoint(scoped("volume", name))
    fd = os.open(archive, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            result = run([TAR, "--numeric-owner", "--xattrs", "--acls", "-C", str(source), "-cf", "-", "."],
                         timeout=600, sink=handle, sink_limit=limit, clip=True)
            os.fsync(handle.fileno())
        listed = run([TAR, "-tf", str(archive)], timeout=300, clip=True, cap=1024)
    except BaseException:
        archive.unlink(missing_ok=True)
        raise Failed("volume backup failed; the volume was not removed") from None
    if result.code != 0 or listed.code != 0:
        archive.unlink(missing_ok=True)
        raise Failed("volume backup failed; the volume was not removed")
    # Docker itself refuses if a container started using it meanwhile.
    mutate("volume", "rm", name, reason="volume could not be removed; its backup was kept")
    return {"removed": name, "backup": str(archive), "backup_bytes": archive.stat().st_size}


def cleanup_candidates(kind):
    """Unused resources inside the managed scope. Volumes are never included."""
    known = projects_or_none()
    items = [i for i in listing(kind) if in_scope(kind, i, known) and not labels_of(kind, i).get(PROJECT_LABEL)]
    if kind == "container":
        return [i for i in items if i["State"]["Status"] in {"exited", "dead", "created"}]
    if kind == "network":
        attached = attached_networks() | {"bridge", "host", "none"}
        return [i for i in items if not i.get("Containers") and i["Name"] not in attached]
    used = {c["Image"] for c in listing("container")}
    return [i for i in items if not i.get("RepoTags") and i["Id"] not in used]


def cleanup_plan(args):
    fields(args, kind=("container", "image", "network"))
    items = sorted(cleanup_candidates(args["kind"]), key=lambda i: i["Id"])[:50]
    return {"kind": args["kind"], "remove": [project(args["kind"], i) for i in items], "no_changes": not items,
            "warning": "Only the listed resources are removed. Volumes are never part of cleanup."}, [i["Id"] for i in items]


def cleanup_apply(args, preview, job):
    removed, failed = [], []
    identifiers = {i["Id"][:12] if args["kind"] != "image" else i["Id"][7:19]: i["Id"]
                   for i in cleanup_candidates(args["kind"])}
    for item in preview["remove"]:
        full = identifiers.get(item["id"])
        ok = full is not None and docker(args["kind"], "rm", full, timeout=60, clip=True).code == 0
        (removed if ok else failed).append(item["id"])
    if failed:
        raise Failed("some resources were not removed", removed=removed, kept=failed)
    return {"removed": removed}


READS = {}
WRITES = {"docker.network": (network_plan, network_apply), "docker.volume": (volume_plan, volume_apply),
          "docker.cleanup": (cleanup_plan, cleanup_apply)}
