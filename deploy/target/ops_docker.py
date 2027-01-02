"""Docker resources inside MCPZ's own scope. Reads project safe fields only."""
import json
import re

from ops_common import Denied, check, fields, integer, names, policy, run

DOCKER = "/usr/bin/docker"
DOCKER_ENV = {"DOCKER_HOST": "unix:///var/run/docker.sock", "DOCKER_CONFIG": "/etc/mcpz/docker",
              "DOCKER_CLI_HINTS": "false", "BUILDX_NO_DEFAULT_ATTESTATIONS": "1"}
MANAGED, PROJECT_LABEL = "io.mcpz.managed", "com.docker.compose.project"
NAME = r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}"
PROJECT = r"[a-z0-9][a-z0-9_-]{0,49}"
DIGEST = r"sha256:[a-f0-9]{64}"
REPOSITORY = r"[a-z0-9][a-z0-9-]*(\.[a-z0-9-]+)+(:[0-9]{1,5})?(/[a-z0-9]+([._-]+[a-z0-9]+)*)+"
PINNED = REPOSITORY + r"(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?@" + DIGEST
KINDS = ("container", "image", "network", "volume")
CAPABILITIES = ("CHOWN", "DAC_OVERRIDE", "FOWNER", "NET_BIND_SERVICE", "SETGID", "SETUID")
LOG_OPTIONS = {"max-size": "10m", "max-file": "3"}


def docker(*argv, **kwargs):
    return run([DOCKER, *argv], env=DOCKER_ENV, **kwargs)


def ask(*argv, reason="docker is unavailable", **kwargs):
    return check([DOCKER, *argv], reason, env=DOCKER_ENV, **kwargs)


def projects():
    configured = policy("projects", {})
    if not all(re.fullmatch(PROJECT, name) and isinstance(p, dict) for name, p in configured.items()):
        raise Denied("invalid operations policy")
    return configured


def settings():
    data = policy("docker", {})
    allowed = {"registries", "ports", "protected_volumes", "max_memory_mb", "build_contexts", "max_backup_mb",
               "build_network", "env_files"}
    if not set(data) <= allowed:
        raise Denied("invalid operations policy")
    return data


def image_allowed(reference):
    """Digest-pinned and inside an approved repository prefix."""
    prefixes = settings().get("registries", [])
    return (isinstance(reference, str) and len(reference) <= 512 and re.fullmatch(PINNED, reference) is not None
            and repository_allowed(reference.split("@")[0], prefixes))


def normalized(name):
    """Expand Docker Hub shorthand so policy always names a registry host."""
    first, slash, _ = name.partition("/")
    if not slash:
        return "docker.io/library/" + name
    return name if "." in first or ":" in first else "docker.io/" + name


def repository_allowed(name, prefixes):
    name = normalized(name)
    return any(isinstance(p, str) and (name == p or name.startswith(p.rstrip("/") + "/")
                                       or name.startswith(p + ":")) for p in prefixes)


def port_allowed(port):
    return type(port) is int and any(
        isinstance(r, list) and len(r) == 2 and all(type(v) is int for v in r) and max(1024, r[0]) <= port <= r[1] <= 65535
        for r in settings().get("ports", []))


def inspect_all(kind, identifiers):
    found = []
    for start in range(0, len(identifiers), 50):
        output = ask(kind, "inspect", *identifiers[start:start + 50], reason="resource does not exist",
                     cap=8 * 1024 * 1024).text
        found.extend(json.loads(output))
    return found


def labels_of(kind, item):
    return ((item.get("Config") or {}).get("Labels") if kind in {"container", "image"} else item.get("Labels")) or {}


def in_scope(kind, item, known):
    labels = labels_of(kind, item)
    return (labels.get(MANAGED) == "true" and labels.get(PROJECT_LABEL) in {None, *known}
            or labels.get(PROJECT_LABEL) in known
            or kind == "image" and any(repository_allowed(name.split("@")[0], settings().get("registries", []))
                                       for name in [*(item.get("RepoTags") or []), *(item.get("RepoDigests") or [])]))


def listing(kind):
    arguments = {"container": ("container", "ls", "-aq", "--no-trunc"), "image": ("image", "ls", "-aq", "--no-trunc"),
                 "network": ("network", "ls", "-q", "--no-trunc"), "volume": ("volume", "ls", "-q")}[kind]
    identifiers = sorted(set(ask(*arguments, cap=1024 * 1024).text.split()))
    return inspect_all(kind, identifiers[:1000]) if identifiers else []


def health_of(item):
    return ((item["State"].get("Health") or {}).get("Status")) or "none"


def project(kind, item):
    """Allowlisted projection: never environment values, commands, labels or host paths."""
    labels = labels_of(kind, item)
    if kind == "container":
        ports = item.get("NetworkSettings", {}).get("Ports") or {}
        return {"name": item["Name"].lstrip("/"), "id": item["Id"][:12], "image": item["Config"]["Image"],
                "state": item["State"]["Status"], "health": health_of(item),
                "exit_code": item["State"]["ExitCode"], "restarts": item.get("RestartCount", 0),
                "project": labels.get(PROJECT_LABEL),
                "ports": sorted({f"{b['HostIp']}:{b['HostPort']}->{p}" for p, bs in ports.items() for b in bs or []})}
    if kind == "image":
        return {"id": item["Id"][7:19], "tags": (item.get("RepoTags") or [])[:10],
                "digests": (item.get("RepoDigests") or [])[:10], "size": item.get("Size"), "created": item.get("Created")}
    if kind == "network":
        return {"name": item["Name"], "id": item["Id"][:12], "driver": item["Driver"], "internal": item["Internal"],
                "project": labels.get(PROJECT_LABEL), "containers": len(item.get("Containers") or {})}
    return {"name": item["Name"], "driver": item["Driver"], "project": labels.get(PROJECT_LABEL),
            "protected": item["Name"] in settings().get("protected_volumes", [])}


def scoped(kind, name):
    """Resolve one exact in-scope resource; unknown and foreign look the same."""
    try:
        items = inspect_all(kind, [name])
    except Denied:
        raise Denied("resource is not managed by this target policy") from None
    if len(items) != 1 or not in_scope(kind, items[0], projects_or_none()):
        raise Denied("resource is not managed by this target policy")
    if kind != "image" and name not in {items[0].get("Name", "").lstrip("/"), items[0].get("Id")}:
        raise Denied("use the exact resource name")
    return items[0]


def projects_or_none():
    try:
        return projects()
    except Denied:
        return {}


def docker_list(args):
    fields(args, kind=KINDS, offset=integer(0, 10000), limit=integer(1, 50))
    known, items = projects_or_none(), listing(args["kind"])
    selected = [project(args["kind"], item) for item in items if in_scope(args["kind"], item, known)]
    selected.sort(key=lambda i: str(i.get("name") or i.get("tags")))
    end = args["offset"] + args["limit"]
    return {"kind": args["kind"], "items": selected[args["offset"]:end], "total": len(selected),
            "next_offset": end if end < len(selected) else None, "outside_scope": len(items) - len(selected)}


def docker_inspect(args):
    fields(args, kind=KINDS, name=r"[a-zA-Z0-9][a-zA-Z0-9_.:/@-]{0,511}")
    item = scoped(args["kind"], args["name"])
    result = project(args["kind"], item)
    if args["kind"] == "container":
        host = item["HostConfig"]
        result.update({
            "environment_names": sorted({e.split("=", 1)[0] for e in item["Config"].get("Env") or []})[:100],
            "volumes": [{"name": m.get("Name"), "target": m["Destination"], "read_only": not m["RW"]}
                        for m in item.get("Mounts", []) if m["Type"] == "volume"][:50],
            "other_mounts": sum(m["Type"] != "volume" for m in item.get("Mounts", [])),
            "networks": sorted(item["NetworkSettings"].get("Networks") or {})[:20],
            "memory_bytes": host.get("Memory"), "privileged": host.get("Privileged"),
            "restart_policy": (host.get("RestartPolicy") or {}).get("Name"),
            "started_at": item["State"].get("StartedAt"), "user": item["Config"].get("User")})
    return result


def docker_stats(args):
    fields(args, containers=names(NAME, 10))
    resolved = [scoped("container", name) for name in args["containers"]]
    output = ask("stats", "--no-stream", "--no-trunc", "--format", "{{json .}}", *(i["Id"] for i in resolved),
                 timeout=30).text
    rows = [json.loads(line) for line in output.splitlines()]
    wanted = {"Name": "name", "CPUPerc": "cpu", "MemUsage": "memory", "MemPerc": "memory_percent", "PIDs": "pids",
              "NetIO": "network", "BlockIO": "block"}
    return {"stats": [{new: str(row.get(old, ""))[:64] for old, new in wanted.items()} for row in rows]}


def bounded_logs(argv, lines):
    """Newest output wins: read a bounded tail and mark what was dropped."""
    result = docker(*argv, clip=True, cap=1024 * 1024, timeout=20)
    if result.code != 0:
        raise Denied("logs are unavailable")
    rows = [line[:2048] for data in (result.stdout, result.stderr)
            for line in data.decode("utf-8", "replace").splitlines()]
    rows.sort(key=lambda line: line.split(" ", 1)[0])
    selected, size = [], 0
    for line in reversed(rows[-lines:]):
        size += len(json.dumps(line)) + 1
        if size > 16 * 1024:
            break
        selected.append(line)
    return {"lines": selected[::-1], "truncated": result.truncated or len(selected) < len(rows)}


def docker_logs(args):
    fields(args, container=NAME, lines=integer(1, 200), since_minutes=integer(1, 10080))
    item = scoped("container", args["container"])
    return bounded_logs(["logs", "--timestamps", "--tail", str(args["lines"]), "--since",
                         f"{args['since_minutes']}m", item["Id"]], args["lines"])


READS = {"docker.list": docker_list, "docker.inspect": docker_inspect, "docker.stats": docker_stats,
         "docker.logs": docker_logs}
WRITES = {}
