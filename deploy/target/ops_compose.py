"""Compose projects rendered from a strict schema, with known-good rollback.

The operator's file is parsed once, validated against an allowlist and
re-rendered as JSON. Docker Compose only ever reads that rendered release, so
unsupported or ambiguous YAML cannot reach the engine.
"""
import copy
import difflib
import json
import tempfile
from pathlib import Path
import re
import subprocess
import time

import ops_common
from ops_git import export
from ops_common import (Denied, Failed, Uncertain, atomic_write, canonical, fields, integer, optional,
                        private_dir, read_json, sha256)
from ops_docker import (CAPABILITIES, LOG_OPTIONS, MANAGED, NAME, PROJECT, PROJECT_LABEL, bounded_logs, docker,
                        image_allowed, inspect_all, port_allowed, project, projects, ask)
from ops_docker_change import exists, mutate
from ops_docker_run import build_image, command_valid, describe_build, memory_limit, read_environment, read_environment_bytes, target_valid

SERVICE_KEYS = {"image", "build", "command", "entrypoint", "environment", "ports", "volumes", "networks", "depends_on",
                "healthcheck", "restart", "user", "read_only", "tmpfs", "mem_limit", "cpus", "pids_limit", "cap_drop",
                "cap_add", "security_opt", "stop_grace_period", "init", "working_dir", "expose"}
DURATION = r"[0-9]{1,4}(ms|s|m)"
KEEP_RELEASES = 5
STABLE_SECONDS = 5


def refuse(reason):
    raise Denied("compose file: " + reason)


def parse(text):
    try:
        import yaml
    except ImportError:
        raise Denied("install python3-yaml on the target first") from None

    class Loader(yaml.SafeLoader):
        pass

    def mapping(loader, node, deep=False):
        keys = [loader.construct_object(key, deep=True) for key, _ in node.value]
        if not all(isinstance(key, str) for key in keys) or len(set(keys)) != len(keys) or "<<" in keys:
            refuse("duplicate, merged or non-text keys are not allowed")
        return {key: loader.construct_object(value, deep=True) for key, (_, value) in zip(keys, node.value)}
    Loader.add_constructor("tag:yaml.org,2002:map", mapping)
    if len(text) > 64 * 1024:
        refuse("file is too large")
    try:
        if any(isinstance(event, yaml.AliasEvent) for event in yaml.parse(text, Loader=yaml.SafeLoader)):
            refuse("anchors and aliases are not allowed")
        data = yaml.load(text, Loader=Loader)
    except (yaml.YAMLError, RecursionError):
        refuse("invalid YAML")
    if not isinstance(data, dict):
        refuse("invalid YAML")
    return data


def literal(value):
    """Text that Compose will not interpolate."""
    return isinstance(value, str) and "$" not in value.replace("$$", "")


def words(value, name):
    """Keep shell-form strings explicit instead of guessing at quoting."""
    if value is None:
        return None
    if not command_valid(value) or not all(literal(v) for v in value):
        refuse(f"{name} must be a list of plain strings; use $$ for a literal dollar")
    return value


def environment(value, available):
    """Plain values or whole ${NAME} references to the target's private file."""
    if isinstance(value, list):
        if not all(isinstance(v, str) and "=" in v for v in value):
            refuse("environment entries need NAME=value")
        value = dict(v.split("=", 1) for v in value)
    if not isinstance(value, dict) or len(value) > 100:
        refuse("invalid environment")
    result = {}
    for key, item in value.items():
        item = str(item).lower() if type(item) is bool else str(item) if type(item) in {int, float} else item
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,99}", key) or not isinstance(item, str) or len(item) > 4096:
            refuse("invalid environment")
        references = re.findall(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", item)
        if not literal(re.sub(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}", "", item)):
            refuse("environment may only reference ${NAME}")
        if not set(references) <= set(available):
            refuse("environment references a name missing from the target environment file")
        sensitive = re.search(r"(?i)(password|passwd|passphrase|secret|token|api_?key|private_?key|credential|authorization|cookie|database_?url|dsn)", key)
        credential_url = re.search(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s/@]+:[^\s/@]+@", item)
        if (sensitive and item and not re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}", item)) or credential_url:
            refuse("secrets must be ${NAME} references to the target environment file")
        result[key] = item
    return result


def strings(value, pattern, name, limit=20):
    if not isinstance(value, list) or len(value) > limit or not all(
            isinstance(v, str) and re.fullmatch(pattern, v) for v in value) or len(set(value)) != len(value):
        refuse(f"invalid {name}")
    return value


def healthcheck(value):
    if not isinstance(value, dict) or not {"test"} <= set(value) <= {"test", "interval", "timeout", "retries", "start_period"}:
        refuse("invalid healthcheck")
    test = words(value["test"], "healthcheck test")
    if test is None or test[0] not in {"CMD", "CMD-SHELL"} or len(test) < 2:
        refuse("healthcheck test must start with CMD or CMD-SHELL")
    for key in ("interval", "timeout", "start_period"):
        if key in value and not (isinstance(value[key], str) and re.fullmatch(DURATION, value[key])):
            refuse("invalid healthcheck")
    if "retries" in value and not integer(1, 20)(value["retries"]):
        refuse("invalid healthcheck")
    return value


def publish(value):
    result = []
    for item in strings(value, r"(127\.0\.0\.1:)?[0-9]{1,5}:[0-9]{1,5}(/tcp)?", "ports", 10):
        host, container = item.removesuffix("/tcp").split(":")[-2:]
        if not port_allowed(int(host)) or not 1 <= int(container) <= 65535:
            refuse("published port is not approved in the target policy")
        result.append(f"127.0.0.1:{int(host)}:{int(container)}")
    return result


def mounts(value, volumes):
    result = []
    for item in strings(value, NAME + r":/[^:]+(:ro|:rw)?", "volumes", 10):
        name, target, *mode = item.split(":")
        if name not in volumes:
            refuse("volumes must be named volumes declared in the same file")
        if not target_valid(target):
            refuse("invalid volume target")
        result.append(":".join([name, target, *mode]))
    return result


def megabytes(value):
    match = re.fullmatch(r"([0-9]{1,5})(m|g)", value) if isinstance(value, str) else None
    amount = int(match[1]) * (1024 if match[2] == "g" else 1) if match else 0
    if not 16 <= amount <= memory_limit():
        refuse("mem_limit must look like 256m and stay within the target policy")
    return f"{amount}m"


def service(name, spec, context):
    """Return the hardened service, or refuse anything not understood."""
    if not isinstance(spec, dict) or not set(spec) <= SERVICE_KEYS:
        refuse("a service uses an unsupported option")
    if ("image" in spec) == ("build" in spec):
        refuse("each service needs either a pinned image or a build")
    result, build = {}, None
    if "image" in spec:
        if not image_allowed(spec["image"]):
            refuse("image must be pinned by digest and come from an approved repository")
        result["image"] = spec["image"]
    else:
        build = spec["build"] if isinstance(spec["build"], dict) else {"context": spec["build"]}
        relative = build.get("context")
        if (not set(build) <= {"context", "dockerfile"} or not isinstance(relative, str)
                or not re.fullmatch(r"\.|(\./)?[A-Za-z0-9_][A-Za-z0-9_-]*(/[A-Za-z0-9_][A-Za-z0-9_-]*){0,5}", relative)):
            refuse("build context must be a plain relative directory")
        build = describe_build((context["root"] / relative), build.get("dockerfile", "Dockerfile"))
        result["image"] = f"mcpz.local/{context['project']}/{name}:{sha256(canonical(build))[:24]}"
    for key in ("command", "entrypoint"):
        if spec.get(key) is not None:
            result[key] = words(spec[key], key)
    if "environment" in spec:
        result["environment"] = environment(spec["environment"], context["environment"])
    if "ports" in spec:
        result["ports"] = publish(spec["ports"])
    if "volumes" in spec:
        result["volumes"] = mounts(spec["volumes"], context["volumes"])
    if "networks" in spec:
        result["networks"] = strings(spec["networks"], NAME, "networks")
        if not set(result["networks"]) <= context["networks"]:
            refuse("a service uses an undeclared network")
    if "depends_on" in spec:
        wanted = spec["depends_on"]
        wanted = {n: {"condition": "service_started"} for n in wanted} if isinstance(wanted, list) else wanted
        if not isinstance(wanted, dict) or not set(wanted) <= context["services"] - {name} or not all(
                isinstance(v, dict) and set(v) == {"condition"} and v["condition"] in
                ("service_started", "service_healthy") for v in wanted.values()):
            refuse("invalid depends_on")
        result["depends_on"] = wanted
    if "healthcheck" in spec:
        result["healthcheck"] = healthcheck(spec["healthcheck"])
    if spec.get("restart", "unless-stopped") not in ("no", "always", "unless-stopped", "on-failure"):
        refuse("invalid restart policy")
    result["restart"] = spec.get("restart", "unless-stopped")
    for key, pattern in (("user", r"[0-9]{1,6}(:[0-9]{1,6})?"), ("stop_grace_period", DURATION)):
        if key in spec:
            value = str(spec[key]) if type(spec[key]) is int else spec[key]
            if not isinstance(value, str) or not re.fullmatch(pattern, value):
                refuse(f"invalid {key}")
            result[key] = value
    if "working_dir" in spec:
        if not target_valid(spec["working_dir"]):
            refuse("invalid working_dir")
        result["working_dir"] = spec["working_dir"]
    for key in ("read_only", "init"):
        if key in spec:
            if type(spec[key]) is not bool:
                refuse(f"invalid {key}")
            result[key] = spec[key]
    if "tmpfs" in spec:
        if not isinstance(spec["tmpfs"], list) or len(spec["tmpfs"]) > 5 or not all(target_valid(t) for t in spec["tmpfs"]):
            refuse("tmpfs must be a list of plain paths")
        result["tmpfs"] = spec["tmpfs"]
    if "expose" in spec:
        result["expose"] = strings([str(v) for v in spec["expose"]] if isinstance(spec["expose"], list) else None,
                                   r"[0-9]{1,5}", "expose")
    if spec.get("cap_drop", ["ALL"]) != ["ALL"] or spec.get("security_opt", ["no-new-privileges:true"]) != ["no-new-privileges:true"]:
        refuse("cap_drop and security_opt cannot be weakened")
    capabilities = strings(spec.get("cap_add", []), "|".join(CAPABILITIES), "cap_add")
    processes, cpus = spec.get("pids_limit", 256), str(spec.get("cpus", 1))
    if not integer(8, 4096)(processes) or not re.fullmatch(r"[0-9](\.[0-9]{1,2})?", cpus) or not 0.05 <= float(cpus) <= 8:
        refuse("invalid pids_limit or cpus")
    result.update({"cap_drop": ["ALL"], "cap_add": capabilities, "security_opt": ["no-new-privileges:true"],
                   "pids_limit": processes, "cpus": float(cpus),
                   "mem_limit": megabytes(spec.get("mem_limit", f"{min(256, memory_limit())}m")),
                   "labels": {MANAGED: "true"}, "pull_policy": "never",
                   "logging": {"driver": "json-file", "options": LOG_OPTIONS}})
    return result, build


def render(name, text, root, environment_names):
    data = parse(text)
    if not {"services"} <= set(data) <= {"services", "volumes", "networks", "name", "version"}:
        refuse("unsupported top-level section")
    if data.get("name", name) != name:
        refuse("project name differs from the target policy")
    services, volumes, networks = data["services"], data.get("volumes") or {}, data.get("networks") or {}
    for section in (services, volumes, networks):
        if not isinstance(section, dict) or len(section) > 20 or not all(re.fullmatch(NAME, key) for key in section):
            refuse("invalid section names")
    if not services or not all(re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,49}", key) for key in services):
        refuse("invalid service names")
    if any(value not in (None, {}) for value in volumes.values()):
        refuse("volume options and external volumes are not allowed")
    if any(value not in (None, {}, {"internal": True}, {"internal": False}) for value in networks.values()):
        refuse("network options and external networks are not allowed")
    context = {"project": name, "root": root, "environment": environment_names, "services": set(services),
               "volumes": set(volumes), "networks": {*networks, "default"}}
    rendered, builds = {}, {}
    for key, spec in services.items():
        rendered[key], build = service(key, spec, context)
        if build:
            builds[key] = build
    label = {"labels": {MANAGED: "true"}}
    release = {"name": name, "services": rendered, "volumes": {key: dict(label) for key in volumes},
               "networks": {key: {**(value or {}), **label} for key, value in {"default": {}, **networks}.items()}}
    return release, builds


# --- project state -------------------------------------------------------------------

def configured(name):
    """Operator policy for one project."""
    entry = projects().get(name)
    if entry is None:
        raise Denied("project is not approved in the target policy")
    allowed = {"directory", "file", "environment_file", "repository", "health_timeout"}
    timeout = entry.get("health_timeout", 90)
    if (not set(entry) <= allowed or ("directory" in entry) == ("repository" in entry)
            or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}", entry.get("file", "compose.yaml"))
            or not integer(5, 300)(timeout)):
        raise Denied("invalid operations policy")
    return entry, entry.get("file", "compose.yaml"), timeout


def project_environment(entry):
    path = entry.get("environment_file")
    if path is None:
        return None, []
    if not isinstance(path, str) or not path.startswith("/"):
        raise Denied("invalid operations policy")
    return read_environment(Path(path))


def project_dir(name):
    return private_dir(ops_common.STATE / "compose" / name)


def pointer(name):
    state = read_json(project_dir(name) / "current.json", {})
    return state.get("release"), state.get("previous")


def release_data(name, release):
    """Read one stored release and check it was not altered."""
    data = read_json(project_dir(name) / "releases" / f"{release}.json")
    if not isinstance(data, dict) or set(data) != {"compose", "image_ids", "environment_digest", "revision", "created_at", "digest"} or sha256(canonical({k: v for k, v in data.items() if k != "digest"})) != data["digest"]:
        raise Denied("stored release is missing or damaged")
    return data


def source(name, entry, revision):
    """Directory that holds the reviewed file and build contexts."""
    if "repository" in entry:
        if revision is None:
            raise Denied("choose the exact fetched revision to deploy")
        return export(entry["repository"], revision, private_dir(ops_common.STATE / "sources" / name))
    if revision is not None:
        raise Denied("this project is not deployed from a repository")
    root = Path(entry["directory"])
    if not root.is_absolute() or root.resolve() != root or not root.is_dir():
        raise Denied("project directory is unavailable")
    return root


def load(name, revision):
    entry, filename, timeout = configured(name)
    path, names_available = project_environment(entry)
    root = source(name, entry, revision)
    file = root / filename
    try:
        text = ops_common.read_regular(file, 64 * 1024).decode("utf-8")
    except (OSError, UnicodeError):
        refuse("file is unavailable")
    release, builds = render(name, text, root, names_available)
    return release, builds, path, names_available, timeout


def containers(name):
    identifiers = ask("container", "ls", "-aq", "--no-trunc", "--filter", f"label={PROJECT_LABEL}={name}").text.split()
    return inspect_all("container", identifiers) if identifiers else []


def describe(release):
    """Readable per-service summary; the full rendered diff is shown as well."""
    return {key: {"image": s["image"], "ports": s.get("ports", []), "volumes": s.get("volumes", []),
                  "environment_names": sorted(s.get("environment", {})), "memory": s["mem_limit"],
                  "capabilities": s["cap_add"], "healthcheck": "healthcheck" in s}
            for key, s in release["services"].items()}


def difference(old, new):
    lines = difflib.unified_diff(
        json.dumps(old, indent=1, sort_keys=True).splitlines() if old else [],
        json.dumps(new, indent=1, sort_keys=True).splitlines(), "running release", "planned release", lineterm="", n=1)
    full = "\n".join(lines)
    if len(full.encode("utf-8")) > 8000:
        raise Denied("compose diff is too large for complete approval; narrow the change")
    return full


def environment_snapshot(path, available):
    if path is None:
        return None
    data, names = read_environment_bytes(path)
    if names != available:
        raise Denied("environment names changed during planning")
    return data


def prepare_deploy(args):
    fields(args, project=PROJECT, revision=optional(r"[a-f0-9]{40}"))
    release, builds, path, available, timeout = load(args["project"], args["revision"])
    environment = environment_snapshot(path, available)
    preview, state = plan_release(args["project"], release, builds, environment, available, timeout, args["revision"])
    return preview, state, (release, builds, environment, timeout, args["revision"], None)


def deploy_plan(args):
    preview, state, _ = prepare_deploy(args)
    return preview, state


def plan_release(name, release, builds, environment, available, timeout, revision):
    current, _ = pointer(name)
    running = release_data(name, current) if current else None
    environment_digest = sha256(environment) if environment is not None else None
    # An automatic rollback must not silently use changed environment values.
    if running and running["environment_digest"] != environment_digest:
        raise Denied("environment changed since the running release; reconcile manually before deploying")
    foreign = [c for c in containers(name) if (c["Config"].get("Labels") or {}).get(MANAGED) != "true"]
    if foreign:
        raise Denied("project already has containers that were not deployed by MCPZ")
    for volume in release["volumes"]:
        full = f"{name}_{volume}"
        if exists("volume", full) and (inspect_all("volume", [full])[0].get("Labels") or {}).get(PROJECT_LABEL) != name:
            raise Denied("a volume with the project's name belongs to something else")
    removed = sorted(set(running["compose"]["services"]) - set(release["services"])) if running else []
    preview = {"project": name, "revision": revision, "services": describe(release), "builds": builds,
               "removed_services": removed, "environment_names": available,
               "diff": difference(running["compose"] if running else None, release),
               "health_timeout": timeout, "rollback_to": current,
               "image_binding": "Builds use a fresh job-specific tag and run their immutable image ID.",
               "rollback": "Restores the running release if the new one is not healthy." if current else
                           "First release: containers are removed if it is not healthy. Volumes are kept."}
    return preview, [sha256(canonical(release)), environment_digest,
                     running["digest"] if running else None,
                     sorted([c["Id"], c["State"]["Status"]] for c in containers(name))]


def compose(name, file, environment_path, *argv, timeout):
    try:
        return docker("compose", "--project-name", name, "--project-directory", str(file.parent), "--file", str(file),
                      "--env-file", str(environment_path or "/dev/null"), "--progress", "quiet", *argv,
                      timeout=timeout, clip=True)
    except subprocess.TimeoutExpired:
        raise Uncertain("compose timed out; inspect the project on the target") from None


def activate(name, release, environment_path, timeout):
    """Bring one rendered release up and report whether every service is healthy."""
    file = project_dir(name) / "active.json"
    atomic_write(file, canonical(release).encode(), 0o600)
    result = compose(name, file, environment_path, "up", "--detach", "--no-build", "--remove-orphans", "--wait",
                     "--wait-timeout", str(timeout), timeout=timeout + 120)
    first = sample(name, release)
    if result.code == 0:
        # A service without a health check may be restarting in a loop.
        time.sleep(STABLE_SECONDS)
    states = sample(name, release)
    healthy = (result.code == 0 and states == first and set(states) == set(release["services"])
               and all(s["state"] == "running" and s["health"] in {"healthy", "none"} for s in states.values()))
    return healthy, states


def sample(name, release):
    services = {(c["Config"]["Labels"] or {}).get("com.docker.compose.service"): project("container", c) for c in containers(name)}
    return {key: {field: s[field] for field in ("id", "state", "health", "exit_code", "restarts")}
            for key, s in services.items() if key in release["services"]}


def image_id(reference):
    items = inspect_all("image", [reference])
    identity = items[0].get("Id") if len(items) == 1 else None
    if not isinstance(identity, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", identity):
        raise Denied("image identity unavailable")
    return identity


def verify_images(release, identities):
    services = release["services"]
    if set(services) != set(identities) or any(
            image_id(service["image"]) != identities[key] for key, service in services.items()):
        raise Denied("release image identity changed or is unavailable")


def deploy_apply(args, preview, job, prepared=None):
    if prepared is None:
        raise Denied("verified deployment snapshot required")
    return apply_release(args["project"], *prepared, job)


def apply_release(name, release, builds, environment, timeout, revision, expected_ids, job):
    current, previous = pointer(name)
    release = copy.deepcopy(release)
    # Existing tags are never accepted as proof of a reviewed build.
    # A new unique tag is just a build output handle; Compose uses the engine ID.
    for key, build in builds.items():
        service = release["services"][key]
        tag = service["image"] + "-" + job[:16]
        if exists("image", tag):
            raise Denied("fresh job-specific build tag already exists")
        identity = build_image(build, tag, job)
        if image_id(tag) != identity:
            raise Denied("build image identity changed")
        service["image"] = identity
    for image in sorted({s["image"] for s in release["services"].values() if "@" in s["image"]}):
        if not exists("image", image):
            if expected_ids is not None:
                raise Denied("rollback image is unavailable")
            mutate("pull", "--quiet", image, reason="image pull failed; the running release was not changed", timeout=300)
    identities = {key: image_id(service["image"]) for key, service in release["services"].items()}
    if expected_ids is not None and identities != expected_ids:
        raise Denied("rollback image identity changed")
    record = {"compose": release, "image_ids": identities,
              "environment_digest": sha256(environment) if environment is not None else None,
              "revision": revision, "created_at": int(time.time())}
    record["digest"] = sha256(canonical(record))
    private_dir(project_dir(name) / "releases")
    atomic_write(project_dir(name) / "releases" / f"{job}.json", canonical(record).encode(), 0o600)
    # The environment bytes from the verified plan are copied to a private,
    # temporary file. Never re-read the live environment after approval.
    with tempfile.TemporaryDirectory(prefix=".environment-", dir=project_dir(name)) as directory:
        path = None
        if environment is not None:
            path = Path(directory) / "environment"
            atomic_write(path, environment, 0o600)
        verify_images(release, identities)
        healthy, states = activate(name, release, path, timeout)
        if not healthy:
            restore(name, current, path, timeout, states, record["environment_digest"])
    atomic_write(project_dir(name) / "current.json", canonical({"release": job, "previous": current}).encode(), 0o600)
    prune(name, {job, current, previous})
    return {"release": job, "previous": current, "revision": revision, "services": states}


def restore(name, current, path, timeout, states, environment_digest):
    """Return to the last healthy release, or to nothing for a first deployment."""
    if current is None:
        result = compose(name, project_dir(name) / "active.json", path, "down", "--remove-orphans", timeout=180)
        if result.code != 0:
            raise Uncertain("first release is unhealthy and could not be removed", services=states)
        raise Failed("release was not healthy and was removed; volumes were kept", services=states)
    try:
        previous = release_data(name, current)
        if previous["environment_digest"] != environment_digest:
            raise Denied("rollback environment changed")
        verify_images(previous["compose"], previous["image_ids"])
    except Denied:
        raise Uncertain("release unhealthy; rollback image or environment is unavailable", services=states) from None
    healthy, restored = activate(name, previous["compose"], path, timeout)
    if not healthy:
        raise Uncertain("release was not healthy and the rollback is not healthy either", services=states, restored=restored)
    raise Failed("release was not healthy; the previous release is running again", services=states,
                 rolled_back_to=current, restored=restored)


def prune(name, keep):
    files = sorted((project_dir(name) / "releases").glob("*.json"), key=lambda p: p.stat().st_mtime)
    for file in files[:-KEEP_RELEASES]:
        if file.stem not in keep:
            file.unlink(missing_ok=True)


def prepare_rollback(args):
    fields(args, project=PROJECT)
    entry, _, timeout = configured(args["project"])
    _, previous = pointer(args["project"])
    if previous is None:
        raise Denied("there is no earlier healthy release")
    target = release_data(args["project"], previous)
    path, available = project_environment(entry)
    environment = environment_snapshot(path, available)
    if target["environment_digest"] != (sha256(environment) if environment is not None else None):
        raise Denied("the earlier release needs a different environment; reconcile manually")
    verify_images(target["compose"], target["image_ids"])
    preview, state = plan_release(args["project"], target["compose"], {}, environment, available, timeout, target["revision"])
    return {**preview, "release": previous}, [*state, target["digest"]], (
        target["compose"], {}, environment, timeout, target["revision"], target["image_ids"])


def rollback_plan(args):
    preview, state, _ = prepare_rollback(args)
    return preview, state


def rollback_apply(args, preview, job, prepared=None):
    if prepared is None:
        raise Denied("verified rollback snapshot required")
    return apply_release(args["project"], *prepared, job)


def down_plan(args):
    fields(args, project=PROJECT)
    configured(args["project"])
    current, _ = pointer(args["project"])
    if current is None:
        raise Denied("project has no release deployed by MCPZ")
    items = containers(args["project"])
    return {"project": args["project"], "remove_containers": [project("container", c) for c in items],
            "no_changes": not items, "kept": "Volumes, images and release history are kept.",
            "recovery": "Deploy or roll back the project to start it again."}, sorted(c["Id"] for c in items)


def down_apply(args, preview, job):
    name = args["project"]
    path, _ = project_environment(configured(name)[0])
    file = project_dir(name) / "active.json"
    atomic_write(file, canonical(release_data(name, pointer(name)[0])["compose"]).encode(), 0o600)
    if compose(name, file, path, "down", "--remove-orphans", timeout=180).code != 0 or containers(name):
        raise Failed("project could not be stopped completely", remaining=len(containers(name)))
    return {"stopped": name}


def status(args):
    fields(args, project=PROJECT)
    entry, _, _ = configured(args["project"])
    current, previous = pointer(args["project"])
    return {"project": args["project"], "release": current, "previous": previous,
            "revision": release_data(args["project"], current)["revision"] if current else None,
            "source": "repository" if "repository" in entry else "directory",
            "containers": [project("container", c) for c in containers(args["project"])][:50]}


def validate(args):
    fields(args, project=PROJECT, revision=optional(r"[a-f0-9]{40}"))
    release, builds, _, available, _ = load(args["project"], args["revision"])
    return {"project": args["project"], "valid": True, "services": describe(release), "builds": builds,
            "environment_names": available}


def logs(args):
    fields(args, project=PROJECT, service=r"[a-z0-9][a-z0-9_-]{0,49}", lines=integer(1, 200), since_minutes=integer(1, 10080))
    configured(args["project"])
    found = [c for c in containers(args["project"])
             if (c["Config"].get("Labels") or {}).get("com.docker.compose.service") == args["service"]]
    if not found:
        raise Denied("service has no container in this project")
    return bounded_logs(["logs", "--timestamps", "--tail", str(args["lines"]), "--since", f"{args['since_minutes']}m",
                         found[0]["Id"]], args["lines"])


READS = {"compose.status": status, "compose.validate": validate, "compose.logs": logs}
WRITES = {"compose.deploy": (deploy_plan, deploy_apply), "compose.rollback": (rollback_plan, rollback_apply),
          "compose.down": (down_plan, down_apply)}
