"""Approved image and container lifecycle with a fixed hardened runtime profile."""
import json
import os
from pathlib import Path
import re
import shutil
import stat
import time
import tempfile

import ops_common
from ops_common import (Denied, Failed, boolean, fields, integer, names, optional, private_dir, sha256, atomic_write)
from ops_docker import (CAPABILITIES, DIGEST, LOG_OPTIONS, NAME, PINNED, PROJECT_LABEL, docker, health_of,
                        image_allowed, inspect_all, labels_of, listing, port_allowed, project, scoped, settings)
from ops_docker_change import LABEL, exists, mutate

LOCAL_TAG = r"mcpz\.local/[a-z0-9][a-z0-9_-]{0,49}(/[a-z0-9][a-z0-9_-]{0,49})?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}"
INSTRUCTIONS = {"ARG", "CMD", "COPY", "ENTRYPOINT", "ENV", "EXPOSE", "FROM", "HEALTHCHECK", "LABEL", "RUN", "SHELL",
                "STOPSIGNAL", "USER", "VOLUME", "WORKDIR"}
MAX_FILES, MAX_BYTES = 5000, 200 * 1024 * 1024


def check_dockerfile(text):
    """Accept a strict Dockerfile subset and return its pinned external images.

    Every physical line that could start an instruction is examined, so an
    unusual layout can only cause a refusal and never hide a base image.
    """
    if len(text) > 64 * 1024 or "\0" in text or "<<" in text:
        raise Denied("dockerfile uses unsupported syntax")
    instructions, pending = [], ""
    for raw in text.replace("\r\n", "\n").split("\n"):
        line = raw.strip()
        if line.startswith("#"):
            if re.match(r"#\s*[a-zA-Z]+\s*=", line):
                raise Denied("dockerfile parser directives are not allowed")
            continue
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        pending += line
        if pending.strip():
            instructions.append(pending.strip())
        pending = ""
    if pending.strip():
        raise Denied("dockerfile uses unsupported syntax")
    images, stages, count = [], set(), 0
    for instruction in instructions:
        keyword, _, rest = instruction.partition(" ")
        keyword, words = keyword.upper(), rest.split()
        if keyword not in INSTRUCTIONS or not words:
            raise Denied("dockerfile instruction is not allowed")
        flags = [w for w in words if w.startswith("--")]
        if keyword == "FROM":
            words = [w for w in words if not w.startswith("--")]
            if flags or len(words) not in {1, 3} or (len(words) == 3 and words[1].upper() != "AS"):
                raise Denied("dockerfile base image must be a plain pinned reference")
            if words[0].lower() not in stages and words[0] != "scratch":
                if not image_allowed(words[0]):
                    raise Denied("dockerfile base image is not approved or not pinned")
                images.append(words[0])
            if len(words) == 3:
                stages.add(words[2].lower())
            count += 1
        elif keyword == "COPY":
            for flag in flags:
                name, _, value = flag.partition("=")
                if name == "--from":
                    if value.lower() in stages or (value.isdigit() and int(value) < count):
                        continue
                    if not image_allowed(value):
                        raise Denied("dockerfile copies from an unapproved image")
                    images.append(value)
                elif name not in {"--chown", "--chmod", "--link"}:
                    raise Denied("dockerfile instruction is not allowed")
        elif keyword == "RUN" and words[0].startswith("--"):
            raise Denied("dockerfile run options are not allowed")
    if not count:
        raise Denied("dockerfile has no base image")
    return sorted(set(images))


def tree_digest(root, destination=None):
    """Hash and optionally copy regular files through no-follow directory fds."""
    entries, total = [], 0
    def visit(fd, relative):
        nonlocal total
        if destination is not None:
            (destination / relative).mkdir(mode=0o755, exist_ok=True)
        for name in sorted(os.listdir(fd)):
            if name == ".git":
                continue
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISLNK(info.st_mode):
                raise Denied("build context contains a symbolic link")
            if stat.S_ISDIR(info.st_mode):
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                try:
                    visit(child, relative / name)
                finally:
                    os.close(child)
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise Denied("build context contains special files or hard links")
            with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), "rb") as handle:
                before = os.fstat(handle.fileno())
                if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                        or len(entries) >= MAX_FILES or before.st_size > MAX_BYTES - total):
                    raise Denied("build context is too large or contains special files")
                data = handle.read(min(before.st_size + 1, MAX_BYTES - total + 1))
                after = os.fstat(handle.fileno())
                if len(data) != before.st_size or after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns or after.st_ctime_ns != before.st_ctime_ns:
                    raise Denied("build context changed while being read")
            total += len(data)
            executable = bool(before.st_mode & 0o100)
            entries.append([str(relative / name), executable, sha256(data)])
            if destination is not None:
                target = destination / relative / name
                target.write_bytes(data)
                target.chmod(0o755 if executable else 0o644)
    try:
        fd = ops_common.open_directory(root)
        try:
            visit(fd, Path("."))
        finally:
            os.close(fd)
    except (OSError, RecursionError):
        raise Denied("build context is unavailable or contains unsafe links") from None
    return sha256(json.dumps(sorted(entries)))


def describe_build(path, dockerfile):
    """Validate one build context and return what the approver needs to see."""
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}", dockerfile):
        raise Denied("invalid dockerfile name")
    try:
        root = path.resolve(strict=True)
        text = ops_common.read_regular(root / dockerfile, 64 * 1024).decode("utf-8")
    except (OSError, UnicodeError):
        raise Denied("build context is unavailable") from None
    if root != path:
        raise Denied("build context contains a symbolic link")
    return {"context": str(path), "dockerfile": dockerfile, "base_images": check_dockerfile(text),
            "digest": tree_digest(path), "network": build_network()}


def build_network():
    network = settings().get("build_network", "none")
    if network not in {"none", "default"}:
        raise Denied("invalid operations policy")
    return network


def build_image(description, tag, job, labels=()):
    """Build from a private copy whose digest must equal the reviewed digest."""
    workspace = private_dir(ops_common.STATE / "build") / f"{job}-{sha256(tag)[:12]}"
    try:
        if tree_digest(Path(description["context"]), workspace) != description["digest"]:
            raise Failed("build context changed after approval")
        # Recheck the actual Dockerfile in the hashed private copy.
        copied = ops_common.read_regular(workspace / description["dockerfile"], 64 * 1024).decode("utf-8")
        if check_dockerfile(copied) != description["base_images"]:
            raise Failed("dockerfile changed after approval")
        flags = [part for label in (LABEL, *labels) for part in ("--label", label)]
        mutate("build", "--quiet", "--network", description["network"], "--file", str(workspace / description["dockerfile"]),
               "--tag", tag, *flags, str(workspace), reason="image build failed", timeout=780)
    finally:
        shutil.rmtree(workspace, ignore_errors=True)
    return inspect_all("image", [tag])[0]["Id"]


def build_contexts():
    contexts = settings().get("build_contexts", {})
    if not isinstance(contexts, dict) or not all(
            re.fullmatch(NAME, name) and isinstance(c, dict) and set(c) == {"path", "dockerfile"}
            and isinstance(c["path"], str) and c["path"].startswith("/") for name, c in contexts.items()):
        raise Denied("invalid operations policy")
    return contexts


def image_plan(args):
    fields(args, action=("pull", "build", "tag", "remove"), reference=r"[a-zA-Z0-9][a-zA-Z0-9_.:/@-]{0,511}",
           tag=optional(LOCAL_TAG))
    action, reference, tag = args["action"], args["reference"], args["tag"]
    if (tag is not None) != (action in {"build", "tag"}):
        raise Denied("invalid arguments")
    if action == "pull":
        if not image_allowed(reference):
            raise Denied("image must be pinned by digest and come from an approved repository")
        return {"action": action, "image": reference, "no_changes": exists("image", reference)}, None
    if action == "build":
        context = build_contexts().get(reference)
        if context is None:
            raise Denied("build context is not approved in the target policy")
        if exists("image", tag):
            raise Denied("this tag already exists; choose a new one")
        return {"action": action, "tag": tag, **describe_build(Path(context["path"]), context["dockerfile"])}, None
    item = scoped("image", reference)
    if action == "tag":
        if exists("image", tag):
            raise Denied("this tag already exists; choose a new one")
        return {"action": action, "image": project("image", item), "tag": tag}, item["Id"]
    users = sorted(c["Name"].lstrip("/") for c in listing("container") if c["Image"] == item["Id"])
    if users:
        raise Denied("image is used by a container")
    return {"action": action, "image": project("image", item), "reference": reference,
            "rollback": "Pull or build the image again."}, item["Id"]


def image_apply(args, preview, job):
    action, reference, tag = args["action"], args["reference"], args["tag"]
    if action == "pull":
        if not preview["no_changes"]:
            mutate("pull", "--quiet", reference, reason="image pull failed", timeout=600)
        return {"image": project("image", inspect_all("image", [reference])[0]), "changed": not preview["no_changes"]}
    if action == "build":
        return {"tag": tag, "image_id": build_image(preview, tag, job)}
    if action == "tag":
        mutate("tag", reference, tag, reason="image could not be tagged")
        return {"tag": tag}
    mutate("image", "rm", "--no-prune", reference, reason="image could not be removed")
    return {"removed": reference}


def environment_file(name):
    """Root-only file on the target. Names are reviewable, values never leave it."""
    if name is None:
        return None, []
    path = settings().get("env_files", {}).get(name)
    if not isinstance(path, str) or not path.startswith("/"):
        raise Denied("environment file is not approved in the target policy")
    return read_environment(Path(path))


def read_environment_bytes(path):
    try:
        data = ops_common.read_regular(path, 64 * 1024, private=True)
        rows = [line.strip() for line in data.decode("utf-8").splitlines()]
    except (OSError, UnicodeError):
        raise Denied("environment file is unavailable") from None
    keys = []
    for row in rows:
        if row and not row.startswith("#"):
            key, separator, _ = row.partition("=")
            if not separator or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,99}", key) or key in keys:
                raise Denied("environment file has an invalid or duplicate line")
            keys.append(key)
    return data, sorted(keys)


def read_environment(path):
    return path, read_environment_bytes(path)[1]


def memory_limit():
    limit = settings().get("max_memory_mb", 1024)
    if type(limit) is not int or not 64 <= limit <= 65536:
        raise Denied("invalid operations policy")
    return limit


def ports_valid(value):
    return isinstance(value, list) and len(value) <= 10 and all(
        isinstance(p, dict) and set(p) == {"host", "container"} and port_allowed(p["host"])
        and type(p["container"]) is int and 1 <= p["container"] <= 65535 for p in value)


def volumes_valid(value):
    return isinstance(value, list) and len(value) <= 10 and all(
        isinstance(v, dict) and set(v) == {"name", "target", "read_only"} and isinstance(v["name"], str)
        and re.fullmatch(NAME, v["name"]) and target_valid(v["target"]) and type(v["read_only"]) is bool for v in value)


def target_valid(path):
    return (isinstance(path, str) and re.fullmatch(r"(/[A-Za-z0-9_][A-Za-z0-9_.-]*){1,10}", path) is not None
            and path.split("/")[1] not in {"proc", "sys", "dev"} and not path.startswith(("/var/run", "/run/docker")))


def command_valid(value):
    return isinstance(value, list) and len(value) <= 50 and all(
        isinstance(c, str) and 1 <= len(c) <= 1024 and c.isprintable() for c in value)


def prepare_create(args):
    if not ports_valid(args.get("ports")):
        raise Denied("published ports are not approved in the target policy")
    fields(args, name=NAME, image=PINNED + "|" + DIGEST, command=command_valid, environment_file=optional(NAME),
           network=optional(NAME), ports=ports_valid, volumes=volumes_valid, memory_mb=integer(16, memory_limit()),
           cpus=integer(1, 8), read_only=boolean, user=optional(r"[0-9]{1,6}(:[0-9]{1,6})?"),
           capabilities=lambda v: v == [] or names("|".join(CAPABILITIES), 6)(v), health_timeout=integer(5, 300))
    if exists("container", args["name"]):
        raise Denied("a container with this name already exists")
    if "@" in args["image"] and not image_allowed(args["image"]):
        raise Denied("image must be pinned by digest and come from an approved repository")
    image = scoped("image", args["image"])
    if args["network"] is not None:
        scoped("network", args["network"])
    for volume in args["volumes"]:
        scoped("volume", volume["name"])
    path, keys = environment_file(args["environment_file"])
    data, checked = read_environment_bytes(path) if path else (None, [])
    if checked != keys:
        raise Denied("environment names changed during planning")
    preview = {**args, "action": "create", "environment_names": keys, "published_on": "127.0.0.1",
               "security": "All capabilities dropped except those listed, no new privileges, 256 process limit",
               "rollback": "The new container is removed if it does not become healthy."}
    return preview, [image["Id"], sha256(data) if data is not None else None], (image["Id"], data)


def create_plan(args):
    preview, state, _ = prepare_create(args)
    return preview, state


def wait_healthy(name, timeout):
    """Return the final state; without a health check, require five stable seconds."""
    deadline = time.monotonic() + timeout
    stable = time.monotonic() + min(5, timeout)
    while True:
        item = inspect_all("container", [name])[0]
        state, health = item["State"]["Status"], health_of(item)
        summary = {"state": state, "health": health, "exit_code": item["State"]["ExitCode"]}
        if state != "running" or health == "unhealthy" or item.get("RestartCount", 0):
            return False, summary
        if health == "healthy" or (health == "none" and time.monotonic() >= stable):
            return True, summary
        if time.monotonic() >= deadline:
            return False, summary
        time.sleep(0.5)


def create_apply(args, preview, job, prepared=None):
    if prepared is None:
        raise Denied("verified container snapshot required")
    identity, environment = prepared
    if scoped("image", args["image"])["Id"] != identity:
        raise Denied("container image identity changed")
    flags = ["--label", LABEL, "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--pids-limit", "256",
             "--memory", f"{args['memory_mb']}m", "--cpus", str(args["cpus"]), "--restart", "unless-stopped",
             "--log-driver", "json-file"]
    flags += [part for key, value in LOG_OPTIONS.items() for part in ("--log-opt", f"{key}={value}")]
    flags += [part for cap in args["capabilities"] for part in ("--cap-add", cap)]
    flags += [part for p in args["ports"] for part in ("--publish", f"127.0.0.1:{p['host']}:{p['container']}")]
    flags += [part for v in args["volumes"] for part in
              ("--volume", f"{v['name']}:{v['target']}" + (":ro" if v["read_only"] else ""))]
    flags += ["--network", args["network"]] if args["network"] else []
    flags += ["--user", args["user"]] if args["user"] else []
    flags += ["--read-only", "--tmpfs", "/tmp"] if args["read_only"] else []
    try:
        with tempfile.TemporaryDirectory(prefix=".environment-", dir=private_dir(ops_common.STATE / "container-env")) as directory:
            if environment is not None:
                path = Path(directory) / "environment"
                atomic_write(path, environment, 0o600)
                flags += ["--env-file", str(path)]
            mutate("run", "--detach", "--pull", "never", "--name", args["name"], *flags, identity, *args["command"],
                   reason="container could not be started", timeout=120)
        healthy, summary = wait_healthy(args["name"], args["health_timeout"])
    except Failed:
        docker("container", "rm", "--force", args["name"], clip=True)
        raise
    if not healthy:
        mutate("container", "rm", "--force", args["name"], reason="unhealthy container could not be removed")
        raise Failed("container did not become healthy and was removed", **summary)
    return {"created": args["name"], **summary}


def container_plan(args):
    fields(args, name=NAME, action=("start", "stop", "restart", "remove"))
    item, action = scoped("container", args["name"]), args["action"]
    running = item["State"]["Status"] == "running"
    if action == "remove":
        if labels_of("container", item).get(PROJECT_LABEL):
            raise Denied("container belongs to a compose project; change the project instead")
        if running:
            raise Denied("stop the container before removing it")
    preview = {"action": action, "container": project("container", item),
               "no_changes": (action == "start" and running) or (action == "stop" and not running)}
    if action == "remove":
        preview["warning"] = "Deletes the container's writable layer. Named volumes are kept."
    return preview, [item["Id"], item["State"]["StartedAt"]]


def container_apply(args, preview, job):
    action, name = args["action"], args["name"]
    if preview["no_changes"]:
        return {"changed": False, "state": preview["container"]["state"]}
    if action == "remove":
        mutate("container", "rm", name, reason="container could not be removed")
        return {"removed": name}
    mutate("container", action, name, reason="container state could not be changed", timeout=100)
    if action == "stop":
        return {"changed": True, "state": inspect_all("container", [name])[0]["State"]["Status"]}
    healthy, summary = wait_healthy(name, 60)
    if not healthy:
        raise Failed("container is not healthy after the change", **summary)
    return {"changed": True, **summary}


READS = {}
WRITES = {"docker.image": (image_plan, image_apply), "docker.container": (container_plan, container_apply),
          "docker.create": (create_plan, create_apply)}
