"""Install Docker Engine and Compose from one reviewed, signed APT repository."""
from pathlib import Path
import re
import subprocess

from ops_common import (CONFIG, Denied, Failed, Uncertain, atomic_write, check, fields, policy, run, sha256,
                        trusted)
from ops_system import APT, APT_ENV, APT_OPTIONS, PROTECTED_PACKAGES, installed_versions, simulate, unit_state

PACKAGES = ("containerd.io", "docker-buildx-plugin", "docker-ce", "docker-ce-cli", "docker-compose-plugin")
CONFLICTS = ("docker.io", "docker-compose", "docker-compose-v2", "docker-doc", "podman-docker", "containerd", "runc",
             "moby-engine")
OFFICIAL = "https://download.docker.com/linux/ubuntu"
# Docker Release (CE deb) signing key.
OFFICIAL_FINGERPRINT = "9DC858229FC7DD38854AE2D88D81803C0EBFCD88"  # pragma: allowlist secret (public signing key fingerprint)
SOURCE = Path("/etc/apt/sources.list.d/mcpz-docker.sources")
KEYRING = Path("/etc/apt/keyrings/mcpz-docker.asc")
OS_RELEASE = Path("/etc/os-release")
DOCKER_BINARY = Path("/usr/bin/docker")
SOURCE_ONLY = ["-o", f"Dir::Etc::sourcelist={SOURCE}", "-o", "Dir::Etc::sourceparts=-", "-o", "APT::Get::List-Cleanup=0",
               "-o", "APT::Update::Error-Mode=any"]


def settings():
    """Reviewed versions, plus an optional operator-approved mirror with its own key."""
    data = policy("docker_engine", {})
    if not set(data) <= {"versions", "repository", "fingerprint", "suite", "component"}:
        raise Denied("invalid operations policy")
    versions = data.get("versions")
    repository = data.get("repository", OFFICIAL)
    fingerprint = data.get("fingerprint", OFFICIAL_FINGERPRINT)
    if (not isinstance(versions, dict) or set(versions) != set(PACKAGES)
            or not all(isinstance(v, str) and re.fullmatch(r"[0-9][A-Za-z0-9.+:~-]{0,99}", v) for v in versions.values())
            or not re.fullmatch(r"(https://[A-Za-z0-9.-]+(/[A-Za-z0-9._-]+)*|file:(/[A-Za-z0-9._-]+)+)", repository)
            or not re.fullmatch(r"[A-F0-9]{40}", fingerprint)
            or (repository == OFFICIAL and fingerprint != OFFICIAL_FINGERPRINT)):
        raise Denied("invalid operations policy")
    return versions, repository, fingerprint, data.get("suite"), data.get("component", "stable")


def platform():
    values = {}
    for line in OS_RELEASE.read_text().splitlines():
        key, _, value = line.partition("=")
        values[key] = value.strip().strip('"')
    architecture = check(["/usr/bin/dpkg", "--print-architecture"], "architecture unavailable").text.strip()
    codename = values.get("VERSION_CODENAME", "")
    if values.get("ID") != "ubuntu" or architecture not in {"amd64", "arm64"} or not re.fullmatch(r"[a-z]{3,20}", codename):
        raise Denied("only Ubuntu on amd64 or arm64 is supported")
    return values.get("VERSION_ID", ""), codename, architecture


def signing_key(fingerprint):
    """The operator provisions this file; it is verified, never downloaded."""
    path = CONFIG / "docker-archive-keyring.asc"
    try:
        trusted(path)
    except FileNotFoundError:
        raise Denied("provision docker-archive-keyring.asc on the target first") from None
    data = path.read_bytes()
    listing = check(["/usr/bin/gpg", "--no-options", "--no-default-keyring", "--homedir", str(CONFIG), "--no-permission-warning",
                     "--lock-never", "--batch", "--with-colons", "--show-keys", str(path)], "signing key cannot be read").text
    rows = [line.split(":") for line in listing.splitlines()]
    if sum(row[0] == "pub" for row in rows) != 1 or next((r[9] for r in rows if r[0] == "fpr"), None) != fingerprint:
        raise Denied("docker signing key does not match the reviewed fingerprint")
    return data


def plan(args):
    fields(args)
    versions, repository, fingerprint, suite, component = settings()
    release, codename, architecture = platform()
    installed = installed_versions()
    current = {name: installed.get(name) for name in PACKAGES}
    preview = {"os": f"ubuntu {release}", "architecture": architecture, "repository": repository,
               "signing_key": fingerprint, "versions": versions, "current": current}
    if current == versions:
        active = unit_state("docker.service")["ActiveState"]
        if active != "active":
            raise Denied("docker is installed but its service is not active")
        return {**preview, "no_changes": True}, None
    present = [name for name in CONFLICTS if name in installed]
    if any(current.values()) or present or DOCKER_BINARY.exists():
        # An upgrade restarts the daemon and every workload on it.
        raise Denied("a container runtime already exists; it is preserved and must be changed manually")
    key = signing_key(fingerprint)
    if SOURCE.exists() or KEYRING.exists():
        raise Denied("an earlier docker repository configuration exists")
    suite = suite or codename
    source = f"Types: deb\nURIs: {repository}\nSuites: {suite}\n"
    source += "" if suite.endswith("/") else f"Components: {component}\n"
    source += f"Architectures: {architecture}\nSigned-By: {KEYRING}\n"
    return {**preview, "no_changes": False, "source_file": str(SOURCE), "source": source,
            "impact": "Adds one repository, installs the listed versions and missing dependencies, and starts docker. "
                      "Apply refuses to remove or upgrade any installed package.",
            "rollback": "Before installation the repository is removed again. Afterwards remove the five packages "
                        "manually; /var/lib/docker is never deleted."}, sha256(key)


def apply(args, preview, job):
    if preview["no_changes"]:
        return {"changed": False, "versions": preview["versions"]}
    versions = preview["versions"]
    before = installed_versions()
    KEYRING.parent.mkdir(mode=0o755, exist_ok=True)
    try:
        atomic_write(KEYRING, signing_key(preview["signing_key"]))
        atomic_write(SOURCE, preview["source"].encode())
        if run([APT, "-q", *APT_OPTIONS, *SOURCE_ONLY, "update"], timeout=180, env=APT_ENV, clip=True).code != 0:
            raise Failed("docker repository could not be verified")
        pinned = [f"{name}={versions[name]}" for name in PACKAGES]
        try:
            installs, removals = simulate(["--no-install-recommends", "install", *pinned])
        except Denied:
            raise Failed("reviewed docker versions are not available") from None
        if (removals or any(i["from"] for i in installs)
                or any(PROTECTED_PACKAGES.fullmatch(i["name"]) for i in installs)):
            raise Failed("installation would change existing packages")
        resolved = [f"{i['name']}={i['to']}" for i in installs]
    except BaseException:
        SOURCE.unlink(missing_ok=True)
        KEYRING.unlink(missing_ok=True)
        raise
    try:
        result = run([APT, "-y", "-q", *APT_OPTIONS, "--no-install-recommends", "install", *resolved],
                     timeout=600, env=APT_ENV, clip=True)
    except subprocess.TimeoutExpired:
        raise Uncertain("docker installation timed out; run dpkg --audit on the target") from None
    after = installed_versions()
    if after == before and result.code != 0:
        SOURCE.unlink(missing_ok=True)
        KEYRING.unlink(missing_ok=True)
        raise Failed("docker installation failed and nothing was installed")
    if result.code != 0 or any(after.get(name) != version for name, version in versions.items()):
        raise Uncertain("docker is partly installed; run dpkg --audit on the target")
    compose = run(["/usr/bin/docker", "compose", "version", "--short"], clip=True)
    server = run(["/usr/bin/docker", "version", "--format", "{{.Server.Version}}"], clip=True)
    active = unit_state("docker.service")["ActiveState"]
    health = {"service": active, "engine": server.text.strip()[:64] if server.code == 0 else None,
              "compose": compose.text.strip()[:64] if compose.code == 0 else None}
    if active != "active" or not health["engine"] or not health["compose"]:
        raise Failed("docker was installed but did not pass verification", **health)
    return {"changed": True, "versions": versions, "installed": [i["name"] for i in installs], **health}


READS = {}
WRITES = {"docker.install": (plan, apply)}
