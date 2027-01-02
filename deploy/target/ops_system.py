"""Ubuntu packages and systemd services restricted to operator allowlists."""
import re
import subprocess

from ops_common import Denied, Failed, Uncertain, boolean, check, clip_text, fields, integer, names, optional, policy, run

APT = "/usr/bin/apt-get"
SYSTEMCTL = "/usr/bin/systemctl"
PACKAGE = r"[a-z0-9][a-z0-9+.-]{1,63}"
SERVICE = r"[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,99}\.service"
# Removing or replacing these can lock out the operator or break this helper.
PROTECTED_PACKAGES = re.compile(
    r"(openssh-.*|sudo|systemd.*|python3.*|openssl|libssl.*|libc6|libc-bin|apt.*|dpkg|base-files|bash|dash|"
    r"coreutils|util-linux|mount|passwd|login|init|linux-.*|grub.*|netplan.*|ubuntu-(minimal|server|standard)|"
    r"ca-certificates|libpam.*|ufw|nftables|iptables)")
PROTECTED_SERVICES = re.compile(r"(ssh|sshd|systemd-.*|dbus.*|networking|NetworkManager|ufw|nftables)(@.*)?\.service")
APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_SUSPEND": "1", "APT_LISTCHANGES_FRONTEND": "none"}
APT_OPTIONS = ["-o", "Dpkg::Options::=--force-confold", "-o", "DPkg::Lock::Timeout=30",
               "-o", "APT::Get::AllowUnauthenticated=false", "-o", "APT::Get::Allow-Downgrades=false"]
ACTION = re.compile(r"(Inst|Remv) ([^ ]+)(?: \[([^\]]*)\])?(?: \(([^ ]+) .*\))?")


def allowed_packages():
    allowed = policy("packages", [])
    if not all(isinstance(p, str) and re.fullmatch(PACKAGE, p) for p in allowed):
        raise Denied("invalid operations policy")
    return allowed


def installed_versions():
    output = check(["/usr/bin/dpkg-query", "-W", "-f", "${Package}\t${db:Status-Abbrev}\t${Version}\n"],
                   "package database unavailable", cap=4 * 1024 * 1024)
    rows = (line.split("\t") for line in output.text.splitlines())
    return {row[0]: row[2] for row in rows if len(row) == 3 and row[1].strip() == "ii"}


def packages_list(args):
    fields(args, prefix=optional(r"[a-z0-9][a-z0-9+.-]{0,63}"), approved_only=boolean,
           offset=integer(0, 100000), limit=integer(1, 200))
    installed, allowed = installed_versions(), set(allowed_packages())
    selected = sorted(allowed if args["approved_only"] else set(installed) | allowed)
    selected = [name for name in selected if name.startswith(args["prefix"] or "")]
    page = selected[args["offset"]:args["offset"] + args["limit"]]
    end = args["offset"] + len(page)
    return {"packages": [{"name": name, "installed": installed.get(name), "approved": name in allowed}
                         for name in page],
            "total": len(selected), "next_offset": end if end < len(selected) else None}


def simulate(arguments):
    """Exact apt resolution without root effects; returns installs and removals."""
    result = check([APT, "-s", "-q", *APT_OPTIONS, *arguments], "apt cannot resolve this request",
                   timeout=60, env=APT_ENV, cap=1024 * 1024)
    installs, removals = [], []
    for line in result.text.splitlines():
        match = ACTION.match(line)
        if match and match[1] == "Inst":
            installs.append({"name": match[2], "from": match[3], "to": match[4]})
        elif match:
            removals.append({"name": match[2], "version": match[3]})
    return sorted(installs, key=lambda i: i["name"]), sorted(removals, key=lambda i: i["name"])


def package_arguments(action, packages):
    return {"install": ["--no-install-recommends", "--no-upgrade", "install"],
            "upgrade": ["--no-install-recommends", "--only-upgrade", "install"],
            "remove": ["remove"]}[action] + packages


def packages_plan(args):
    fields(args, action=("install", "upgrade", "remove"), packages=names(PACKAGE, 10))
    allowed, requested = set(allowed_packages()), args["packages"]
    if not set(requested) <= allowed:
        raise Denied("package is not approved in the target policy")
    installs, removals = simulate(package_arguments(args["action"], requested))
    if args["action"] == "remove":
        if installs or any(PROTECTED_PACKAGES.fullmatch(item["name"]) for item in removals):
            raise Denied("removal affects protected packages")
        if not {item["name"] for item in removals} <= allowed:
            raise Denied("removal affects packages outside the target policy")
    elif removals:
        raise Denied("request would remove installed packages")
    elif args["action"] == "upgrade" and any(
            item["from"] and item["name"] not in allowed for item in installs):
        raise Denied("upgrade affects packages outside the target policy")
    if any(item["from"] and PROTECTED_PACKAGES.fullmatch(item["name"]) for item in installs):
        raise Denied("request would change protected packages")
    current = installed_versions()
    versions = {name: current.get(name) for name in requested}
    preview = {"action": args["action"], "current": versions, "install": installs, "remove": removals,
               "no_changes": not installs and not removals,
               "rollback": "Package changes are not reverted automatically; configuration files are kept."}
    return preview, None


def packages_apply(args, preview, job):
    if preview["no_changes"]:
        return {"changed": False, "installed": preview["current"]}
    arguments = package_arguments(args["action"], args["packages"])
    if args["action"] != "remove":
        # Pin the exact reviewed versions, including dependencies.
        arguments = ["--no-install-recommends", "install"] + [f"{i['name']}={i['to']}" for i in preview["install"]]
    before = installed_versions()
    try:
        result = run([APT, "-y", "-q", *APT_OPTIONS, *arguments], timeout=540, env=APT_ENV, clip=True)
    except subprocess.TimeoutExpired:
        raise Uncertain("apt timed out; run dpkg --audit on the target") from None
    after = installed_versions()
    audit = run(["/usr/bin/dpkg", "--audit"], clip=True)
    summary = {"changed": before != after, "installed": {n: after.get(n) for n in args["packages"]}}
    if audit.stdout or audit.code:
        raise Uncertain("a package is left unconfigured; run dpkg --audit on the target", **summary)
    if result.code != 0:
        locked = b"Could not get lock" in result.stderr or b"Unable to acquire" in result.stderr
        raise Failed("package manager is locked" if locked else "apt reported a failure", **summary)
    expected = ({i["name"]: None for i in preview["remove"]} if args["action"] == "remove"
                else {i["name"]: i["to"] for i in preview["install"]})
    if any(after.get(name) != version for name, version in expected.items()):
        raise Uncertain("installed versions differ from the approved plan", **summary)
    dependencies = [i["name"] for i in preview["install"] if not i["from"] and i["name"] not in args["packages"]]
    if args["action"] != "remove" and dependencies:
        run(["/usr/bin/apt-mark", "auto", *dependencies], clip=True)
    return summary


def refresh_plan(args):
    fields(args)
    policy("packages", [])
    return {"action": "refresh package index from already configured sources", "installs": []}, None


def refresh_apply(args, preview, job):
    result = run([APT, "-q", *APT_OPTIONS, "-o", "APT::Update::Error-Mode=any", "update"],
                 timeout=180, env=APT_ENV, clip=True)
    if result.code != 0:
        raise Failed("package index refresh failed; the previous index is retained")
    return {"refreshed": True}


PROPERTIES = ("Id", "LoadState", "ActiveState", "SubState", "UnitFileState", "FragmentPath", "InvocationID")


def unit_state(unit):
    output = check([SYSTEMCTL, "show", "--no-pager", "--property=" + ",".join(PROPERTIES), "--", unit],
                   "service state unavailable", cap=8192)
    state = dict(line.split("=", 1) for line in output.text.splitlines() if "=" in line)
    if not set(PROPERTIES) <= set(state):
        raise Denied("service state unavailable")
    return {name: state[name] for name in PROPERTIES}


def allowed_services():
    allowed = policy("services", [])
    if not all(isinstance(s, str) and re.fullmatch(SERVICE, s) for s in allowed):
        raise Denied("invalid operations policy")
    return allowed


def services_list(args):
    fields(args)
    return {"services": [{"name": name, "load": s["LoadState"], "active": s["ActiveState"],
                          "sub": s["SubState"], "enabled": s["UnitFileState"]}
                         for name in allowed_services()[:64] for s in (unit_state(name),)]}


def services_plan(args):
    fields(args, service=SERVICE, action=("start", "stop", "restart", "reload"))
    unit, action = args["service"], args["action"]
    if unit not in allowed_services() or PROTECTED_SERVICES.fullmatch(unit):
        raise Denied("service is not approved in the target policy")
    state = unit_state(unit)
    if state["LoadState"] != "loaded" or state["Id"] != unit:
        raise Denied("service is not installed")
    if action == "reload" and state["ActiveState"] != "active":
        raise Denied("only an active service can be reloaded")
    satisfied = {"start": "active", "stop": "inactive"}.get(action) == state["ActiveState"]
    return {"service": unit, "action": action, "active": state["ActiveState"], "sub": state["SubState"],
            "no_changes": satisfied}, state


def services_apply(args, preview, job):
    unit, action = args["service"], args["action"]
    if preview["no_changes"]:
        return {"changed": False, "active": preview["active"]}
    try:
        result = run([SYSTEMCTL, action, "--no-ask-password", "--", unit], timeout=100, clip=True)
    except subprocess.TimeoutExpired:
        raise Uncertain("service manager timed out") from None
    active = unit_state(unit)["ActiveState"]
    if result.code != 0 or active != ("inactive" if action == "stop" else "active"):
        raise Failed("service did not reach the requested state", active=clip_text(active, 32))
    return {"changed": True, "active": active}


READS = {"packages.list": packages_list, "services.list": services_list}
WRITES = {"packages.refresh": (refresh_plan, refresh_apply),
          "packages.change": (packages_plan, packages_apply),
          "services.change": (services_plan, services_apply)}
