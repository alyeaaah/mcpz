"""Scoped Nginx reverse-proxy sites. Only files MCPZ created are ever changed."""
import difflib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import time

import ops_common
from ops_common import (Denied, Failed, Uncertain, atomic_write, boolean, canonical, clip_text, fields, fsync_dir, integer,
                        optional, policy, private_dir, run, sha256, trusted)
from ops_system import SYSTEMCTL, unit_state

NGINX = "/usr/sbin/nginx"
AVAILABLE, ENABLED = Path("/etc/nginx/sites-available"), Path("/etc/nginx/sites-enabled")
CONF_D = Path("/etc/nginx/conf.d")
WEBROOT = Path("/var/lib/mcpz-acme")
LIVE = Path("/etc/letsencrypt/live")
IPV6 = Path("/proc/net/if_inet6")
HTTP_PORT, HTTPS_PORT = 80, 443
SITE = r"[a-z0-9][a-z0-9-]{0,39}"
DOMAIN = r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]"
UPSTREAM = r"[a-z0-9][a-z0-9.-]{0,252}:[0-9]{2,5}"
PATH = r"/[A-Za-z0-9._~/-]{0,200}"
MARKER = "# Managed by MCPZ: "
IDENTITY = "/.well-known/mcpz-site"


def settings():
    data = policy("nginx", {})
    if not set(data) <= {"domains", "upstreams"}:
        raise Denied("invalid operations policy")
    return data


def domain_allowed(domain):
    """Exact names, or *.example.com for exactly one extra label."""
    return any(isinstance(rule, str) and (domain == rule or rule.startswith("*.") and domain.split(".", 1)[1] == rule[2:])
               for rule in settings().get("domains", []))


def upstream_allowed(upstream):
    host, port = upstream.rsplit(":", 1)
    for rule in settings().get("upstreams", []):
        match = re.fullmatch(r"([a-z0-9.-]+):([0-9]{2,5})(?:-([0-9]{2,5}))?", rule) if isinstance(rule, str) else None
        if match and host == match[1] and int(match[2]) <= int(port) <= int(match[3] or match[2]) <= 65535:
            return True
    return False


def certificate_name(domain):
    """Test certificates use their own lineage so they never replace real ones."""
    ca = policy("tls", {}).get("ca")
    if ca not in {"staging", "production"}:
        raise Denied("invalid operations policy")
    return domain if ca == "production" else "staging-" + domain


def fingerprint(config):
    """Lets the probe tell this exact revision from old workers or another site."""
    return sha256(canonical(config))[:32]


def file_of(site):
    return AVAILABLE / f"mcpz-{site}.conf"


def render(site, config):
    domain, variable = config["domain"], "mcpz_" + site.replace("-", "_")
    ipv6 = IPV6.exists() and bool(IPV6.read_text().strip())

    def listen(port, suffix=""):
        return f"    listen {port}{suffix};\n" + (f"    listen [::]:{port}{suffix};\n" if ipv6 else "")
    common = (f"    server_name {domain};\n    server_tokens off;\n    client_max_body_size {config['max_body_mb']}m;\n"
              f"    location = {IDENTITY} {{\n        default_type text/plain;\n"
              f"        return 200 {fingerprint(config)};\n    }}\n")
    upgrade = (f"        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection ${variable}_connection;\n"
               "        proxy_read_timeout 3600s;\n") if config["websocket"] else ""
    proxy = ("    location / {\n"
             f"        proxy_pass http://{config['upstream']};\n        proxy_http_version 1.1;\n"
             "        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n"
             "        proxy_set_header X-Forwarded-For $remote_addr;\n        proxy_set_header X-Forwarded-Proto $scheme;\n"
             f"{upgrade}    }}\n")
    text = MARKER + canonical(config) + "\n"
    if config["websocket"]:
        text += f"map $http_upgrade ${variable}_connection {{\n    default upgrade;\n    '' close;\n}}\n"
    challenge = (f"    location ^~ /.well-known/acme-challenge/ {{\n        root {WEBROOT};\n"
                 "        default_type text/plain;\n    }\n")
    redirect = "    location / {\n        return 301 https://$host$request_uri;\n    }\n"
    text += f"server {{\n{listen(HTTP_PORT)}{common}{challenge}{redirect if config['tls'] else proxy}}}\n"
    if config["tls"]:
        live = LIVE / certificate_name(domain)
        text += (f"server {{\n{listen(HTTPS_PORT, ' ssl')}{common}"
                 f"    ssl_certificate {live}/fullchain.pem;\n    ssl_certificate_key {live}/privkey.pem;\n"
                 f"    ssl_protocols TLSv1.2 TLSv1.3;\n{proxy}}}\n")
    return text


def managed():
    """Configurations MCPZ wrote, keyed by site name."""
    sites = {}
    for path in sorted(AVAILABLE.glob("mcpz-*.conf")):
        text = read_site(path)
        if text is not None:
            sites[path.name[5:-5]] = config_of(text)
    return sites


def config_of(text):
    return json.loads(text.split("\n", 1)[0][len(MARKER):])


def read_site(path):
    try:
        trusted(path)
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    if not text.startswith(MARKER):
        raise Denied("a site file with this name was not created by MCPZ")
    return text


def enabled(site):
    link = ENABLED / file_of(site).name
    if not os.path.lexists(link):
        return False
    if not link.is_symlink() or Path(os.readlink(link)) != file_of(site):
        raise Denied("site link was not created by MCPZ")
    return True


def claimed(domain, site):
    """Whether any other enabled configuration already serves this domain."""
    for path in [*ENABLED.glob("*"), *CONF_D.glob("*.conf")]:
        if path.name == file_of(site).name:
            continue
        try:
            text = re.sub(r"#[^\n]*", "", path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        if any(domain in names.split() for names in re.findall(r"\bserver_name\s+([^;]+);", text)):
            return True
    return False


def valid():
    try:
        return run([NGINX, "-t", "-q"], timeout=30, clip=True).code == 0
    except (OSError, subprocess.SubprocessError):
        return False


def reload():
    try:
        code = run([SYSTEMCTL, "reload", "--no-ask-password", "--", "nginx.service"], timeout=60, clip=True).code
    except (OSError, subprocess.SubprocessError):
        return False
    return code == 0 and unit_state("nginx.service")["ActiveState"] == "active"


def request(config, path):
    """One request to the local listener. Certificate trust is not judged here."""
    if config["tls"]:
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        raw = socket.create_connection(("127.0.0.1", HTTPS_PORT), timeout=3)
        connection = http.client.HTTPConnection(config["domain"], HTTPS_PORT, timeout=3)
        # Connect locally while still sending the site's name in the handshake.
        connection.sock = context.wrap_socket(raw, server_hostname=config["domain"])
    else:
        connection = http.client.HTTPConnection("127.0.0.1", HTTP_PORT, timeout=3)
    try:
        connection.request("GET", path, headers={"Host": config["domain"], "Connection": "close"})
        response = connection.getresponse()
        return response.status, response.read(64)
    finally:
        connection.close()


def answering(config, expected=True):
    """Wait until this exact revision repeatedly does (or does not) answer.

    A reload returns before old workers stop, so one response proves nothing.
    """
    deadline, matches = time.monotonic() + 10, 0
    while time.monotonic() < deadline:
        try:
            found = request(config, IDENTITY) == (200, fingerprint(config).encode())
        except (OSError, http.client.HTTPException):
            found = False
        matches = matches + 1 if found == expected else 0
        if matches == 3:
            return True
        time.sleep(0.2)
    return False


def probe(config):
    """Confirm the new revision is live, then check the optional health path."""
    if not answering(config):
        return None
    if config["health_path"] is None:
        return 200  # The application may legitimately not run yet.
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        try:
            status = request(config, config["health_path"])[0]
            if status < 400:
                return status
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.5)
    return None


def sites(args):
    fields(args)
    if not Path(NGINX).exists():
        return {"installed": False, "sites": [], "other_sites": 0}
    known = managed()
    others = {p.name for p in ENABLED.glob("*")} - {file_of(site).name for site in known}
    return {"installed": True, "active": unit_state("nginx.service")["ActiveState"], "configuration_valid": valid(),
            "sites": [{"site": site, "enabled": enabled(site), **config} for site, config in known.items()][:50],
            "other_sites": len(others)}


def config_valid(value):
    return value is None or bool(fields(
        value, domain=DOMAIN, upstream=UPSTREAM, websocket=boolean, tls=boolean, max_body_mb=integer(1, 1024),
        health_path=optional(PATH)))


def site_plan(args):
    fields(args, action=("put", "enable", "disable"), site=SITE, config=config_valid)
    action, site, config = args["action"], args["site"], args["config"]
    if (action == "put") != (config is not None):
        raise Denied("invalid arguments")
    if not Path(NGINX).exists():
        raise Denied("nginx is not installed; plan an approved package install first")
    for directory in (AVAILABLE, ENABLED):
        trusted(directory, directory=True)
    if unit_state("nginx.service")["ActiveState"] != "active":
        raise Denied("nginx is not running")
    if not valid():
        raise Denied("the existing nginx configuration is already invalid; fix it first")
    old, was_enabled = read_site(file_of(site)), enabled(site)
    if old is None and action != "put":
        raise Denied("site does not exist")
    if action == "put":
        new = render(site, config)
    else:
        new, config = old, config_of(old)
    if not domain_allowed(config["domain"]) or not upstream_allowed(config["upstream"]):
        raise Denied("domain or upstream is not approved in the target policy")
    now_enabled = action != "disable"
    if now_enabled and claimed(config["domain"], site):
        raise Denied("another site already serves this domain")
    if config["tls"] and now_enabled and not (LIVE / certificate_name(config["domain"]) / "fullchain.pem").exists():
        raise Denied("issue a certificate for this domain first")
    diff = difflib.unified_diff((old or "").splitlines(), new.splitlines(), "current", "planned", lineterm="", n=2)
    return {"action": action, "site": site, "config": config, "file": str(file_of(site)), "enabled_before": was_enabled,
            "enabled_after": now_enabled, "diff": clip_text("\n".join(diff), 12000),
            "no_changes": old == new and was_enabled == now_enabled,
            "rollback": "Restored automatically if validation, reload or the health check fails."}, old


def place(site, text, on):
    """Put one site into an exact state."""
    path, link = file_of(site), ENABLED / file_of(site).name
    if text is None:
        path.unlink(missing_ok=True)
    else:
        atomic_write(path, text.encode())
    if on and not os.path.lexists(link):
        os.symlink(path, link)
    elif not on and os.path.lexists(link):
        link.unlink()
    fsync_dir(ENABLED)


def site_apply(args, preview, job):
    site, config = args["site"], preview["config"]
    if preview["no_changes"]:
        return {"changed": False, "enabled": preview["enabled_after"]}
    old, was_enabled = read_site(file_of(site)), enabled(site)
    atomic_write(private_dir(ops_common.STATE / "nginx") / f"{job}.json",
                 canonical({"site": site, "text": old, "enabled": was_enabled}).encode(), 0o600)
    WEBROOT.mkdir(mode=0o755, exist_ok=True)
    reason, status = None, None
    try:
        place(site, render(site, config) if args["action"] == "put" else old, preview["enabled_after"])
        if not valid():
            reason = "nginx rejected the configuration"
        elif not reload():
            reason = "nginx could not be reloaded"
        elif preview["enabled_after"]:
            status = probe(config)
            reason = None if status is not None else "the site failed its health check"
        elif was_enabled and not answering(config, expected=False):
            reason = "the site kept answering after it was disabled"
    except OSError:
        reason = "site files could not be written"
    if reason:
        try:
            place(site, old, was_enabled)
            restored = valid() and reload() and (
                answering(config_of(old)) if was_enabled else answering(config, expected=False))
        except OSError:
            restored = False
        if not restored:
            raise Uncertain(reason + " and the previous configuration could not be restored")
        raise Failed(reason + "; the previous configuration was restored")
    return {"changed": True, "enabled": preview["enabled_after"], "status": status}


READS = {"nginx.sites": sites}
WRITES = {"nginx.site": (site_plan, site_apply)}
