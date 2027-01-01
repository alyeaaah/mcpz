"""Certbot webroot certificates for MCPZ-managed sites. Private keys are never read out."""
import datetime
import http.client
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import time

import ops_common
import ops_nginx
from ops_common import Denied, Failed, Uncertain, atomic_write, canonical, check, fields, policy, private_dir, read_json, run

CERTBOT, OPENSSL = "/usr/bin/certbot", "/usr/bin/openssl"
ETC = Path("/etc/letsencrypt")
SERVERS = {"staging": "acme-staging-v02.api.letsencrypt.org", "production": "acme-v02.api.letsencrypt.org"}
RENEW_DAYS = 30
RELOAD_HOOK = "/usr/sbin/nginx -t -q && /usr/bin/systemctl reload nginx.service"


def settings():
    data = policy("tls")
    addresses = data.get("public_addresses") if isinstance(data, dict) else None
    if (not isinstance(data, dict) or set(data) != {"ca", "public_addresses"} or data["ca"] not in SERVERS
            or not isinstance(addresses, list) or not addresses or not all(isinstance(a, str) for a in addresses)):
        raise Denied("invalid operations policy")
    return data


def lineage(name):
    return ops_nginx.LIVE / name


def describe(name):
    """Public metadata only."""
    path = lineage(name) / "fullchain.pem"
    if not path.exists():
        return None
    output = check([OPENSSL, "x509", "-in", str(path), "-noout", "-issuer", "-startdate", "-enddate", "-fingerprint",
                    "-sha256", "-ext", "subjectAltName", "-nameopt", "RFC2253"], "certificate cannot be read").text
    values = dict(line.split("=", 1) for line in output.splitlines() if re.match(r"(issuer|notBefore|notAfter|sha256 )", line))

    def moment(key):
        parsed = datetime.datetime.strptime(values[key], "%b %d %H:%M:%S %Y GMT")
        return parsed.replace(tzinfo=datetime.timezone.utc).isoformat()
    return {"domains": sorted(re.findall(r"DNS:([^,\s]+)", output)), "issuer": values["issuer"][:200],
            "not_before": moment("notBefore"), "not_after": moment("notAfter"),
            "sha256": values["sha256 Fingerprint"].replace(":", "").lower()}


def remaining(metadata):
    end = datetime.datetime.fromisoformat(metadata["not_after"])
    return (end - datetime.datetime.now(datetime.timezone.utc)).days


def marker(name):
    return ops_common.STATE / "tls" / (name + ".json")


def certificates(args):
    fields(args)
    settings()
    found = []
    for path in sorted(ops_nginx.LIVE.glob("*/fullchain.pem"))[:200]:
        metadata = describe(path.parent.name)
        if metadata["domains"] and all(ops_nginx.domain_allowed(d) for d in metadata["domains"]):
            found.append({"name": path.parent.name, **metadata, "days_remaining": remaining(metadata),
                          "managed": marker(path.parent.name).exists()})
    return {"certificates": found[:50]}


def resolve(domain):
    try:
        return sorted({item[4][0] for item in socket.getaddrinfo(domain, 80, type=socket.SOCK_STREAM)})
    except OSError:
        raise Denied("the domain does not resolve") from None


def plan(args):
    fields(args, action=("issue", "renew"), domain=ops_nginx.DOMAIN)
    action, domain, data = args["action"], args["domain"], settings()
    if not ops_nginx.domain_allowed(domain):
        raise Denied("domain is not approved in the target policy")
    if not Path(CERTBOT).exists():
        raise Denied("certbot is not installed; plan an approved package install first")
    server = SERVERS[data["ca"]]
    accounts = list((ETC / "accounts" / server / "directory").glob("*/regr.json"))
    if len(accounts) != 1:
        raise Denied("an operator must register exactly one ACME account on the target first")
    site = next((s for s, config in ops_nginx.managed().items() if config["domain"] == domain and ops_nginx.enabled(s)), None)
    if site is None:
        raise Denied("enable a managed Nginx site for this domain first")
    if not ops_nginx.valid():
        raise Denied("the existing nginx configuration is already invalid; fix it first")
    addresses = resolve(domain)
    if not set(addresses) <= set(data["public_addresses"]):
        raise Denied("the domain does not point only to this target's approved addresses")
    name = ops_nginx.certificate_name(domain)
    current = describe(name)
    if action == "issue" and current is not None:
        raise Denied("a certificate already exists; plan a renewal instead")
    if action == "renew":
        if current is None or not marker(name).exists():
            raise Denied("no MCPZ-managed certificate exists for this domain")
        if remaining(current) >= RENEW_DAYS:
            raise Denied("the certificate is not due for renewal")
    config = ops_nginx.managed()[site]
    return {"action": action, "domain": domain, "name": name, "ca": data["ca"], "server": server, "addresses": addresses,
            "site": site, "site_uses_certificate": config["tls"], "current": current,
            "automatic_renewal": "certbot.timer may later renew this certificate and reload Nginx without another approval.",
            "rollback": "The previous certificate is restored if Nginx rejects the new one."}, config


def links(name):
    return {path.name: os.readlink(path) for path in sorted(lineage(name).glob("*.pem")) if path.is_symlink()}


def restore(name, previous):
    for file, destination in previous.items():
        temporary = lineage(name) / (".mcpz-" + file)
        temporary.unlink(missing_ok=True)
        os.symlink(destination, temporary)
        os.replace(temporary, lineage(name) / file)
    ops_common.fsync_dir(lineage(name))


def challenge_served(config):
    """Prove the webroot path is served before spending an ACME attempt."""
    directory = ops_nginx.WEBROOT / ".well-known" / "acme-challenge"
    directory.mkdir(mode=0o755, parents=True, exist_ok=True)
    token = secrets.token_hex(16)
    path = directory / ("mcpz-" + token)
    try:
        atomic_write(path, token.encode())
        return ops_nginx.request({**config, "tls": False},
                                 "/.well-known/acme-challenge/" + path.name) == (200, token.encode())
    except (OSError, http.client.HTTPException):
        return False
    finally:
        path.unlink(missing_ok=True)


def key_matches(name):
    """Compare public halves only; the private key never leaves openssl."""
    try:
        certificate = run([OPENSSL, "x509", "-in", str(lineage(name) / "cert.pem"), "-noout", "-pubkey"])
        private = run([OPENSSL, "pkey", "-in", str(lineage(name) / "privkey.pem"), "-pubout"])
    except (OSError, subprocess.SubprocessError, Denied):
        return False
    return certificate.code == private.code == 0 and certificate.stdout == private.stdout != b""


def serving(domain, fingerprint):
    """Wait until the local listener repeatedly presents this exact certificate."""
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    deadline, matches = time.monotonic() + 10, 0
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", ops_nginx.HTTPS_PORT), timeout=3) as raw:
                with context.wrap_socket(raw, server_hostname=domain) as secure:
                    found = ops_common.sha256(secure.getpeercert(binary_form=True)) == fingerprint
        except OSError:
            found = False
        matches = matches + 1 if found else 0
        if matches == 3:
            return True
        time.sleep(0.2)
    return False


def apply(args, preview, job):
    name, domain, current = preview["name"], preview["domain"], preview["current"]
    config = ops_nginx.managed()[preview["site"]]
    if not challenge_served(config):
        raise Failed("the challenge path is not served; no certificate was requested")
    previous = links(name)
    state = private_dir(ops_common.STATE / "tls")
    atomic_write(private_dir(state / "backups") / f"{job}.json", canonical({"name": name, "links": previous}).encode(), 0o600)
    if read_json(marker(name)) is None:
        atomic_write(marker(name), canonical({"domain": domain}).encode(), 0o600)
    command = [CERTBOT, "certonly", "--config", "/dev/null", "--non-interactive", "--webroot", "--webroot-path",
               str(ops_nginx.WEBROOT), "--domain", domain, "--cert-name", name, "--server",
               f"https://{preview['server']}/directory", "--key-type", "ecdsa", "--no-directory-hooks",
               "--deploy-hook", RELOAD_HOOK, "--force-renewal"]
    try:
        code = run(command, timeout=240, clip=True).code
    except (OSError, subprocess.SubprocessError):
        code = None
    changed = links(name) != previous
    if code != 0 and not changed:
        if current is None:
            marker(name).unlink(missing_ok=True)
        if code is None:
            raise Uncertain("certbot did not finish; the served certificate is unchanged")
        raise Failed("the certificate authority did not issue a certificate; the served certificate is unchanged")
    reason = None
    try:
        issued = describe(name)
        if code != 0 or issued is None or issued["domains"] != [domain] or not key_matches(name):
            reason = "the new certificate is not usable"
        elif config["tls"]:
            if not ops_nginx.valid():
                reason = "nginx rejected the new certificate"
            elif not ops_nginx.reload() or not serving(domain, issued["sha256"]):
                reason = "nginx did not start serving the new certificate"
    except Denied:
        reason = "the new certificate is not usable"
    if reason is None:
        return {"changed": True, "name": name, **issued, "served": config["tls"]}
    if not previous:
        raise Uncertain(reason + "; remove or repair this certificate on the target")
    try:
        restore(name, previous)
        restored = ops_nginx.valid() and ops_nginx.reload() and (not config["tls"] or serving(domain, current["sha256"]))
    except OSError:
        restored = False
    if not restored:
        raise Uncertain(reason + " and the previous certificate could not be restored")
    raise Failed(reason + "; the previous certificate was restored")


READS = {"tls.certificates": certificates}
WRITES = {"tls.certificate": (plan, apply)}
