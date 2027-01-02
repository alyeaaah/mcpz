"""Serve the real gateway over verified TLS with synthetic identities. Tests only."""
import datetime as dt
import ipaddress
import re
import socket
import tempfile
import threading
import time
import urllib.parse
from contextlib import contextmanager
from pathlib import Path

import httpx
import jwt
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastmcp.server.auth.providers.jwt import JWTVerifier

from ssh_mcp_bridge.api import dashboard
from ssh_mcp_bridge.api.http_server import create_http_server
from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.models.config import Config, DashboardConfig, OAuthConfig, SecurityConfig, ServerConfig
from ssh_mcp_bridge.services.mcp_service import McpService
from ssh_mcp_bridge.storage.state import StateStore

ISSUER = "https://idp.example.invalid"


def certificate(directory: Path) -> tuple[Path, Path, Path]:
    """Separate CA and leaf so strict TLS clients (including rustls) work."""
    root = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.timezone.utc)
    start, end = now - dt.timedelta(minutes=5), now + dt.timedelta(hours=1)
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "MCPZ synthetic TLS root")])
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "MCPZ synthetic TLS server")])
    ca = (x509.CertificateBuilder().subject_name(root_name).issuer_name(root_name).public_key(root.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                       crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
          .sign(root, hashes.SHA256()))
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(root_name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(root, hashes.SHA256()))
    pem, private, trust = directory / "tls.pem", directory / "tls.key", directory / "tls-ca.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + ca.public_bytes(serialization.Encoding.PEM))
    trust.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    private.touch(mode=0o600)
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return pem, private, trust


class Gateway:
    """A running gateway plus the two separate identities a person and an AI client would have."""

    def __init__(self, base, pem, signing, service):
        self.base, self.pem, self.signing, self.service = base, pem, signing, service

    def token(self, subject: str, audience: str = "mcpz-test", scope: str = "mcp:read", lifetime: int = 900) -> str:
        now = int(time.time())
        return jwt.encode({"iss": ISSUER + "/", "aud": audience, "sub": subject, "scope": scope, "iat": now, "exp": now + lifetime},
                          self.signing, algorithm="RS256")

    def operator(self, subject: str) -> httpx.Client:
        """Sign a person in to the dashboard through the code flow."""
        import ssl
        browser = httpx.Client(base_url=self.base, verify=ssl.create_default_context(cafile=str(self.pem)), trust_env=False, timeout=30)
        location = browser.get("/dashboard/login").headers["location"]
        state = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)["state"][0]
        done = browser.get("/dashboard/callback", params={"code": subject, "state": state})
        assert done.status_code == 303, done.status_code
        return browser

    def decide(self, browser: httpx.Client, plan_id: str, decision: str = "approve") -> str:
        page = browser.get(f"/dashboard/plans/{plan_id}")
        assert page.status_code == 200, page.status_code
        form = dict(re.findall(r'type="hidden" name="(csrf|digest)" value="([^"]+)"', page.text[page.text.index("<main"):]))
        done = browser.post(f"/dashboard/plans/{plan_id}/decision", data={**form, "decision": decision, "reviewed": "yes"},
                            headers={"Origin": self.base})
        assert done.status_code == 303, done.text
        return done.headers["location"].rsplit("/", 1)[-1]


@contextmanager
def gateway(hosts, grants, *, signer=None, adapt=None, writes_enabled=True):
    with tempfile.TemporaryDirectory(prefix="mcpz-https-") as tmp, socket.socket() as sock:
        directory = Path(tmp).resolve()
        sock.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{sock.getsockname()[1]}"
        base, signing = "https://" + address, rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem, private, trust = certificate(directory)
        public = signing.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

        if signer is None:
            pem_key = directory / "approval-signer.pem"
            pem_key.touch(mode=0o600)
            pem_key.write_bytes(Ed25519PrivateKey.generate().private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            signer = str(pem_key)

        async def verification_key(_self, _token):
            return public

        server_config = ServerConfig(enable_http=True, auth_mode="oidc", allowed_hosts=[address], rate_limit_per_minute=600, oauth=OAuthConfig(
            enabled=True, issuer=ISSUER + "/", audience="mcpz-test", jwks_uri=ISSUER + "/jwks", base_url=base, required_scopes=["mcp:read"]))
        state = directory / "state" / "state.db"
        manager = SshSessionManager(Config(server=server_config, hosts=hosts, grants=grants, security=SecurityConfig(
            writes_enabled=writes_enabled, state_path=str(state), approval_audience="operator", approval_origin=base, approval_signing_key_path=signer,
            dashboard=DashboardConfig("fixture", ISSUER + "/authorize", ISSUER + "/token"))))
        if adapt:
            adapt(manager)
        manager.start()
        service = McpService(manager, StateStore(state))
        running = Gateway(base, trust, signing, service)

        async def exchange(_settings, _redirect, code, _verifier):
            return running.token(code, "operator", "mcpz:approve")
        saved = JWTVerifier._get_verification_key, dashboard.exchange_code
        JWTVerifier._get_verification_key, dashboard.exchange_code = verification_key, exchange
        server = uvicorn.Server(uvicorn.Config(create_http_server(service, server_config), ssl_keyfile=str(private), ssl_certfile=str(pem),
                                               log_level="warning"))
        thread = threading.Thread(target=lambda: server.run(sockets=[sock]), daemon=True)
        thread.start()
        try:
            for _ in range(200):
                if server.started:
                    break
                time.sleep(0.05)
            assert server.started, "gateway did not start"
            yield running
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            JWTVerifier._get_verification_key, dashboard.exchange_code = saved
            service.jobs.stop()
            manager.stop()
