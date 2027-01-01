"""Manual MCP Inspector CLI TLS + signed-bearer smoke against synthetic service."""
import datetime as dt
import ipaddress
import os
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import jwt
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from ssh_mcp_bridge.api.http_server import create_http_server
from ssh_mcp_bridge.api.identity import SubjectJWTVerifier
from ssh_mcp_bridge.models.config import Config, OAuthConfig, ServerConfig


class SyntheticService:
    session_manager = SimpleNamespace(config=Config())

    def visible_tools(self, subject):
        return {"list_hosts"}

    def list_hosts(self):
        return []

    def __getattr__(self, name):
        # Listing tools must never actually invoke any SSH operation.
        def denied(*args, **kwargs):
            raise AssertionError(f"Unexpected operation: {name}")
        return denied


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="mcpz-inspector-") as tmp, socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        base = f"https://127.0.0.1:{port}"
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        signing = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "MCPZ synthetic TLS")])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(minutes=1))
                .not_valid_after(now + dt.timedelta(hours=1))
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .sign(key, hashes.SHA256()))
        pem = Path(tmp) / "tls.pem"
        private = Path(tmp) / "tls.key"
        pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        private.chmod(0o600)
        public_key = signing.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

        async def synthetic_verification_key(self, token):
            return public_key

        original = SubjectJWTVerifier._get_verification_key
        SubjectJWTVerifier._get_verification_key = synthetic_verification_key
        config = ServerConfig(auth_mode="oidc", allowed_hosts=[f"127.0.0.1:{port}"],
            oauth=OAuthConfig(enabled=True, issuer="https://id.example.invalid/", audience="mcpz-test",
                jwks_uri="https://id.example.invalid/jwks", base_url=base, required_scopes=["mcp:read"]))
        app = create_http_server(SyntheticService(), config)
        server = uvicorn.Server(uvicorn.Config(app, ssl_keyfile=str(private), ssl_certfile=str(pem), log_level="warning"))
        thread = threading.Thread(target=lambda: server.run(sockets=[sock]), daemon=True)
        thread.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(0.05)
            if not server.started:
                raise RuntimeError("Fixture server did not start")
            token = jwt.encode({"iss": "https://id.example.invalid/", "aud": "mcpz-test", "sub": "fixture-operator",
                                "scope": "mcp:read", "exp": int(time.time()) + 180}, signing, algorithm="RS256")
            env = dict(os.environ, NODE_EXTRA_CA_CERTS=str(pem), NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost",
                       HOME=tmp, npm_config_cache=str(Path.home() / ".npm"))
            cmd = ["npx", "--offline", "--yes", "@modelcontextprotocol/inspector@2.21.0", "--cli", "--server-url", base + "/mcp", "--transport", "http",
                   "--stored-auth-only", "--connect-timeout", "10000",
                   "--protocol-era", "modern", "--header", f"Authorization: Bearer {token}", "--method", "tools/list"]
            try:
                result = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=45)
            except subprocess.TimeoutExpired:
                raise RuntimeError("Inspector fixture timed out") from None
            if result.returncode or "list_hosts" not in result.stdout:
                # A synthetic token still must not appear in diagnostic output.
                print((result.stdout + result.stderr).replace(token, "[redacted]"))
                raise RuntimeError("Inspector tools/list did not succeed")
            print("Inspector 2.21.0: signed bearer authenticated over verified TLS; tools/list succeeded")
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            SubjectJWTVerifier._get_verification_key = original


if __name__ == "__main__":
    main()
