"""#19: real Certbot against a private ACME test CA, served by a real Nginx."""
import hashlib
import json
import socket
import ssl

from harness import gateway

CONFIG = {"domain": "app.example.test", "upstream": "127.0.0.1:8080", "websocket": False, "tls": False,
          "max_body_mb": 5, "health_path": "/"}


def served():
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection(("fixture", 443), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname="app.example.test") as secure:
            return hashlib.sha256(secure.getpeercert(binary_form=True)).hexdigest()


def main():
    with gateway() as target:
        if target.read("nginx.sites")["active"] != "active":
            target.apply("services.change", service="nginx.service", action="start")
        target.denied("tls.certificate", "enable a managed", action="issue", domain="other.example.test")
        target.denied("tls.certificate", "not approved", action="issue", domain="evil.example.test")
        target.apply("nginx.site", action="put", site="app", config=CONFIG)
        target.denied("nginx.site", "issue a certificate", action="put", site="app", config={**CONFIG, "tls": True})
        issued = target.apply("tls.certificate", action="issue", domain="app.example.test")["detail"]
        assert issued["domains"] == ["app.example.test"] and not issued["served"]
        target.apply("nginx.site", action="put", site="app", config={**CONFIG, "tls": True})
        assert served() == issued["sha256"]
        renewed = target.apply("tls.certificate", action="renew", domain="app.example.test")["detail"]
        assert renewed["served"] and served() == renewed["sha256"] != issued["sha256"]
        # The CA reaches a different server for this name, so validation genuinely fails.
        target.apply("nginx.site", action="put", site="other", config={**CONFIG, "domain": "other.example.test"})
        failed = target.apply("tls.certificate", expect="failed", action="issue", domain="other.example.test")
        assert "did not issue" in failed.get("reason", ""), failed
        assert served() == renewed["sha256"]
        listed = target.read("tls.certificates")
        assert [c["name"] for c in listed["certificates"]] == ["staging-app.example.test"]
        assert "PRIVATE" not in json.dumps([issued, renewed, failed, listed])
    print("Operations fixture: ACME issue, renewal and failed challenge verified; service kept its certificate")


if __name__ == "__main__":
    main()
