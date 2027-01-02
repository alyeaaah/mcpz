"""Certificate prerequisites, key handling and restore without a CA."""
import json
import os

import pytest

from tests.target_support import load_target

DOMAIN = "app.example.com"
NAME = "staging-" + DOMAIN
ARGS = {"action": "renew", "domain": DOMAIN}


def metadata(digest, days=10):
    return {"domains": [DOMAIN], "issuer": "CN=test", "not_before": "2026-01-01T00:00:00+00:00",
            "not_after": "2026-12-01T00:00:00+00:00", "sha256": digest, "days": days}


@pytest.fixture
def target(monkeypatch, tmp_path):
    operations, common = load_target(monkeypatch, tmp_path, {
        "nginx": {"domains": [DOMAIN, "other.example.com"], "upstreams": ["127.0.0.1:8080"]},
        "tls": {"ca": "staging", "public_addresses": ["192.0.2.10"]}})
    tls, nginx, root = operations.ops_tls, operations.ops_nginx, tmp_path.resolve()
    monkeypatch.setattr(tls, "ETC", root / "le")
    monkeypatch.setattr(nginx, "LIVE", root / "live")
    monkeypatch.setattr(tls, "CERTBOT", "/bin/sh")
    account = root / "le" / "accounts" / tls.SERVERS["staging"] / "directory" / "a"
    account.mkdir(parents=True)
    (account / "regr.json").write_text("{}")
    (root / "live" / NAME).mkdir(parents=True)
    for version in "12":
        (root / "live" / NAME / f"full{version}").write_text(version)
    os.symlink("full1", root / "live" / NAME / "fullchain.pem")
    common.private_dir(common.STATE / "tls")
    tls.marker(NAME).write_text(json.dumps({"domain": DOMAIN}))
    config = {"domain": DOMAIN, "tls": True}
    monkeypatch.setattr(nginx, "managed", lambda: {"app": config})
    for module, name, value in ((nginx, "enabled", True), (nginx, "valid", True), (nginx, "reload", True),
                                (tls, "resolve", ["192.0.2.10"]), (tls, "challenge_served", True),
                                (tls, "key_matches", True), (tls, "serving", True), (tls, "remaining", 10)):
        monkeypatch.setattr(module, name, lambda *a, value=value: value)
    monkeypatch.setattr(tls, "describe", lambda name: metadata(os.readlink(root / "live" / name / "fullchain.pem"))
                        if (root / "live" / name).exists() else None)

    def certbot(argv, **kwargs):
        certbot.calls.append(argv)
        if certbot.code == 0:
            tls.restore(NAME, {"fullchain.pem": "full2"})
        return common.Output(certbot.code, b"", b"secret detail", False)
    certbot.calls, certbot.code = [], 0
    monkeypatch.setattr(tls, "run", certbot)
    return operations, tls, nginx, certbot


def renew(target):
    _, digest = target[0].build_plan("tls.certificate", ARGS)
    return target[0].apply("tls.certificate", ARGS, digest, "a" * 32)


def test_renewal_uses_fixed_certbot_arguments_and_never_accepts_terms(target):
    code, outcome = renew(target)
    assert code == 0 and outcome["result"]["sha256"] == "full2"
    command = target[3].calls[0]
    assert "--agree-tos" not in command and "--no-directory-hooks" in command
    assert command[command.index("--server") + 1] == "https://acme-staging-v02.api.letsencrypt.org/directory"


def test_failed_challenge_keeps_certificate_and_hides_output(target):
    target[3].code = 1
    code, outcome = renew(target)
    assert code == 70 and "secret" not in str(outcome)
    assert target[1].links(NAME) == {"fullchain.pem": "full1"}


@pytest.mark.parametrize(("after", "expected"), [([False, True], 70), ([False, False], 76)])
def test_rejected_certificate_is_rolled_back(target, monkeypatch, after, expected):
    _, digest = target[0].build_plan("tls.certificate", ARGS)
    answers = [True, *after]  # The re-plan sees a valid configuration first.
    monkeypatch.setattr(target[2], "valid", lambda: answers.pop(0))
    code, outcome = target[0].apply("tls.certificate", ARGS, digest, "b" * 32)
    assert code == expected, outcome
    assert target[1].links(NAME) == {"fullchain.pem": "full1"}


@pytest.mark.parametrize("breakage", ["dns", "due", "unmanaged", "account", "issue", "site"])
def test_missing_prerequisites_are_denied(target, monkeypatch, breakage):
    operations, tls, nginx, certbot = target
    args = dict(ARGS)
    if breakage == "dns":
        monkeypatch.setattr(tls, "resolve", lambda d: ["192.0.2.10", "203.0.113.9"])
    elif breakage == "due":
        monkeypatch.setattr(tls, "remaining", lambda m: 60)
    elif breakage == "unmanaged":
        tls.marker(NAME).unlink()
    elif breakage == "account":
        next((tls.ETC / "accounts").rglob("regr.json")).unlink()
    elif breakage == "site":
        monkeypatch.setattr(nginx, "enabled", lambda s: False)
    else:
        args["action"] = "issue"
    with pytest.raises(operations.common.Denied):
        operations.build_plan("tls.certificate", args)
    assert certbot.calls == []
