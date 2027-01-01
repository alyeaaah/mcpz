"""Nginx rendering, allowlists and restore paths without a server."""
import pytest

from tests.target_support import load_target

CONFIG = {"domain": "app.example.com", "upstream": "127.0.0.1:8080", "websocket": False, "tls": False,
          "max_body_mb": 10, "health_path": None}


@pytest.fixture
def target(monkeypatch, tmp_path):
    operations, common = load_target(monkeypatch, tmp_path, {
        "nginx": {"domains": ["app.example.com", "*.apps.example.com"], "upstreams": ["127.0.0.1:8000-8999"]},
        "tls": {"ca": "staging"}})
    nginx, root = operations.ops_nginx, tmp_path.resolve() / "nginx"
    for name in ("AVAILABLE", "ENABLED", "CONF_D"):
        (root / name).mkdir(mode=0o755, parents=True)
        monkeypatch.setattr(nginx, name, root / name)
    monkeypatch.setattr(nginx, "WEBROOT", root / "webroot")
    monkeypatch.setattr(nginx, "LIVE", root / "live")
    monkeypatch.setattr(nginx, "NGINX", "/bin/sh")
    monkeypatch.setattr(nginx, "unit_state", lambda unit: {"ActiveState": "active"})
    for name, value in (("valid", True), ("reload", True), ("probe", 200), ("answering", True)):
        monkeypatch.setattr(nginx, name, lambda *a, value=value: value)
    return operations, common, nginx


def put(target, site="app", **change):
    args = {"action": "put", "site": site, "config": {**CONFIG, **change}}
    return args, *target[0].build_plan("nginx.site", args)


@pytest.mark.parametrize("change", [
    {"domain": "other.example.com"}, {"domain": "a.b.apps.example.com"}, {"domain": "app.example.com; include /etc/x"},
    {"domain": "apps.example.com"}, {"upstream": "127.0.0.1:22"}, {"upstream": "169.254.169.254:80"},
    {"upstream": "127.0.0.1:8080;"}, {"upstream": "unix:/var/run/docker.sock"}, {"health_path": "/x y"},
    {"max_body_mb": 0}, {"tls": True}])
def test_injection_and_unapproved_values_are_refused(target, change):
    with pytest.raises(target[1].Denied):
        put(target, **change)


def test_foreign_files_links_and_domains_are_never_taken_over(target):
    _, common, nginx = target
    (nginx.AVAILABLE / "mcpz-app.conf").write_text("server {}")
    with pytest.raises(common.Denied, match="not created by MCPZ"):
        put(target)
    (nginx.AVAILABLE / "mcpz-app.conf").unlink()
    (nginx.CONF_D / "legacy.conf").write_text("server { server_name x.test\n  app.example.com; }")
    with pytest.raises(common.Denied, match="already serves"):
        put(target)
    (nginx.CONF_D / "legacy.conf").write_text("# server_name app.example.com;\n")
    put(target)


@pytest.mark.parametrize("step", ["valid", "reload", "probe"])
def test_each_failure_restores_exact_previous_state(target, monkeypatch, step):
    operations, _, nginx = target
    args, _, digest = put(target)
    assert operations.apply("nginx.site", args, digest, "a" * 32)[0] == 0
    before = nginx.file_of("app").read_text()
    args, _, digest = put(target, max_body_mb=20)
    results = [True, False, True] if step == "valid" else [False, True] if step == "reload" else [None]
    monkeypatch.setattr(nginx, step, lambda *a: results.pop(0))
    code, outcome = operations.apply("nginx.site", args, digest, "b" * 32)
    assert code == 70 and "restored" in outcome["reason"]
    assert nginx.file_of("app").read_text() == before and nginx.enabled("app")
    args, _, digest = put(target, max_body_mb=30) if step == "probe" else (None, None, None)
    if args:
        monkeypatch.setattr(nginx, "probe", lambda config: None)
        monkeypatch.setattr(nginx, "reload", iter([True, False]).__next__)
        assert operations.apply("nginx.site", args, digest, "c" * 32)[0] == 76


def test_tls_site_redirects_and_never_includes_key_material(target):
    nginx = target[2]
    (nginx.LIVE / "staging-app.example.com").mkdir(parents=True)
    (nginx.LIVE / "staging-app.example.com" / "fullchain.pem").write_text("synthetic")
    preview = put(target, tls=True, websocket=True)[1]
    assert "return 301 https://" in preview["diff"] and "staging-app.example.com/privkey.pem" in preview["diff"]
    assert "synthetic" not in str(preview) and "$mcpz_app_connection" in preview["diff"]
