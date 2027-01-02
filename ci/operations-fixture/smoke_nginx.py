"""#16: a real Nginx serves an approved site; failures restore the previous one."""
import http.client

from harness import gateway

CONFIG = {"domain": "app.example.test", "upstream": "127.0.0.1:8080", "websocket": True, "tls": False,
          "max_body_mb": 5, "health_path": "/"}


def fetch(host, path="/"):
    connection = http.client.HTTPConnection("fixture", 80, timeout=5)
    connection.request("GET", path, headers={"Host": host})
    response = connection.getresponse()
    return response.status, response.read().decode()


def main():
    with gateway() as target:
        target.denied("nginx.site", "not running", action="put", site="app", config=CONFIG)
        target.apply("services.change", service="nginx.service", action="start")
        plan = target.plan("nginx.site", action="put", site="app", config=CONFIG)
        assert "proxy_pass http://127.0.0.1:8080" in plan["plan"]["preview"]["diff"]
        assert fetch("app.example.test")[1] != "app app.example.test"
        assert target.approve(plan)["state"] == "succeeded"
        assert fetch("app.example.test") == (200, "app app.example.test")
        # Unhealthy path and dead upstream both restore the working configuration.
        for change in ({"health_path": "/broken"}, {"upstream": "127.0.0.1:8081"}):
            failed = target.apply("nginx.site", expect="failed", action="put", site="app", config={**CONFIG, **change})
            assert "restored" in failed["reason"], failed
            restored = fetch("app.example.test")
            assert restored == (200, "app app.example.test"), (change, failed, restored)
        for change, reason in (({"domain": "evil.example.test"}, "not approved"), ({"upstream": "10.0.0.1:8080"}, "not approved"),
                               ({"domain": "taken.example.test"}, "already serves"), ({"tls": True}, "")):
            target.denied("nginx.site", reason, action="put", site="other", config={**CONFIG, **change})
        target.apply("nginx.site", action="disable", site="app", config=None)
        assert fetch("app.example.test")[1] != "app app.example.test"
        target.apply("nginx.site", action="enable", site="app", config=None)
        assert fetch("app.example.test")[0] == 200 and fetch("taken.example.test") == (200, "untouched")
        listed = target.read("nginx.sites")
        assert listed["configuration_valid"] and [s["site"] for s in listed["sites"]] == ["app"]
    print("Operations fixture: approved site served traffic; failed changes restored it")


if __name__ == "__main__":
    main()
