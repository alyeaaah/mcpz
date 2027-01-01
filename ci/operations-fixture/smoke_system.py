"""#14: real apt/dpkg resolution, approval, idempotence and failure handling."""
from harness import gateway


def main():
    with gateway() as target:
        listed = target.read("packages.list", approved_only=True)
        assert [p["name"] for p in listed["packages"]] == ["mcpz-broken", "mcpz-demo", "mcpz-demo-lib"]
        target.denied("packages.change", "not approved", action="install", packages=["openssh-server"])
        target.apply("packages.refresh")
        plan = target.plan("packages.change", action="install", packages=["mcpz-demo"])
        impact = plan["plan"]["preview"]
        assert [(i["name"], i["to"]) for i in impact["install"]] == [("mcpz-demo", "1.0"), ("mcpz-demo-lib", "1.0")]
        result = target.approve(plan)
        assert result["state"] == "succeeded" and result["result"]["detail"]["installed"] == {"mcpz-demo": "1.0"}
        again = target.plan("packages.change", action="install", packages=["mcpz-demo"])
        assert again["plan"]["preview"]["no_changes"]
        assert target.approve(again)["result"]["detail"]["changed"] is False
        # Removing the dependency names every additional package explicitly.
        removal = target.plan("packages.change", action="remove", packages=["mcpz-demo-lib"])
        assert [i["name"] for i in removal["plan"]["preview"]["remove"]] == ["mcpz-demo", "mcpz-demo-lib"]
        assert target.approve(removal)["state"] == "succeeded"
        broken = target.apply("packages.change", expect="outcome_unknown", action="install", packages=["mcpz-broken"])
        assert "unconfigured" in broken["reason"]
        target.apply("packages.change", action="remove", packages=["mcpz-broken"])
        target.denied("services.change", "not approved", service="ssh.service", action="stop")
        assert target.apply("services.change", service="demo.service", action="start")["detail"]["active"] == "active"
        failed = target.apply("services.change", expect="failed", service="failing.service", action="start")
        assert "did not reach" in failed["reason"]
    print("Operations fixture: approved apt install/remove, idempotence, failed postinst and service handling passed")


if __name__ == "__main__":
    main()
