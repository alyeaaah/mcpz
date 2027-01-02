"""#15: signed repository, exact versions, verification and idempotence with synthetic packages."""
from harness import gateway


def main():
    with gateway() as target:
        plan = target.plan("docker.install")
        preview = plan["plan"]["preview"]
        assert preview["versions"]["docker-ce"] == "28.0" and "Signed-By" in preview["source"]
        result = target.approve(plan)
        assert result["state"] == "succeeded", result
        assert result["result"]["detail"]["engine"] == "28.0" and result["result"]["detail"]["service"] == "active"
        again = target.plan("docker.install")
        assert again["plan"]["preview"]["no_changes"]
        assert target.approve(again)["result"]["detail"]["changed"] is False
    print("Operations fixture: signed Docker repository install verified, second run made no changes")


if __name__ == "__main__":
    main()
