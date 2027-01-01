"""#18 step two: clone with the scoped key and advance to exact commits."""
from harness import gateway


def main():
    with gateway() as target:
        target.denied("git.fetch", "branch is not approved", repository="app", branch="dev")
        target.denied("git.fetch", "not approved", repository="unknown", branch="main")
        target.apply("git.fetch", expect="failed", repository="impostor", branch="main")
        target.apply("git.fetch", expect="failed", repository="denied", branch="main")
        tip = target.apply("git.fetch", repository="app", branch="main")["detail"]["after"]
        plan = target.plan("git.advance", repository="app", branch="main", revision=tip)
        preview = plan["plan"]["preview"]
        assert preview["commit_count"] == 2 and "second release" in preview["commits"] and "app.txt" in preview["files"]
        assert target.approve(plan)["state"] == "succeeded"
        status = target.read("git.status", repository="app")
        assert status["revision"] == tip and status["clean"]
        target.denied("git.advance", "not on an approved", repository="app", branch="main", revision="0" * 40)
    print("Operations fixture: private clone by read-only deploy key and pinned advance verified")


if __name__ == "__main__":
    main()
