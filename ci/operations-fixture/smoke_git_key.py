"""#18 step one: the target creates its key and reveals only the public half."""
import json

from harness import gateway


def main():
    with gateway() as target:
        target.denied("git.fetch", "deploy key first", repository="app", branch="main")
        for name in ("app", "denied", "impostor"):
            created = target.apply("git.deploy_key", repository=name, action="create")
            assert created["detail"]["public_key"].startswith("ssh-ed25519 ") and "PRIVATE" not in json.dumps(created)
        # Not registered yet, so the server refuses it.
        assert "deploy key" in target.apply("git.fetch", expect="failed", repository="app", branch="main")["reason"]


if __name__ == "__main__":
    main()
