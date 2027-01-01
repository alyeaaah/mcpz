"""#18 step three: rewritten history, diverged branch and a dirty tree."""
from harness import gateway


def main():
    with gateway() as target:
        assert "rewritten" in target.apply("git.fetch", expect="failed", repository="app", branch="main")["reason"]
        diverged = target.apply("git.fetch", repository="app", branch="release")["detail"]["after"]
        target.denied("git.advance", "another branch", repository="app", branch="release", revision=diverged)
        status = target.read("git.status", repository="app")
        assert not status["clean"] and status["changed_files"] == ["?? operator-notes.txt"]
        target.denied("git.advance", "local changes", repository="app", branch="main", revision=status["revision"])
    print("Operations fixture: rewritten history, diverged branch and dirty tree refused")


if __name__ == "__main__":
    main()
