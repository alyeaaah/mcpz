"""Load target helpers rootlessly against a temporary configuration."""
import importlib
import json
import os
import sys
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / "deploy" / "target"


def load_target(monkeypatch, tmp_path, policy):
    """Fresh helper modules whose trust root is a private temporary directory."""
    root = tmp_path.resolve()
    monkeypatch.syspath_prepend(str(TARGET))
    for name in [n for n in sys.modules if n == "operations" or n.startswith("ops_")]:
        monkeypatch.delitem(sys.modules, name)
    operations = importlib.import_module("operations")
    common = importlib.import_module("ops_common")
    for name in ("etc", "state"):
        (root / name).mkdir(mode=0o700, exist_ok=True)
    monkeypatch.setattr(common, "CONFIG", root / "etc")
    monkeypatch.setattr(common, "STATE", root / "state")
    monkeypatch.setattr(common, "OWNER_UID", os.geteuid())
    write_policy(root, policy)
    return operations, common


def write_policy(root, policy):
    path = Path(root).resolve() / "etc" / "operations.json"
    path.write_text(json.dumps({"version": 1, **policy}))
    path.chmod(0o600)


class FakeRun:
    """Scripted command runner recording exact argv."""

    def __init__(self, common, responses):
        self.common, self.responses, self.calls = common, responses, []

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        for prefix, response in self.responses:
            if argv[:len(prefix)] == prefix:
                value = response(argv, kwargs) if callable(response) else response
                code, out = value if isinstance(value, tuple) else (0, value)
                return self.common.Output(code, out.encode(), b"", False)
        raise AssertionError(f"unexpected command {argv}")


def install_fake(monkeypatch, common, module, responses):
    fake = FakeRun(common, responses)
    monkeypatch.setattr(common, "run", fake)
    monkeypatch.setattr(module, "run", fake)
    return fake
