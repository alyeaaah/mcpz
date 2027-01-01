"""Closed operation catalog and subject/host authorization."""
import os
import posixpath
import time
from pathlib import Path
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from ssh_mcp_bridge.models.operations import TARGET_OPERATIONS, tool_name


class PolicyDenied(ValueError):
    """Safe policy denial, never includes untrusted supplied data."""


class TargetDenied(PolicyDenied):
    """Refusal explained by the target helper with a fixed, non-sensitive reason."""


class HealthArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    check: Literal["ssh", "uptime"] = "ssh"


class InventoryArgs(BaseModel):
    """Read-only typed system inventory request."""

    model_config = ConfigDict(extra="forbid", strict=True)


class FileReadArgs(BaseModel):
    """One bounded operation under the target's independently configured file roots."""

    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["stat", "list", "read"]
    path: str = Field(min_length=1, max_length=1024)
    offset: int = Field(default=0, ge=0)
    length: int = Field(default=12000, ge=1, le=12000)
    limit: int = Field(default=100, ge=1, le=200)

    @model_validator(mode="after")
    def validate_action(self):
        if self.action != "read" and (self.offset != 0 or self.length != 12000):
            raise ValueError("Read cursor only applies to download")
        if self.action != "list" and self.limit != 100:
            raise ValueError("List limit only applies to directory listing")
        return self


class FileWriteArgs(BaseModel):
    """Replacement of one existing target file from an allowlisted local source."""

    model_config = ConfigDict(extra="forbid", strict=True)
    local_path: str = Field(min_length=1, max_length=1024)
    remote_path: str = Field(min_length=1, max_length=1024)
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    target_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    diff_preview: str = Field(default="", max_length=8192)

    @model_validator(mode="after")
    def validate_paths(self):
        for value in (self.local_path, self.remote_path):
            if (not value.startswith("/") or ".." in Path(value).parts
                    or value != posixpath.normpath(value)
                    or any(ord(char) < 32 or ord(char) == 127 for char in value)):
                raise ValueError("File paths must be canonical absolute paths")
        return self


class LogArgs(BaseModel):
    """Bounded selector for one of the target's fixed log sources."""

    model_config = ConfigDict(extra="forbid", strict=True)
    source: Literal["mcpz", "nginx_access", "nginx_error", "docker"]
    lines: int = Field(default=100, ge=1, le=200)
    since: int = Field(default_factory=lambda: int(time.time()) - 900, ge=0)
    before_us: int | None = Field(default=None, ge=1)
    cursor: str | None = Field(default=None, pattern=r"^f:[0-9]{1,20}$", max_length=22)

    @model_validator(mode="after")
    def validate_window(self):
        now = int(time.time())
        if self.since > now or now - self.since > 7 * 86400:
            raise ValueError("Log time window must be within the previous seven days")
        if self.before_us is not None and not self.since * 1_000_000 <= self.before_us <= now * 1_000_000:
            raise ValueError("Log cursor is outside the requested time window")
        file_source = self.source in {"nginx_access", "nginx_error"}
        if self.cursor is not None and not file_source:
            raise ValueError("File cursor is invalid for this source")
        if self.before_us is not None and file_source:
            raise ValueError("Journal cursor is invalid for this source")
        return self


class RestartArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    service: Literal["mcpz"]


class EnrollKeyArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    key_id: str = Field(pattern=r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")


class RevokeKeyArgs(EnrollKeyArgs):
    replacement_id: str = Field(pattern=r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")


@dataclass(frozen=True)
class Operation:
    risk: Literal["read", "write", "high"]
    args: type[BaseModel]
    roles: frozenset[str]
    enabled: bool


CATALOG = {
    "host.health": Operation("read", HealthArgs, frozenset({"viewer", "operator"}), True),
    "system.inventory": Operation("read", InventoryArgs, frozenset({"viewer", "operator"}), True),
    "files.read": Operation("read", FileReadArgs, frozenset({"viewer", "operator"}), True),
    "files.write": Operation("high", FileWriteArgs, frozenset({"operator"}), True),
    "logs.read": Operation("read", LogArgs, frozenset({"viewer", "operator"}), True),
    # Write dispatch still requires approval, target opt-in, signer and kill switch.
    "service.restart": Operation("high", RestartArgs, frozenset({"operator"}), True),
    "key.enroll": Operation("high", EnrollKeyArgs, frozenset({"operator"}), True),
    "key.revoke": Operation("high", RevokeKeyArgs, frozenset({"operator"}), True),
}
CATALOG.update({
    name: Operation(spec.risk, spec.args,
                    frozenset({"operator"} if spec.writes else {"viewer", "operator"}), True)
    for name, spec in TARGET_OPERATIONS.items()
})


@dataclass(frozen=True)
class Grant:
    subject: str
    host: str
    role: str
    operations: tuple[str, ...]

    def __post_init__(self):
        if (not isinstance(self.subject, str) or not self.subject
                or len(self.subject) > 260 or any(ord(c) < 32 for c in self.subject)
                or not (self.subject == "local-stdio" or self.subject.startswith("oidc:")
                        or self.subject.startswith("dev:"))
                or self.subject in {"oidc:", "dev:"}):
            raise ValueError("Invalid grant subject")
        if self.role not in {"viewer", "operator", "approver"}:
            raise ValueError("Invalid grant role")
        if not isinstance(self.operations, (list, tuple)) or not self.operations:
            raise ValueError("Grant requires explicit operations")
        if any(op not in CATALOG for op in self.operations):
            raise ValueError("Unknown grant operation")
        if len(set(self.operations)) != len(self.operations):
            raise ValueError("Duplicate grant operation")
        if any(self.role not in CATALOG[op].roles and not (self.role == "approver" and CATALOG[op].risk != "read") for op in self.operations):
            raise ValueError("Grant role cannot perform operation")
        object.__setattr__(self, "operations", tuple(self.operations))


class Policy:
    def __init__(self, config):
        self.config = config

    def permits(self, subject: str | None, host: str, operation: str) -> bool:
        definition = CATALOG.get(operation)
        return bool(subject and definition and definition.enabled
                    and self.config.get_host(host)
                    and definition.risk == "read"
                    and any(grant.subject == subject and grant.host == host
                            and grant.role in definition.roles and operation in grant.operations
                            for grant in self.config.grants))

    def visible_hosts(self, subject: str | None) -> list[str]:
        return [host.name for host in self.config.hosts
                if any(self.permits(subject, host.name, op) or self.can_plan(subject, host.name, op) for op in CATALOG)]

    def visible_tools(self, subject: str | None) -> set[str]:
        result = {"list_hosts"}
        if any(self.permits(subject, h.name, "host.health") for h in self.config.hosts):
            result.add("host_health")
        if any(self.permits(subject, h.name, "system.inventory") for h in self.config.hosts):
            result.add("system_inventory")
        if any(self.permits(subject, h.name, "files.read") for h in self.config.hosts):
            result.update({"stat_remote_path", "list_remote_directory", "download_file"})
        if any(self.permits(subject, h.name, "logs.read") for h in self.config.hosts):
            result.add("read_logs")
        if any(self.can_plan(subject, h.name, "service.restart") for h in self.config.hosts):
            result.add("plan_operation")
        if any(self.can_plan(subject, h.name, "files.write") for h in self.config.hosts):
            result.add("plan_file_write")
        if any(self.can_plan(subject, h.name, op) for h in self.config.hosts for op in ("key.enroll", "key.revoke")):
            result.add("plan_key_rotation")
        for name, spec in TARGET_OPERATIONS.items():
            allowed = self.can_plan if spec.writes else self.permits
            if any(allowed(subject, h.name, name) for h in self.config.hosts):
                result.add(tool_name(name))
        return result

    def authorize(self, subject: str | None, host: str, operation: str, args: dict) -> BaseModel:
        if not self.permits(subject, host, operation):
            raise PolicyDenied("Operation denied by policy")
        try:
            return CATALOG[operation].args.model_validate(args)
        except ValidationError:
            raise PolicyDenied("Invalid operation arguments") from None

    def can_plan(self, subject: str | None, host: str, operation: str) -> bool:
        definition = CATALOG.get(operation)
        return bool(subject and definition and definition.risk != "read" and self.config.get_host(host)
                    and any(g.subject == subject and g.host == host and g.role in definition.roles
                            and operation in g.operations for g in self.config.grants))

    def can_approve(self, subject: str | None, host: str, operation: str) -> bool:
        definition = CATALOG.get(operation)
        return bool(subject and definition and definition.risk != "read" and self.config.get_host(host)
                    and any(g.subject == subject and g.host == host and g.role == "approver"
                            and operation in g.operations for g in self.config.grants))

    def authorize_plan(self, subject: str | None, host: str, operation: str, args: dict) -> BaseModel:
        if not self.can_plan(subject, host, operation):
            raise PolicyDenied("Operation denied by policy")
        try:
            return CATALOG[operation].args.model_validate(args)
        except ValidationError:
            raise PolicyDenied("Invalid operation arguments") from None

    def authorize_write(self, subject: str | None, host: str, operation: str, args: dict) -> BaseModel:
        stop_path = Path(self.config.security.state_path).expanduser().parent / "STOP_WRITES"
        if (not self.config.security.writes_enabled or os.path.lexists(stop_path)
                or not CATALOG.get(operation) or not CATALOG[operation].enabled):
            raise PolicyDenied("Write operation is disabled")
        return self.authorize_plan(subject, host, operation, args)
