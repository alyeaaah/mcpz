"""Closed operation catalog and subject/host authorization."""
import os
from pathlib import Path
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError


class PolicyDenied(ValueError):
    """Safe policy denial, never includes untrusted supplied data."""


class HealthArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    check: Literal["ssh", "uptime"] = "ssh"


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
    # Write dispatch still requires approval, target opt-in, signer and kill switch.
    "service.restart": Operation("high", RestartArgs, frozenset({"operator"}), True),
    "key.enroll": Operation("high", EnrollKeyArgs, frozenset({"operator"}), True),
    "key.revoke": Operation("high", RevokeKeyArgs, frozenset({"operator"}), True),
}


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
        if any(self.can_plan(subject, h.name, "service.restart") for h in self.config.hosts):
            result.add("plan_operation")
        if any(self.can_plan(subject, h.name, op) for h in self.config.hosts for op in ("key.enroll", "key.revoke")):
            result.add("plan_key_rotation")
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
