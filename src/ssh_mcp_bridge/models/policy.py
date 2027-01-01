"""Closed operation catalog and subject/host authorization."""
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError


class PolicyDenied(ValueError):
    """Safe policy denial, never includes untrusted supplied data."""


class HealthArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    check: Literal["ssh", "uptime"] = "ssh"


class RestartArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    service: Literal["mcpz"]


@dataclass(frozen=True)
class Operation:
    risk: Literal["read", "write", "high"]
    args: type[BaseModel]
    roles: frozenset[str]
    enabled: bool


CATALOG = {
    "host.health": Operation("read", HealthArgs, frozenset({"viewer", "operator"}), True),
    # Classified but unavailable until approval + privilege boundaries are verified.
    "service.restart": Operation("high", RestartArgs, frozenset({"operator"}), False),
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
        if any(self.role not in CATALOG[op].roles for op in self.operations):
            raise ValueError("Grant role cannot perform operation")
        object.__setattr__(self, "operations", tuple(self.operations))


class Policy:
    def __init__(self, config):
        self.config = config

    def permits(self, subject: str | None, host: str, operation: str) -> bool:
        definition = CATALOG.get(operation)
        return bool(subject and definition and definition.enabled
                    and self.config.get_host(host)
                    and any(grant.subject == subject and grant.host == host
                            and grant.role in definition.roles and operation in grant.operations
                            for grant in self.config.grants))

    def visible_hosts(self, subject: str | None) -> list[str]:
        return [host.name for host in self.config.hosts
                if any(self.permits(subject, host.name, op) for op in CATALOG)]

    def visible_tools(self, subject: str | None) -> set[str]:
        result = {"list_hosts"}
        if any(self.permits(subject, h.name, "host.health") for h in self.config.hosts):
            result.add("host_health")
        return result

    def authorize(self, subject: str | None, host: str, operation: str, args: dict) -> BaseModel:
        if not self.permits(subject, host, operation):
            raise PolicyDenied("Operation denied by policy")
        try:
            return CATALOG[operation].args.model_validate(args)
        except ValidationError:
            raise PolicyDenied("Invalid operation arguments") from None
