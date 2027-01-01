"""Typed arguments for target operations executed by the root-owned helper.

Validation here is the gateway's first gate. The target validates every field
again and applies its own operator-maintained allowlist.
"""
from dataclasses import dataclass
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Args(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class NoArgs(Args):
    pass


Package = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9+.-]{1,63}$")]
Service = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,99}\.service$")]


class PackagesListArgs(Args):
    prefix: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9+.-]{0,63}$")
    approved_only: bool = True
    offset: int = Field(default=0, ge=0, le=100000)
    limit: int = Field(default=100, ge=1, le=200)


class PackagesChangeArgs(Args):
    action: Literal["install", "upgrade", "remove"]
    packages: list[Package] = Field(min_length=1, max_length=10)

    @model_validator(mode="after")
    def unique(self):
        if len(set(self.packages)) != len(self.packages):
            raise ValueError("Duplicate package")
        return self


class ServicesChangeArgs(Args):
    service: Service
    action: Literal["start", "stop", "restart", "reload"]


Kind = Literal["container", "image", "network", "volume"]
Resource = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}$")]


class DockerListArgs(Args):
    kind: Kind
    offset: int = Field(default=0, ge=0, le=10000)
    limit: int = Field(default=50, ge=1, le=50)


class DockerInspectArgs(Args):
    kind: Kind
    name: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.:/@-]{0,511}$")


class DockerStatsArgs(Args):
    containers: list[Resource] = Field(min_length=1, max_length=10)


class DockerLogsArgs(Args):
    container: Resource
    lines: int = Field(default=100, ge=1, le=200)
    since_minutes: int = Field(default=60, ge=1, le=10080)


class DockerNetworkArgs(Args):
    action: Literal["create", "remove"]
    name: Resource
    internal: bool = False


class DockerVolumeArgs(Args):
    action: Literal["create", "remove"]
    name: Resource


class DockerCleanupArgs(Args):
    kind: Literal["container", "image", "network"]


@dataclass(frozen=True)
class TargetOperation:
    risk: Literal["read", "write", "high"]
    args: type[Args]
    summary: str
    timeout: int = 110

    @property
    def writes(self) -> bool:
        return self.risk != "read"


TARGET_OPERATIONS: dict[str, TargetOperation] = {
    "packages.list": TargetOperation(
        "read", PackagesListArgs, "List installed and policy-approved Ubuntu packages."),
    "packages.refresh": TargetOperation(
        "write", NoArgs, "Plan a package index refresh from the sources already configured on the target.", 200),
    "packages.change": TargetOperation(
        "high", PackagesChangeArgs, "Plan install, upgrade or removal of approved packages with the exact apt resolution.", 600),
    "services.list": TargetOperation(
        "read", NoArgs, "Show the state of services approved in the target policy."),
    "services.change": TargetOperation(
        "high", ServicesChangeArgs, "Plan start, stop, restart or reload of one approved service.", 120),
    "docker.install": TargetOperation(
        "high", NoArgs, "Plan Docker Engine and Compose installation at the versions reviewed in the target policy.", 900),
    "docker.list": TargetOperation(
        "read", DockerListArgs, "List containers, images, networks or volumes in the target's approved scope."),
    "docker.inspect": TargetOperation(
        "read", DockerInspectArgs, "Inspect safe fields of one in-scope Docker resource; environment values are never returned."),
    "docker.stats": TargetOperation("read", DockerStatsArgs, "Sample resource usage of in-scope containers once."),
    "docker.logs": TargetOperation("read", DockerLogsArgs, "Read bounded recent logs of one in-scope container."),
    "docker.network": TargetOperation("high", DockerNetworkArgs, "Plan creation or removal of one managed bridge network."),
    "docker.volume": TargetOperation(
        "high", DockerVolumeArgs, "Plan creation, or backup and permanent removal, of one managed unused volume.", 1000),
    "docker.cleanup": TargetOperation(
        "high", DockerCleanupArgs, "Plan removal of an exact list of unused managed containers, untagged images or networks.", 900),
}


def tool_name(operation: str) -> str:
    base = operation.replace(".", "_")
    return f"plan_{base}" if TARGET_OPERATIONS[operation].writes else base


TARGET_TOOLS = {tool_name(name): name for name in TARGET_OPERATIONS}
