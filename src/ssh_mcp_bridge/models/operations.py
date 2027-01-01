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


LocalTag = Annotated[str, Field(
    pattern=r"^mcpz\.local/[a-z0-9][a-z0-9_-]{0,49}(/[a-z0-9][a-z0-9_-]{0,49})?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$")]


class DockerImageArgs(Args):
    """pull: digest-pinned reference. build: approved context name. tag/remove: existing image."""

    action: Literal["pull", "build", "tag", "remove"]
    reference: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.:/@-]{0,511}$")
    tag: LocalTag | None = None

    @model_validator(mode="after")
    def tag_matches_action(self):
        if (self.tag is not None) != (self.action in {"build", "tag"}):
            raise ValueError("tag is required only for build and tag")
        return self


class DockerContainerArgs(Args):
    name: Resource
    action: Literal["start", "stop", "restart", "remove"]


class PublishedPort(Args):
    host: int = Field(ge=1024, le=65535)
    container: int = Field(ge=1, le=65535)


class NamedVolume(Args):
    name: Resource
    target: str = Field(pattern=r"^(/[A-Za-z0-9_][A-Za-z0-9_.-]*){1,10}$")
    read_only: bool = False


class DockerCreateArgs(Args):
    """Host mounts, host namespaces, devices and privileged mode cannot be expressed."""

    name: Resource
    image: str = Field(pattern=r"^([a-z0-9][a-zA-Z0-9_.:/-]{0,400}@)?sha256:[a-f0-9]{64}$")
    command: list[Annotated[str, Field(min_length=1, max_length=1024)]] = Field(default_factory=list, max_length=50)
    environment_file: Resource | None = None
    network: Resource | None = None
    ports: list[PublishedPort] = Field(default_factory=list, max_length=10)
    volumes: list[NamedVolume] = Field(default_factory=list, max_length=10)
    memory_mb: int = Field(default=256, ge=16, le=65536)
    cpus: int = Field(default=1, ge=1, le=8)
    read_only: bool = True
    user: str | None = Field(default=None, pattern=r"^[0-9]{1,6}(:[0-9]{1,6})?$")
    capabilities: list[Literal["CHOWN", "DAC_OVERRIDE", "FOWNER", "NET_BIND_SERVICE", "SETGID", "SETUID"]] = Field(
        default_factory=list, max_length=6)
    health_timeout: int = Field(default=60, ge=5, le=300)


Project = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,49}$")]
Revision = Annotated[str, Field(pattern=r"^[a-f0-9]{40}$")]


class ProjectArgs(Args):
    project: Project


class ComposeReleaseArgs(Args):
    """revision is required for projects deployed from a repository, and refused otherwise."""

    project: Project
    revision: Revision | None = None


class ComposeLogsArgs(Args):
    project: Project
    service: Project
    lines: int = Field(default=100, ge=1, le=200)
    since_minutes: int = Field(default=60, ge=1, le=10080)


Domain = Annotated[str, Field(
    max_length=253, pattern=r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")]


class SiteConfig(Args):
    domain: Domain
    upstream: str = Field(pattern=r"^[a-z0-9][a-z0-9.-]{0,252}:[0-9]{2,5}$", description="host:port approved on the target")
    websocket: bool = False
    tls: bool = False
    max_body_mb: int = Field(default=10, ge=1, le=1024)
    health_path: str | None = Field(
        default=None, pattern=r"^/[A-Za-z0-9._~/-]{0,200}$", description="Path that must answer below 400 after reload")


class NginxSiteArgs(Args):
    """put creates or replaces a site and enables it; enable and disable take no config."""

    action: Literal["put", "enable", "disable"]
    site: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,39}$")
    config: SiteConfig | None = None

    @model_validator(mode="after")
    def config_matches_action(self):
        if (self.config is not None) != (self.action == "put"):
            raise ValueError("config is required only for put")
        return self


class CertificateArgs(Args):
    """renew is accepted only within 30 days of expiry."""

    action: Literal["issue", "renew"]
    domain: Domain


Repository = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,49}$", description="Repository name approved on the target")]
Branch = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")]


class RepositoryArgs(Args):
    repository: Repository


class DeployKeyArgs(Args):
    repository: Repository
    action: Literal["create", "rotate"]


class FetchArgs(Args):
    repository: Repository
    branch: Branch


class AdvanceArgs(FetchArgs):
    revision: Annotated[str, Field(pattern=r"^[a-f0-9]{40}$", description="Exact fetched commit on the branch")]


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
    "docker.image": TargetOperation(
        "high", DockerImageArgs, "Plan pull, build, tag or removal of one image under the target's registry policy.", 900),
    "docker.container": TargetOperation(
        "high", DockerContainerArgs, "Plan start, stop, restart or removal of one in-scope container.", 200),
    "docker.create": TargetOperation(
        "high", DockerCreateArgs, "Plan one new hardened container from an image already on the target.", 450),
    "compose.status": TargetOperation("read", ProjectArgs, "Show the release and containers of one approved Compose project."),
    "compose.validate": TargetOperation(
        "read", ComposeReleaseArgs, "Validate a project's Compose file against the target rules without deploying."),
    "compose.logs": TargetOperation("read", ComposeLogsArgs, "Read bounded recent logs of one Compose service."),
    "compose.deploy": TargetOperation(
        "high", ComposeReleaseArgs, "Plan deployment of one Compose project with automatic rollback if unhealthy.", 1800),
    "compose.rollback": TargetOperation(
        "high", ProjectArgs, "Plan return to the project's previous healthy release.", 1200),
    "compose.down": TargetOperation(
        "high", ProjectArgs, "Plan removal of a project's containers and networks; volumes are kept.", 300),
    "nginx.sites": TargetOperation("read", NoArgs, "List Nginx sites managed by MCPZ and the overall configuration state."),
    "nginx.site": TargetOperation(
        "high", NginxSiteArgs, "Plan one reverse-proxy site change with its full diff and automatic restore.", 200),
    "tls.certificates": TargetOperation("read", NoArgs, "List certificate names, issuer and expiry; never key material."),
    "tls.certificate": TargetOperation(
        "high", CertificateArgs, "Plan issuing or renewing one certificate for an enabled managed site.", 420),
    "git.status": TargetOperation("read", RepositoryArgs, "Show revision, local changes, fetched branches and public deploy key."),
    "git.deploy_key": TargetOperation(
        "high", DeployKeyArgs, "Plan creating or rotating a deploy key; only its public half is ever returned."),
    "git.fetch": TargetOperation("write", FetchArgs, "Plan cloning or fetching one approved branch without changing files.", 300),
    "git.advance": TargetOperation("high", AdvanceArgs, "Plan a fast-forward of a clean checkout to one exact commit.", 180),
}


def tool_name(operation: str) -> str:
    base = operation.replace(".", "_")
    return f"plan_{base}" if TARGET_OPERATIONS[operation].writes else base


TARGET_TOOLS = {tool_name(name): name for name in TARGET_OPERATIONS}
