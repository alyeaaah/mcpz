"""Configuration models."""

import base64
import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

import yaml

from ssh_mcp_bridge.models.policy import Grant


@dataclass
class OAuthConfig:
    """OAuth/OIDC configuration."""

    enabled: bool = False
    provider: str = "jwt"
    issuer: Optional[str] = None
    audience: Optional[str] = None
    jwks_uri: Optional[str] = None
    base_url: Optional[str] = None
    required_scopes: List[str] = field(default_factory=list)

    def __post_init__(self):
        """Load from environment variables if not set."""
        if self.enabled:
            self.issuer = self.issuer or os.getenv("IDP_ISSUER")
            self.audience = self.audience or os.getenv("IDP_AUDIENCE")
            self.jwks_uri = self.jwks_uri or os.getenv("IDP_JWKS_URI")
            self.base_url = self.base_url or os.getenv("BASE_URL")

        self.provider = self.provider.lower()
        if self.provider not in {"jwt", "auth0"}:
            raise ValueError("oauth.provider must be 'jwt' or 'auth0'")


@dataclass
class ServerConfig:
    """Server configuration."""

    host: str = "127.0.0.1"
    port: int = 8080
    enable_http: bool = False
    enable_stdio: bool = True
    auth_mode: str = "auto"
    api_key: Optional[str] = None
    allowed_hosts: List[str] = field(default_factory=list)
    cors_origins: List[str] = field(default_factory=list)
    trusted_proxy_ips: List[str] = field(default_factory=lambda: ["127.0.0.1", "::1"])
    allow_unauthenticated_http: bool = False
    allow_shared_shell_sessions: bool = False
    rate_limit_per_minute: int = 60
    log_level: str = "INFO"
    oauth: Optional[OAuthConfig] = None

    def __post_init__(self):
        """Handle backward compatibility and environment variables."""
        self.auth_mode = os.getenv("AUTH_MODE", self.auth_mode).lower()
        if self.auth_mode == "oauth":
            self.auth_mode = "oidc"
        if self.auth_mode not in {"auto", "none", "api_key", "oidc"}:
            raise ValueError("auth_mode must be auto, none, api_key, or oidc")

        # Load API key from environment if not set
        if not self.api_key:
            self.api_key = os.getenv("API_KEY") or os.getenv("SSH_MCP_API_KEY")

        # Initialize OAuth config if not set
        if self.oauth is None:
            # Check if AUTH_MODE is set to oidc in environment
            if self.auth_mode == "oidc":
                self.oauth = OAuthConfig(enabled=True)
            else:
                self.oauth = OAuthConfig(enabled=False)

        for proxy in self.trusted_proxy_ips:
            ipaddress.ip_address(proxy)  # Reject wildcard, DNS and broad CIDRs.

        if self.rate_limit_per_minute < 1:
            raise ValueError("rate_limit_per_minute must be greater than 0")


def valid_fingerprint(value: str) -> bool:
    if not isinstance(value, str) or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", value):
        return False
    raw = base64.b64decode(value[7:] + "=", validate=True)
    return len(raw) == 32 and base64.b64encode(raw).decode().rstrip("=") == value[7:]


@dataclass(frozen=True)
class HostConfig:
    """Versioned, operator-provided SSH inventory entry."""

    name: str
    description: str = field(default="", repr=False)
    host: str = field(default="", repr=False)
    port: int = 22
    username: str = field(default="", repr=False)
    private_key_path: str = field(default="", repr=False)
    host_key_fingerprint: str = field(default="", repr=False)
    execution_mode: str = "exec"
    disable_pager: bool = True
    privileged_operations: bool = False

    def __post_init__(self):
        if not isinstance(self.name, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", self.name):
            raise ValueError("Invalid host alias")
        if not isinstance(self.host, str) or not self.host or len(self.host) > 253:
            raise ValueError("Invalid inventory destination")
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            if not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                       for label in self.host.rstrip(".").split(".")):
                raise ValueError("Invalid inventory destination") from None
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("Invalid inventory port")
        if not isinstance(self.username, str) or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_-]{0,63}", self.username):
            raise ValueError("Invalid inventory username")
        if not isinstance(self.private_key_path, str) or not self.private_key_path:
            raise ValueError("Private key path required")
        path = Path(self.private_key_path).expanduser()
        if not path.is_absolute() or ".." in path.parts:
            raise ValueError("Private key path must be absolute")
        object.__setattr__(self, "private_key_path", str(path))
        if not valid_fingerprint(self.host_key_fingerprint):
            raise ValueError("Valid independently verified SHA256 host key fingerprint required")
        if type(self.privileged_operations) is not bool or (self.privileged_operations and self.username != "mcpz-agent"):
            raise ValueError("Privileged targets require the dedicated MCPZ SSH account")
        if self.execution_mode not in {"exec", "shell"} or type(self.disable_pager) is not bool:
            raise ValueError("Invalid execution settings")


@dataclass
class SessionConfig:
    """Session management configuration."""

    idle_timeout: int = 30  # minutes
    max_sessions_per_host: int = 5
    cleanup_interval: int = 60  # seconds


@dataclass
class DashboardConfig:
    """Browser login for human approvers through the operator's identity provider."""

    client_id: str
    authorization_endpoint: str
    token_endpoint: str
    client_secret_path: str | None = field(default=None, repr=False)
    audience_parameter: str = "audience"
    session_minutes: int = 30

    def __post_init__(self):
        if not all(isinstance(v, str) and v for v in (self.client_id, self.authorization_endpoint, self.token_endpoint)):
            raise ValueError("Dashboard requires client_id, authorization_endpoint and token_endpoint")
        if self.client_secret_path is not None and not Path(self.client_secret_path).is_absolute():
            raise ValueError("Dashboard client_secret_path must be absolute")
        if self.audience_parameter not in {"audience", "resource", "none"}:
            raise ValueError("Dashboard audience_parameter must be audience, resource or none")
        if type(self.session_minutes) is not int or not 5 <= self.session_minutes <= 480:
            raise ValueError("Dashboard session_minutes must be between 5 and 480")


@dataclass
class SecurityConfig:
    """Security controls for command and file-transfer operations."""

    allowed_local_paths: List[str] = field(default_factory=lambda: ["/tmp"])
    allowed_remote_write_paths: List[str] = field(default_factory=lambda: ["~", "/tmp"])
    max_file_transfer_mb: int = 100
    writes_enabled: bool = False
    approval_audience: str | None = None
    approval_origin: str | None = None
    dashboard: DashboardConfig | None = None
    approval_signing_key_path: str | None = field(default=None, repr=False)
    state_path: str = field(default_factory=lambda: os.getenv("MCPZ_STATE_PATH", "~/.local/share/mcpz/state.db"))

    def __post_init__(self):
        """Expand local allowlist paths."""
        self.allowed_local_paths = [os.path.expanduser(path) for path in self.allowed_local_paths]
        if isinstance(self.dashboard, dict):
            self.dashboard = DashboardConfig(**self.dashboard)
        if type(self.writes_enabled) is not bool:
            raise ValueError("writes_enabled must be boolean")
        if type(self.max_file_transfer_mb) is not int or not 1 <= self.max_file_transfer_mb <= 100:
            raise ValueError("max_file_transfer_mb must be between 1 and 100")


@dataclass
class Config:
    """Main configuration."""

    server: ServerConfig = field(default_factory=ServerConfig)
    hosts: List[HostConfig] = field(default_factory=list)
    grants: List[Grant] = field(default_factory=list)
    session: SessionConfig = field(default_factory=SessionConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)

    def __post_init__(self):
        names = [host.name for host in self.hosts]
        keys = [Path(host.private_key_path).resolve() for host in self.hosts]
        if len(set(names)) != len(names):
            raise ValueError("Duplicate host alias")
        if len(set(keys)) != len(keys):
            raise ValueError("Each host must have a distinct private key path")
        if any(grant.host not in names for grant in self.grants):
            raise ValueError("Grant references unknown host")
        signer = self.security.approval_signing_key_path
        if signer is not None:
            signing_path = Path(signer).expanduser()
            if not signing_path.is_absolute() or signing_path.resolve() in keys:
                raise ValueError("Approval signer must be a separate absolute private key path")
        grant_pairs = [(grant.subject, grant.host) for grant in self.grants]
        if len(set(grant_pairs)) != len(grant_pairs):
            raise ValueError("Duplicate subject/host grant")

    def get_host(self, name: str) -> Optional[HostConfig]:
        """Get host configuration by name."""
        for host in self.hosts:
            if host.name == name:
                return host
        return None


class InventoryLoader(yaml.SafeLoader):
    """Reject ambiguous duplicate keys before config validation."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in seen:
                raise ValueError("Duplicate YAML key")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def load_config(config_path: Path) -> Config:
    """Load configuration from YAML file."""
    if not config_path.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    with open(config_path, "r") as f:
        data = yaml.load(f, Loader=InventoryLoader)
    if not isinstance(data, dict):
        raise ValueError("Configuration must be a mapping")
    inventory = data.get("hosts", [])
    if not isinstance(inventory, list):
        raise ValueError("Inventory hosts must be a list")
    version = data.get("inventory_version", 1 if not inventory else None)
    if type(version) is not int or version != 1:
        raise ValueError("inventory_version: 1 is required")

    # Parse server config with backward compatibility
    server_data = data.get("server", {})

    # Handle old 'http_port' key
    if "http_port" in server_data:
        server_data["port"] = server_data.pop("http_port")

    # Handle old 'stdio_enabled' key
    if "stdio_enabled" in server_data:
        server_data["enable_stdio"] = server_data.pop("stdio_enabled")

    # Default to HTTP mode if stdio_enabled was false
    if not server_data.get("enable_stdio", True):
        server_data["enable_http"] = True

    # Parse OAuth config if present
    oauth_data = server_data.pop("oauth", None)
    oauth_config = None
    if oauth_data:
        oauth_config = OAuthConfig(**oauth_data)

    # Remove auth section (not part of ServerConfig) - kept for backward compatibility
    server_data.pop("auth", None)

    server = ServerConfig(**server_data, oauth=oauth_config)

    # Parse hosts
    hosts = []
    for host_data in inventory:
        if not isinstance(host_data, dict) or not set(host_data) <= set(HostConfig.__dataclass_fields__):
            raise ValueError("Invalid inventory entry or unsupported fields")
        hosts.append(HostConfig(**host_data))

    # Parse session config with backward compatibility
    session_data = data.get("session", {})

    # Remove unknown keys
    session_data.pop("persist_sessions", None)

    session = SessionConfig(**session_data)

    # Parse security config with backward compatibility
    security_data = data.get("security", {})
    if "allowedLocalPaths" in security_data:
        security_data["allowed_local_paths"] = security_data.pop("allowedLocalPaths")
    if "allowedRemoteWritePaths" in security_data:
        security_data["allowed_remote_write_paths"] = security_data.pop("allowedRemoteWritePaths")
    if "maxFileTransferMb" in security_data:
        security_data["max_file_transfer_mb"] = security_data.pop("maxFileTransferMb")
    # Ignore policy keys used by other SSH MCP servers.
    security_data.pop("whitelist", None)
    security_data.pop("blacklist", None)
    security = SecurityConfig(**security_data)

    # Parse logging config (not used but might be in config)
    # Just ignore it for now

    grant_data = data.get("grants", [])
    if not isinstance(grant_data, list):
        raise ValueError("Grants must be a list")
    grants = [Grant(**entry) for entry in grant_data]
    return Config(server=server, hosts=hosts, grants=grants, session=session, security=security)
