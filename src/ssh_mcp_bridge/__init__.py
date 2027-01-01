"""MCPZ - centralized VPS management over SSH."""

__version__ = "2.2.0"
__author__ = "MCPZ contributors; SSH MCP Bridge Team (upstream)"
__description__ = "Centralized VPS management over SSH via MCP"

from ssh_mcp_bridge.app import Application
from ssh_mcp_bridge.models.config import Config, HostConfig, ServerConfig, SessionConfig

__all__ = [
    "Application",
    "Config",
    "HostConfig",
    "SessionConfig",
    "ServerConfig",
    "__version__",
]
