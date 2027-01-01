"""HTTP server implementation with FastMCP authentication."""

import asyncio
import ipaddress
import logging
import os
from typing import Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, Security
from fastapi.middleware.cors import CORSMiddleware
from fastapi.exceptions import RequestValidationError
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastmcp.server.auth import MultiAuth, RemoteAuthProvider
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier
from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field
from starlette.responses import JSONResponse

from ssh_mcp_bridge.version import __version__
from ssh_mcp_bridge.api.identity import SubjectJWTVerifier, require_https_url
from ssh_mcp_bridge.api.mcp_server import create_mcp_server
from ssh_mcp_bridge.api.dashboard import register_dashboard
from ssh_mcp_bridge.api.operator_approval import register_operator_approval
from ssh_mcp_bridge.api.rate_limiter import SlidingWindowRateLimiter
from ssh_mcp_bridge.models.config import ServerConfig
from ssh_mcp_bridge.services.mcp_service import McpService
from ssh_mcp_bridge.storage.identity import current_subject, verified_subject
from ssh_mcp_bridge.models.policy import PolicyDenied, TargetDenied
from ssh_mcp_bridge.storage.redaction import redact

logger = logging.getLogger(__name__)

security = HTTPBearer(auto_error=False)


def _internal_server_error(operation: str, error: Exception) -> HTTPException:
    """Log non-sensitive failure metadata and return a generic HTTP error."""
    if isinstance(error, PolicyDenied):
        return HTTPException(status_code=403, detail="Operation denied by policy")
    logger.error("%s failed (%s)", operation, type(error).__name__)
    return HTTPException(status_code=500, detail="Internal server error")


class ExecuteCommandRequest(BaseModel):
    """Request model for execute_command."""

    host: str
    command: str


class GetWorkingDirectoryRequest(BaseModel):
    """Request model for get_working_directory."""

    host: str


class RemotePathRequest(BaseModel):
    """Request model for remote path operations."""

    host: str
    remote_path: str


class ListRemoteDirectoryRequest(BaseModel):
    """Request model for list_remote_directory."""

    host: str
    remote_path: str
    limit: int = 200


class DownloadFileRequest(BaseModel):
    """Request model for download_file."""

    model_config = ConfigDict(extra="forbid", strict=True)
    host: str
    remote_path: str
    offset: int = Field(default=0, ge=0, le=104857600)
    length: int = Field(default=12000, ge=1, le=12000)


class UploadFileRequest(BaseModel):
    """Request model for upload_file."""

    host: str
    local_path: str
    remote_path: str
    overwrite: bool = False


class CloseSessionRequest(BaseModel):
    """Request model for close_session."""

    host: str


def create_fastmcp_auth(server_config: ServerConfig):
    """Build one FastMCP auth provider for every enabled bearer-token source.

    Static API keys are retained for backward compatibility. FastMCP documents
    ``StaticTokenVerifier`` as a development/internal-use mechanism; remote
    production deployments should use JWT/JWKS or Auth0 instead.

    Invalid explicit authentication configuration raises ``ValueError`` so an
    HTTP server can never silently fall back to anonymous access.
    """
    mode = server_config.auth_mode
    oauth = server_config.oauth
    use_api_key = mode in {"auto", "api_key"} and bool(server_config.api_key)
    use_oidc = mode in {"auto", "oidc"} and bool(oauth and oauth.enabled)

    if mode == "api_key" and not server_config.api_key:
        raise ValueError("auth_mode=api_key requires api_key or API_KEY")
    if mode == "oidc" and not use_oidc:
        raise ValueError("auth_mode=oidc requires oauth.enabled=true")
    if mode == "none":
        return None

    static_verifier = None
    if use_api_key and server_config.api_key is not None:
        static_verifier = StaticTokenVerifier(
            tokens={
                server_config.api_key: {
                    "client_id": "configured-api-key",
                    "scopes": ["ssh:access"],
                }
            },
            required_scopes=["ssh:access"],
        )
        logger.warning(
            "Static API-key authentication is enabled; use JWT/JWKS or Auth0 "
            "for production deployments"
        )

    from fastmcp.server.auth.providers.auth0 import Auth0Provider

    oidc_provider: RemoteAuthProvider | Auth0Provider | None = None
    if use_oidc and oauth is not None:
        if not oauth.issuer or not oauth.audience:
            raise ValueError("OAuth requires issuer and audience")

        if oauth.provider == "jwt":
            if not oauth.jwks_uri:
                raise ValueError("oauth.provider=jwt requires jwks_uri")
            if not oauth.base_url:
                raise ValueError("oauth.provider=jwt requires oauth.base_url or BASE_URL")
            require_https_url(oauth.issuer, "issuer")
            require_https_url(oauth.jwks_uri, "jwks_uri")
            require_https_url(oauth.base_url, "base_url")
            jwt_verifier = SubjectJWTVerifier(
                jwks_uri=oauth.jwks_uri,
                issuer=oauth.issuer,
                algorithm="RS256",
                audience=oauth.audience,
                required_scopes=oauth.required_scopes or None,
                ssrf_safe=True,
            )
            oidc_provider = RemoteAuthProvider(
                token_verifier=jwt_verifier,
                authorization_servers=[AnyHttpUrl(oauth.issuer)],
                base_url=oauth.base_url,
                scopes_supported=oauth.required_scopes or None,
                resource_name="MCPZ",
            )
        else:
            client_id = os.environ.get("AUTH0_CLIENT_ID")
            client_secret = os.environ.get("AUTH0_CLIENT_SECRET")
            if not client_id or not client_secret or not oauth.base_url:
                raise ValueError(
                    "oauth.provider=auth0 requires AUTH0_CLIENT_ID, "
                    "AUTH0_CLIENT_SECRET, and oauth.base_url or BASE_URL"
                )

            jwt_signing_key = os.environ.get("JWT_SIGNING_KEY")
            if not jwt_signing_key:
                logger.warning(
                    "JWT_SIGNING_KEY is not set; configure an explicit signing key "
                    "and persistent encrypted client storage for multi-instance production"
                )

            oidc_provider = Auth0Provider(
                config_url=f"{oauth.issuer.rstrip('/')}/.well-known/openid-configuration",
                client_id=client_id,
                client_secret=client_secret,
                audience=oauth.audience,
                base_url=oauth.base_url,
                required_scopes=oauth.required_scopes or ["openid"],
                jwt_signing_key=jwt_signing_key,
            )

    if oidc_provider and static_verifier:
        return MultiAuth(server=oidc_provider, verifiers=[static_verifier])
    return oidc_provider or static_verifier


def _is_loopback_host(host: str) -> bool:
    """Return whether a bind host is explicitly loopback-only."""
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_http_security(
    service: McpService,
    server_config: ServerConfig,
    auth,
) -> None:
    """Reject unsafe HTTP configurations before the listening socket opens."""
    is_loopback = _is_loopback_host(server_config.host)
    oauth = server_config.oauth
    remote = not is_loopback or bool(oauth and oauth.enabled)
    if auth is None or server_config.allow_unauthenticated_http:
        raise ValueError("Unauthenticated HTTP is disabled; use isolated stdio for development")
    if remote and not server_config.allowed_hosts:
        raise ValueError("Remote HTTP requires an explicit allowed_hosts list")
    if "*" in server_config.allowed_hosts:
        raise ValueError("allowed_hosts must not contain '*' in HTTP mode")
    if "*" in server_config.cors_origins:
        raise ValueError("cors_origins must not contain '*' in HTTP mode")
    if remote and (server_config.auth_mode != "oidc" or not oauth or oauth.provider != "jwt"):
        raise ValueError("Remote HTTP requires explicit OIDC JWT authentication")
    hosts = service.session_manager.config.hosts
    if any(host.execution_mode == "shell" for host in hosts) or server_config.allow_shared_shell_sessions:
        raise ValueError("HTTP mode cannot use shared shell sessions")


def create_http_server(
    service: McpService,
    server_config: ServerConfig,
) -> FastAPI:
    """Create and configure FastAPI HTTP server.

    Args:
        service: MCP service instance
        server_config: Server configuration

    Returns:
        Configured FastAPI application
    """
    # Build authentication once, then use the same provider for MCP and REST.
    fastmcp_auth = create_fastmcp_auth(server_config)
    _validate_http_security(service, server_config, fastmcp_auth)

    mcp_server = create_mcp_server(
        service,
        "MCPZ",
        auth=fastmcp_auth,
        mask_error_details=True,
        rate_limit_per_minute=server_config.rate_limit_per_minute,
    )
    mcp_http_app = mcp_server.http_app(
        path="/mcp",
        transport="http",
        stateless_http=True,
        host_origin_protection=True,
        allowed_hosts=server_config.allowed_hosts,
        allowed_origins=server_config.cors_origins,
    )

    # FastMCP's lifespan initializes the Streamable HTTP task group. The parent
    # ASGI app must own it when the FastMCP app is mounted.
    app = FastAPI(
        title="MCPZ API",
        description="HTTP API for MCPZ",
        version=__version__,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=mcp_http_app.lifespan,
    )

    # Add CORS middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=server_config.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # These checks cover REST, MCP, and discovery alike. Scheme is supplied by
    # ASGI/Uvicorn, never by a caller-controlled header read directly here.
    remote = not _is_loopback_host(server_config.host) or bool(
        server_config.oauth and server_config.oauth.enabled
    )

    @app.middleware("http")
    async def enforce_transport(request: Request, call_next):
        if request.url.path == "/ready":
            # Container health check only; an ingress forwards its client's address.
            if (request.client is None or not _is_loopback_host(request.client.host)
                    or any(name in request.headers for name in ("x-forwarded-for", "x-forwarded-proto", "forwarded"))):
                return JSONResponse({"detail": "Not Found"}, status_code=404)
            return await call_next(request)
        if not remote and (request.client is None or not _is_loopback_host(request.client.host)
                           or not _is_loopback_host(request.url.hostname or "")):
            return JSONResponse({"detail": "Development HTTP is loopback only"}, status_code=403)
        if remote and request.url.scheme != "https":
            return JSONResponse({"detail": "HTTPS required"}, status_code=400)
        if server_config.allowed_hosts:
            hosts = request.headers.getlist("host")
            if len(hosts) != 1 or hosts[0].lower() not in {
                host.lower() for host in server_config.allowed_hosts
            }:
                return JSONResponse({"detail": "Untrusted host"}, status_code=421)
        origins = request.headers.getlist("origin")
        trusted = list(server_config.cors_origins)
        approval_origin = service.session_manager.config.security.approval_origin
        if approval_origin and request.url.path.startswith(("/dashboard", "/operator/")):
            trusted.append(approval_origin)  # Same-origin forms; the routes check it again with CSRF.
        if origins and (len(origins) != 1 or origins[0] not in trusted):
            return JSONResponse({"detail": "Untrusted origin"}, status_code=403)
        return await call_next(request)

    # REST compatibility endpoints validate through the same provider as MCP,
    # and are rate-limited with the same per-client budget FastMCP applies to
    # /mcp so the REST routes cannot be used to bypass it.
    rest_rate_limiter = SlidingWindowRateLimiter(max_requests=server_config.rate_limit_per_minute)

    async def verify_authentication(
        credentials: Optional[HTTPAuthorizationCredentials] = Security(security),
    ):
        """Verify authentication and rate limit for REST API endpoints."""
        if fastmcp_auth is None:
            result = {"auth_type": "none"}
        else:
            if not credentials:
                raise HTTPException(
                    status_code=401,
                    detail="Missing authentication credentials",
                    headers={"WWW-Authenticate": 'Bearer realm="mcp"'},
                )

            try:
                access_token = await fastmcp_auth.verify_token(credentials.credentials)
            except Exception as error:
                logger.warning("Bearer token validation failed (%s)", type(error).__name__)
                access_token = None
            if access_token is None:
                raise HTTPException(
                    status_code=401,
                    detail="Invalid or expired credentials",
                    headers={"WWW-Authenticate": 'Bearer realm="mcp"'},
                )
            result = {"auth_type": "bearer", "client_id": access_token.client_id,
                      "subject": access_token.subject or access_token.client_id}

        client_id = verified_subject(access_token) if fastmcp_auth is not None else None
        if client_id is None:
            raise HTTPException(status_code=401, detail="Verified identity required")
        if not rest_rate_limiter.allow(client_id):
            raise HTTPException(status_code=429, detail="Rate limit exceeded")

        reset = current_subject.set(client_id)
        try:
            yield result
        finally:
            current_subject.reset(reset)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request, _error):
        return JSONResponse({"detail": "Invalid request"}, status_code=422)

    @app.get("/")
    async def root():
        """Root endpoint - redirects to API documentation."""
        from fastapi.responses import RedirectResponse

        return RedirectResponse(url="/docs")

    @app.get("/health")
    async def health_check():
        """Health check endpoint."""
        return {
            "status": "healthy",
            "service": "mcpz",
            "version": __version__,
            "auth_enabled": fastmcp_auth is not None,
        }

    @app.get("/ready", include_in_schema=False)
    def readiness():
        """Ready means jobs can run and security state can be written."""
        try:
            if service.jobs.closed or not service.session_manager.running:
                raise ValueError("Workers are stopped")
            service.state.check_ready()
        except Exception as error:
            logger.error("Readiness check failed (%s)", type(error).__name__)
            return JSONResponse({"status": "unavailable"}, status_code=503)
        return {"status": "ready", "version": __version__}

    # REST API endpoints (for direct HTTP access, not primary MCP interface)
    @app.get("/api/v1/hosts", dependencies=[Depends(verify_authentication)])
    async def list_hosts():
        """List all configured SSH hosts."""
        try:
            return service.list_hosts()
        except Exception as error:
            raise _internal_server_error("Listing hosts", error) from None

    class HostHealthRequest(BaseModel):
        model_config = ConfigDict(extra="forbid", strict=True)
        host: str
        check: Literal["ssh", "uptime"] = "ssh"
        idempotency_key: str | None = None

    @app.post("/api/v1/host-health", dependencies=[Depends(verify_authentication)])
    async def host_health(request: HostHealthRequest):
        try:
            return service.host_health(request.host, request.check, request.idempotency_key)
        except PolicyDenied:
            raise HTTPException(status_code=403, detail="Operation denied by policy") from None
        except Exception as error:
            raise _internal_server_error("Host health", error) from None

    class SystemInventoryRequest(BaseModel):
        model_config = ConfigDict(extra="forbid", strict=True)
        host: str

    @app.post("/api/v1/system-inventory", dependencies=[Depends(verify_authentication)])
    async def system_inventory(request: SystemInventoryRequest):
        try:
            return service.system_inventory(request.host)
        except PolicyDenied:
            raise HTTPException(status_code=403, detail="Operation denied by policy") from None
        except Exception as error:
            raise _internal_server_error("System inventory", error) from None

    class ReadLogsRequest(BaseModel):
        model_config = ConfigDict(extra="forbid", strict=True)
        host: str
        source: Literal["mcpz", "nginx_access", "nginx_error", "docker"]
        lines: int = 100
        since: int | None = None
        before_us: int | None = None
        cursor: str | None = None

    @app.post("/api/v1/logs", dependencies=[Depends(verify_authentication)])
    async def read_logs(request: ReadLogsRequest):
        try:
            return service.read_logs(request.host, request.source, request.lines,
                                     request.since, request.before_us, request.cursor)
        except PolicyDenied:
            raise HTTPException(status_code=403, detail="Operation denied by policy") from None
        except Exception as error:
            raise _internal_server_error("Log retrieval", error) from None

    class PlanRequest(BaseModel):
        model_config = ConfigDict(extra="forbid", strict=True)
        host: str
        operation: Literal["service.restart"]
        service: Literal["mcpz"]

    @app.post("/api/v1/plans", dependencies=[Depends(verify_authentication)])
    async def plan_operation(request: PlanRequest):
        try:
            return service.plan_operation(request.host, request.operation, request.service)
        except PolicyDenied:
            raise HTTPException(status_code=403, detail="Operation denied by policy") from None

    class KeyPlanRequest(BaseModel):
        model_config = ConfigDict(extra="forbid", strict=True)
        host: str
        operation: Literal["key.enroll", "key.revoke"]
        key_id: str
        replacement_id: str | None = None

    @app.post("/api/v1/key-plans", dependencies=[Depends(verify_authentication)])
    async def plan_key_rotation(request: KeyPlanRequest):
        try:
            return service.plan_key_rotation(request.host, request.operation, request.key_id, request.replacement_id)
        except PolicyDenied:
            raise HTTPException(status_code=403, detail="Operation denied by policy") from None

    class PlanFileWriteRequest(BaseModel):
        model_config = ConfigDict(extra="forbid", strict=True)
        host: str
        local_path: str
        remote_path: str

    @app.post("/api/v1/plan-file-write", dependencies=[Depends(verify_authentication)])
    async def plan_file_write(request: PlanFileWriteRequest):
        try:
            return service.plan_file_write(request.host, request.local_path, request.remote_path)
        except PolicyDenied:
            raise HTTPException(status_code=403, detail="Operation denied by policy") from None
        except Exception as error:
            raise _internal_server_error("File write plan", error) from None

    class TargetOperationRequest(BaseModel):
        model_config = ConfigDict(extra="forbid", strict=True)
        host: str
        operation: str = Field(max_length=64)
        args: dict = Field(default_factory=dict)

    def target_operation(method, request: TargetOperationRequest):
        try:
            return method(request.host, request.operation, request.args)
        except TargetDenied as error:
            raise HTTPException(status_code=409, detail=str(error)) from None
        except PolicyDenied:
            raise HTTPException(status_code=403, detail="Operation denied by policy") from None
        except Exception as error:
            raise _internal_server_error("Target operation", error) from None

    # Planning on a target can take a while; keep the event loop free.
    @app.post("/api/v1/operations/query", dependencies=[Depends(verify_authentication)])
    async def query_target(request: TargetOperationRequest):
        return await asyncio.to_thread(target_operation, service.read_target, request)

    @app.post("/api/v1/operations/plan", dependencies=[Depends(verify_authentication)])
    async def plan_target(request: TargetOperationRequest):
        return await asyncio.to_thread(target_operation, service.plan_target, request)

    gate = register_operator_approval(app, service, server_config)
    register_dashboard(app, service, gate, server_config.rate_limit_per_minute)

    @app.get("/api/v1/jobs/{job_id}", dependencies=[Depends(verify_authentication)])
    async def job_status(job_id: str):
        try:
            return service.job_status(job_id)
        except PolicyDenied:
            raise HTTPException(status_code=403, detail="Job unavailable") from None

    @app.post("/api/v1/jobs/{job_id}/cancel", dependencies=[Depends(verify_authentication)])
    async def cancel_job(job_id: str):
        try:
            return service.cancel_job(job_id)
        except PolicyDenied:
            raise HTTPException(status_code=403, detail="Job unavailable") from None

    @app.post("/api/v1/execute", dependencies=[Depends(verify_authentication)], include_in_schema=False)
    async def execute_command(request: ExecuteCommandRequest):
        """Execute command on a specific host."""
        try:
            return service.execute_command(request.host, request.command)
        except PolicyDenied:
            raise HTTPException(status_code=403, detail="Operation denied by policy") from None
        except ValueError as e:
            raise HTTPException(status_code=404, detail=redact(str(e)))
        except Exception as error:
            raise _internal_server_error("Command execution", error) from None

    @app.post("/api/v1/working-directory", dependencies=[Depends(verify_authentication)], include_in_schema=False)
    async def get_working_directory(request: GetWorkingDirectoryRequest):
        """Get current working directory for a host."""
        try:
            return service.get_working_directory(request.host)
        except PolicyDenied:
            raise HTTPException(status_code=403, detail="Operation denied by policy") from None
        except ValueError as e:
            raise HTTPException(status_code=404, detail=redact(str(e)))
        except Exception as error:
            raise _internal_server_error("Getting working directory", error) from None

    @app.get("/api/v1/file-transfer-config", dependencies=[Depends(verify_authentication)], include_in_schema=False)
    async def get_file_transfer_config():
        """Get file-transfer limits and path policy."""
        try:
            return service.get_file_transfer_config()
        except Exception as error:
            raise _internal_server_error("Getting file-transfer config", error) from None

    @app.post("/api/v1/remote/stat", dependencies=[Depends(verify_authentication)], include_in_schema=False)
    async def stat_remote_path(request: RemotePathRequest):
        """Get metadata for a remote path."""
        try:
            return service.stat_remote_path(request.host, request.remote_path)
        except PolicyDenied:
            raise HTTPException(status_code=403, detail="Operation denied by policy") from None
        except ValueError as e:
            raise HTTPException(status_code=400, detail=redact(str(e)))
        except FileNotFoundError as e:
            raise HTTPException(status_code=404, detail=redact(str(e)))
        except Exception as error:
            raise _internal_server_error("Reading remote path metadata", error) from None

    @app.post("/api/v1/remote/list", dependencies=[Depends(verify_authentication)], include_in_schema=False)
    async def list_remote_directory(request: ListRemoteDirectoryRequest):
        """List a remote directory."""
        try:
            return service.list_remote_directory(request.host, request.remote_path, request.limit)
        except PolicyDenied:
            raise HTTPException(status_code=403, detail="Operation denied by policy") from None
        except ValueError as e:
            raise HTTPException(status_code=400, detail=redact(str(e)))
        except FileNotFoundError as e:
            raise HTTPException(status_code=404, detail=redact(str(e)))
        except Exception as error:
            raise _internal_server_error("Listing remote directory", error) from None

    @app.post("/api/v1/download", dependencies=[Depends(verify_authentication)], include_in_schema=False)
    async def download_file(request: DownloadFileRequest):
        """Return a bounded chunk from a scoped remote file."""
        try:
            return service.download_file(request.host, request.remote_path,
                                         request.offset, request.length)
        except PolicyDenied:
            raise HTTPException(status_code=403, detail="Operation denied by policy") from None
        except ValueError as e:
            raise HTTPException(status_code=400, detail=redact(str(e)))
        except FileNotFoundError as e:
            raise HTTPException(status_code=404, detail=redact(str(e)))
        except Exception as error:
            raise _internal_server_error("Downloading file", error) from None

    @app.post("/api/v1/upload", dependencies=[Depends(verify_authentication)], include_in_schema=False)
    async def upload_file(request: UploadFileRequest):
        """Upload a file from the MCP server filesystem to a remote host."""
        try:
            return service.upload_file(
                request.host,
                request.local_path,
                request.remote_path,
                request.overwrite,
            )
        except PolicyDenied:
            raise HTTPException(status_code=403, detail="Operation denied by policy") from None
        except ValueError as e:
            raise HTTPException(status_code=400, detail=redact(str(e)))
        except FileNotFoundError as e:
            raise HTTPException(status_code=404, detail=redact(str(e)))
        except Exception as error:
            raise _internal_server_error("Uploading file", error) from None

    @app.post("/api/v1/close-session", dependencies=[Depends(verify_authentication)], include_in_schema=False)
    async def close_session(request: CloseSessionRequest):
        """Close SSH session for a host."""
        try:
            return service.close_session(request.host)
        except Exception as error:
            raise _internal_server_error("Closing session", error) from None

    @app.get("/api/v1/stats", dependencies=[Depends(verify_authentication)], include_in_schema=False)
    async def get_stats():
        """Get session statistics."""
        try:
            return service.get_session_stats()
        except Exception as error:
            raise _internal_server_error("Getting session statistics", error) from None

    # Mount FastMCP's HTTP app at root which includes:
    # - Streamable HTTP endpoint at /mcp
    # - OAuth endpoints (/register, /authorize, /token, /auth/callback)
    # - Discovery endpoints (/.well-known/oauth-authorization-server, etc.)
    # - All authentication handling
    #
    # Note: We mount at "" (empty string) so OAuth discovery is at root level
    # where MCP clients expect it (/.well-known/oauth-authorization-server)
    # Mount at root so /mcp and any framework-provided auth discovery routes
    # retain their standard paths.
    app.mount("", mcp_http_app)

    if fastmcp_auth:
        logger.info("FastMCP Streamable HTTP endpoint mounted at /mcp with bearer auth")
    else:
        logger.warning("FastMCP Streamable HTTP endpoint mounted at /mcp without authentication")

    logger.info("HTTP API server created")
    return app
