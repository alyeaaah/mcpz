"""Independent operator audience, origin/CSRF protected approval routes."""
import hashlib
import hmac
import secrets
import time
import uuid
from typing import Literal
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from ssh_mcp_bridge.api.identity import SubjectJWTVerifier, require_https_url
from ssh_mcp_bridge.api.rate_limiter import SlidingWindowRateLimiter
from ssh_mcp_bridge.models.policy import PolicyDenied
from ssh_mcp_bridge.storage.identity import verified_subject


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    decision: Literal["approve", "reject"]


class CsrfTokens:
    def __init__(self):
        self.secret = secrets.token_bytes(32)

    def _mac(self, subject, plan, checksum, expiry, nonce):
        message = "\0".join((subject, plan, checksum, expiry, nonce)).encode()
        return hmac.new(self.secret, message, hashlib.sha256).hexdigest()

    def issue(self, subject, plan, checksum):
        expiry = str(int(time.time()) + 120)
        nonce = secrets.token_hex(16)
        return ".".join((expiry, nonce, self._mac(subject, plan, checksum, expiry, nonce)))

    def verify(self, token, subject, plan, checksum):
        try:
            if not isinstance(token, str) or len(token) > 256:
                return False
            expiry, nonce, mac = token.split(".")
            return int(time.time()) < int(expiry) and hmac.compare_digest(
                mac, self._mac(subject, plan, checksum, expiry, nonce))
        except (TypeError, ValueError):
            return False


class OperatorGate:
    """Verifies human operator tokens for both the JSON routes and the dashboard."""

    def __init__(self, verifier, audience):
        self.verifier, self.audience, self.csrf = verifier, audience, CsrfTokens()

    async def verify(self, token: str) -> tuple[str, float]:
        """Return the verified subject and token expiry, or raise."""
        access = await self.verifier.verify_token(token)
        if access is None or access.claims.get("aud") not in (self.audience, [self.audience]):
            raise ValueError("Operator token rejected")
        subject = verified_subject(access)
        if not subject or not subject.startswith("oidc:"):
            raise ValueError("Operator token rejected")
        return subject, float(access.claims["exp"])


def register_operator_approval(app, service, server_config) -> OperatorGate | None:
    cfg = service.session_manager.config.security
    if cfg.approval_audience is None and cfg.approval_origin is None:
        return None
    oauth = server_config.oauth
    if (not oauth or not oauth.enabled or not oauth.jwks_uri or not oauth.issuer
            or oauth.provider != "jwt" or not cfg.approval_audience
            or cfg.approval_audience == oauth.audience or not cfg.approval_origin):
        raise ValueError("Independent operator OIDC audience and origin required")
    require_https_url(cfg.approval_origin, "approval_origin")
    parsed = urlsplit(cfg.approval_origin)
    if parsed.path or parsed.query or cfg.approval_origin != f"https://{parsed.netloc}":
        raise ValueError("approval_origin must be an exact HTTPS origin")
    require_https_url(oauth.jwks_uri, "operator JWKS")
    require_https_url(oauth.issuer, "operator issuer")
    verifier = SubjectJWTVerifier(jwks_uri=oauth.jwks_uri, issuer=oauth.issuer,
                                  audience=cfg.approval_audience, algorithm="RS256",
                                  required_scopes=["mcpz:approve"], ssrf_safe=True)
    gate = OperatorGate(verifier, cfg.approval_audience)
    csrf = gate.csrf
    limiter = SlidingWindowRateLimiter(max_requests=server_config.rate_limit_per_minute)
    bearer = HTTPBearer(auto_error=False)

    async def operator(request: Request, credential: HTTPAuthorizationCredentials | None = Security(bearer)):
        if request.url.scheme != "https" or credential is None:
            raise HTTPException(status_code=401, detail="Operator authentication required")
        try:
            subject, _ = await gate.verify(credential.credentials)
        except Exception:
            raise HTTPException(status_code=401, detail="Operator authentication required") from None
        if not limiter.allow(subject):
            raise HTTPException(status_code=429, detail="Rate limit exceeded")
        return subject

    @app.get("/operator/plans/{plan_id}", include_in_schema=False)
    async def inspect(plan_id: str, subject: str = Depends(operator)):
        try:
            result = service.approvals.inspect(plan_id, subject)
            result["csrf_token"] = csrf.issue(subject, plan_id, result["digest"])
            from starlette.responses import JSONResponse
            return JSONResponse(result, headers={"Cache-Control": "no-store"})
        except PolicyDenied:
            service.state.audit(subject, None, "approval", "denied", str(uuid.uuid4()))
            raise HTTPException(status_code=403, detail="Plan unavailable") from None

    @app.post("/operator/plans/{plan_id}/decision", include_in_schema=False)
    async def decision(plan_id: str, request: Request, body: Decision, subject: str = Depends(operator)):
        try:
            if request.headers.get("origin") != cfg.approval_origin or not csrf.verify(
                request.headers.get("x-csrf-token"), subject, plan_id, body.digest
            ):
                raise PolicyDenied("Operator origin/CSRF rejected")
            return service.approvals.decide(plan_id, subject, body.digest, body.decision)
        except PolicyDenied:
            service.state.audit(subject, None, "approval", "denied", str(uuid.uuid4()))
            raise HTTPException(status_code=403, detail="Decision denied") from None

    return gate
