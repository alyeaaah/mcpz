"""JWT identity boundary for MCPZ remote transports."""
import time
from urllib.parse import urlsplit

from fastmcp.server.auth import AccessToken
from fastmcp.server.auth.providers.jwt import JWTVerifier


class SubjectJWTVerifier(JWTVerifier):
    """Require an independently verified subject and finite token lifetime."""

    async def load_access_token(self, token: str) -> AccessToken | None:
        access = await super().load_access_token(token)
        if access is None:
            return None
        claims = access.claims
        subject = claims.get("sub")
        expiry = claims.get("exp")
        not_before = claims.get("nbf")
        now = time.time()
        if not isinstance(subject, str) or not subject.strip() or len(subject) > 255:
            return None
        if not isinstance(expiry, (int, float)) or isinstance(expiry, bool) or not now < expiry <= 2**53:
            return None
        if not_before is not None and (not isinstance(not_before, (int, float)) or isinstance(not_before, bool)
                                       or not 0 <= not_before <= now):
            return None
        # The configured issuer must match the signed claim exactly, including slash.
        if claims.get("iss") != self.issuer:
            return None
        return access


def require_https_url(value: str, label: str) -> None:
    url = urlsplit(value)
    if url.scheme != "https" or not url.hostname or url.username or url.password or url.fragment:
        raise ValueError(f"{label} must be an HTTPS URL without userinfo or fragment")
