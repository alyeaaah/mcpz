"""Request-scoped verified actor, shared between transports and service."""
from contextvars import ContextVar

current_subject: ContextVar[str | None] = ContextVar("current_subject", default=None)


def verified_subject(token) -> str | None:
    if token is None:
        return None
    subject = token.subject or token.client_id
    if not subject:
        return None
    # Separate local and development namespaces from signed IdP subjects.
    prefix = "oidc:" if token.claims.get("iss") else "dev:"
    return prefix + subject
