"""Request-scoped verified actor, shared between transports and service."""
from contextvars import ContextVar

current_subject: ContextVar[str | None] = ContextVar("current_subject", default=None)
