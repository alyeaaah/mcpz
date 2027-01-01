"""Redact recognizable secrets; never persist arbitrary output or input."""
import re

_PATTERNS = (
    re.compile(r"-----BEGIN [^-\r\n]*PRIVATE KEY-----.*?(?:-----END [^-\r\n]*PRIVATE KEY-----|\Z)", re.S),
    re.compile(r"(?i)\bBearer\s+[^\s,;]+"),
    re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
    re.compile(r'(?i)"(?:[A-Z0-9_-]*(?:PASSWORD|PASSWD|PASSPHRASE|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY)|AUTHORIZATION|COOKIE|CREDENTIALS|DATABASE_URL|DSN)"\s*:\s*"(?!\$\{[A-Za-z_][A-Za-z0-9_]*\}")(?:(?:\\.)|[^"\\])*"'),
    re.compile(r"(?im)\b(?:[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY)|AUTHORIZATION)\s*[:=]\s*[^\r\n]*"),
    re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s/@]+:[^\s/@]+@"),
)


_SENSITIVE_KEY = re.compile(r"(?i)(?:^|[_-])(?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?|authorization|cookie|database[_-]?url|dsn)(?:$|[_-])")
_SAFE_METADATA = frozenset({"token_expiry", "token_endpoint", "client_secret_path", "private_key_path", "environment_names"})
_REFERENCE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}")


def sensitive_key(key):
    return isinstance(key, str) and key.lower() not in _SAFE_METADATA and bool(_SENSITIVE_KEY.search(key))


def redact_data(value):
    """Redact every string inside a JSON-compatible value."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [redact_data(item) for item in value]
    if isinstance(value, dict):
        return {key: ("[REDACTED]" if sensitive_key(key) and item is not None
                      and not (isinstance(item, str) and _REFERENCE.fullmatch(item)) else redact_data(item))
                for key, item in value.items()}
    return value


def redact(text: str) -> str:
    for pattern in _PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text
