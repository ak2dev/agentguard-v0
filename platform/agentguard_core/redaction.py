"""Redact known secrets at every persistent/report boundary, never log raw failures."""
import re
from typing import Any

SECRET_KEY = re.compile(r"(?:password|secret|token|authorization|api[_-]?key|credential)", re.I)
PATTERNS = [
    re.compile(r"(?i)https?://[^\s/@:]+:[^\s/@]+@"),
    re.compile(r"-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----", re.S),
    re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16})\b"),
    re.compile(r"(?i)\bBearer\s+[^\s\"']+"),
    re.compile(r"(?i)(?:password|secret|token|api[_-]?key)\s*[:=]\s*[\"']?[^\s,;\"'}]+"),
]


def redact(value: Any) -> Any:
    if isinstance(value, str):
        for pattern in PATTERNS:
            value = pattern.sub("[REDACTED]", value)
        return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", value)
    if isinstance(value, list):
        return [redact(x) for x in value]
    if isinstance(value, dict):
        return {k: "[REDACTED]" if SECRET_KEY.search(k) else redact(v) for k, v in value.items()}
    return value
