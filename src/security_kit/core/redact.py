"""The one place secrets are masked: every piece of evidence and every log line goes through `Redactor`."""

from __future__ import annotations

import re
from collections.abc import Mapping

MASK = "[redacted]"
MIN_SECRET = 6

SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "x-session-token",
        "x-session-cookie",
        "x-hub-signature-256",
        "x-hub-signature",
        "x-gitlab-token",
        "proxy-authorization",
    }
)

SHAPES: dict[str, re.Pattern[str]] = {
    "jwt": re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    "github-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b"),
    "gitlab-token": re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    "aws-access-key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "slack-token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "private-key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "bearer": re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    "basic-auth-url": re.compile(r"[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@"),
}

KEYED = re.compile(
    r"(?i)(\"(?:password|secret|client_secret|token|private_key|webhook_secret|api_key|key)\"\s*:\s*\")([^\"]{4,})(\")"
)


def shapes(text: str) -> list[str]:
    """Which secret shapes appear in `text`, by name."""
    return [name for name, pattern in SHAPES.items() if pattern.search(text)]


class Redactor:
    def __init__(self) -> None:
        self._secrets: set[str] = set()

    def register(self, value: str | None) -> None:
        if value and len(value) >= MIN_SECRET:
            self._secrets.add(value)

    def known(self) -> frozenset[str]:
        return frozenset(self._secrets)

    def __call__(self, text: str) -> str:
        for secret in sorted(self._secrets, key=len, reverse=True):
            text = text.replace(secret, MASK)
        for pattern in SHAPES.values():
            text = pattern.sub(MASK, text)
        return KEYED.sub(lambda m: m.group(1) + MASK + m.group(3), text)

    def header(self, name: str, value: str) -> str:
        lowered = name.lower()
        if lowered == "set-cookie":
            cookie, _, attributes = value.partition(";")
            cookie_name = cookie.partition("=")[0].strip()
            return f"{cookie_name}={MASK}" + (f";{attributes}" if attributes else "")
        if lowered in SENSITIVE_HEADERS:
            return MASK
        return self(value)

    def headers(self, headers: Mapping[str, str]) -> dict[str, str]:
        return {k.lower(): self.header(k, v) for k, v in headers.items()}
