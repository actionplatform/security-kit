"""Reading what a server-rendered app hands back: cookies, the CSRF token, and form bodies."""

from __future__ import annotations

import re
from urllib.parse import urlencode

from security_kit.core.http import Reply

CSRF_FIELD = "_csrf"
CSRF_HEADER = "x-csrf-token"
FORM_TYPE = {"content-type": "application/x-www-form-urlencoded"}
_CSRF_INPUT = re.compile(r'name="_csrf"\s+value="([^"]+)"|value="([^"]+)"\s+name="_csrf"')
_CSRF_META = re.compile(r'<meta\s+name="csrf-token"\s+content="([^"]+)"')
_VALUE = re.compile(r'(value|content)="[^"]*"')
REDIRECTS = frozenset({301, 302, 303, 307, 308})


def set_cookies(reply: Reply) -> dict[str, str]:
    found: dict[str, str] = {}
    for line in reply.headers.get_list("set-cookie"):
        pair = line.split(";", 1)[0]
        name, _, value = pair.partition("=")
        if name.strip():
            found[name.strip()] = value.strip()
    return found


def cookie_header(jar: dict[str, str]) -> dict[str, str]:
    return {"cookie": "; ".join(f"{name}={value}" for name, value in jar.items())}


def csrf_of(reply: Reply) -> str | None:
    match = _CSRF_INPUT.search(reply.text)
    if match:
        return str(match.group(1) or match.group(2))
    meta = _CSRF_META.search(reply.text)
    return str(meta.group(1)) if meta else None


def form(**fields: str) -> bytes:
    return urlencode(fields).encode()


def shape(reply: Reply) -> tuple[int, str, str]:
    """What a login answer looks like with every field value blanked, so two answers compare on structure."""
    return reply.status, reply.headers.get("location", ""), _VALUE.sub(r'\1=""', reply.text)


def location(reply: Reply) -> str:
    return str(reply.headers.get("location", ""))


def sends_to_login(reply: Reply) -> bool:
    return reply.status in REDIRECTS and "session/login" in location(reply)
