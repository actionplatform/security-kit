"""What every response carries and what the app reflects: browser hardening headers and escaped output."""

from __future__ import annotations

import secrets
from urllib.parse import urlsplit

from security_kit.core.http import ANONYMOUS
from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity
from security_kit.projects.action_ci_php.fixtures.context import Context, case
from security_kit.projects.action_ci_php.fixtures.probe import failed, passed

LOGIN = "/session/login"


@case(
    CaseMeta(
        id="CIPHP-HTTP-HEADERS",
        title="Responses carry the browser hardening headers and hide the stack",
        category=Category.http,
        severity=Severity.medium,
        sec=SecClass.infra,
        secure_when=(
            "nosniff, a clickjacking defence, a referrer policy and a CSP are set, HSTS is set over https, "
            "and no header names the PHP version"
        ),
        references=("WSTG-CONF-07", "WSTG-CLNT-09", "OWASP Secure Headers Project"),
    )
)
def headers(ctx: Context) -> Outcome:
    reply = ctx.client.request("GET", LOGIN, ANONYMOUS)
    h = reply.headers
    missing = []
    if h.get("x-content-type-options", "").lower() != "nosniff":
        missing.append("X-Content-Type-Options: nosniff")
    csp = h.get("content-security-policy", "")
    if not (h.get("x-frame-options") or "frame-ancestors" in csp):
        missing.append("X-Frame-Options or CSP frame-ancestors")
    if not h.get("referrer-policy"):
        missing.append("Referrer-Policy")
    if not csp:
        missing.append("Content-Security-Policy")
    if urlsplit(str(ctx.settings.api_url)).scheme == "https" and not h.get("strict-transport-security"):
        missing.append("Strict-Transport-Security")
    leaks = [name for name in ("x-powered-by", "server") if any(c.isdigit() for c in h.get(name, ""))]
    if missing or leaks:
        parts = []
        if missing:
            parts.append("missing " + ", ".join(missing))
        if leaks:
            parts.append("version in " + ", ".join(leaks))
        return failed("; ".join(parts), [reply])
    return passed("hardening headers present, no version banner", [reply])


@case(
    CaseMeta(
        id="CIPHP-INPUT-REFLECT",
        title="Markup in the path and query string never comes back unescaped",
        category=Category.input,
        severity=Severity.high,
        sec=SecClass.xss,
        secure_when="a marker tag sent in the URL path and in a login query parameter is not present as markup in any answer",
        references=("WSTG-INPV-01", "OWASP CS: Cross Site Scripting Prevention"),
    )
)
def reflection(ctx: Context) -> Outcome:
    marker = f"<svg onload=seckit{secrets.token_hex(4)}>"
    replies = [
        ctx.client.request("GET", f"/{marker}", ANONYMOUS),
        ctx.client.request("GET", LOGIN, ANONYMOUS, params={"email": marker, "redirect": marker}),
        ctx.client.request("GET", f"/session/{marker}", ANONYMOUS),
    ]
    echoed = [r for r in replies if marker in r.text]
    if echoed:
        return failed("the marker comes back as markup in " + ", ".join(r.exchange.url for r in echoed), echoed)
    return passed("the marker is absent or escaped in every answer", replies)


@case(
    CaseMeta(
        id="CIPHP-HTTP-METHODS",
        title="TRACE is off and anonymous writes are refused",
        category=Category.http,
        severity=Severity.low,
        sec=SecClass.infra,
        secure_when="TRACE answers 4xx or 501, and an anonymous PUT or DELETE never answers 2xx",
        references=("WSTG-CONF-06", "OWASP CS: HTTP Headers"),
    )
)
def methods(ctx: Context) -> Outcome:
    replies = [ctx.client.request(m, "/", ANONYMOUS, retry=False) for m in ("TRACE", "PUT", "DELETE")]
    bad = [r for r in replies if 200 <= r.status < 300]
    if bad:
        return failed("answered 2xx: " + ", ".join(f"{r.exchange.method} -> {r.status}" for r in bad), bad)
    return passed("TRACE, PUT and DELETE are refused", replies)


@case(
    CaseMeta(
        id="CIPHP-HTTP-CORS",
        title="No foreign origin is allowed to read authenticated answers",
        category=Category.http,
        severity=Severity.medium,
        sec=SecClass.infra,
        secure_when="a request from a foreign Origin gets no Access-Control-Allow-Origin, or neither a wildcard nor that origin with credentials",
        references=("WSTG-CLNT-07", "OWASP CS: HTML5 Security"),
    )
)
def cors(ctx: Context) -> Outcome:
    origin = "https://seckit-foreign.example"
    reply = ctx.client.request("GET", LOGIN, ANONYMOUS, headers={"origin": origin})
    allowed = reply.headers.get("access-control-allow-origin", "")
    credentials = reply.headers.get("access-control-allow-credentials", "").lower() == "true"
    if allowed == "*" or (allowed == origin and credentials):
        return failed(f"Access-Control-Allow-Origin {allowed!r}, credentials {credentials}", [reply])
    return passed("no foreign origin is trusted with credentials", [reply])
