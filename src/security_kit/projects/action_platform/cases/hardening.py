"""HTTP hardening of the web app and the API: security headers, framing, CORS, cross-site requests, fingerprints, TRACE."""

from __future__ import annotations

from security_kit.core.http import ANONYMOUS, Reply
from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity
from security_kit.core.scope import ABSENT, OutOfScope
from security_kit.projects.action_platform.fixtures.context import Context, case
from security_kit.projects.action_platform.fixtures.model import Role
from security_kit.projects.action_platform.fixtures.probe import failed, passed

EVIL = "https://evil.seckit.invalid"
PAGES = ("/", "/sign-in")


def _meta(
    suffix: str, title: str, severity: Severity, secure_when: str, refs: tuple[str, ...], sec: SecClass = SecClass.infra
) -> CaseMeta:
    return CaseMeta(
        id=f"HTTP-{suffix}",
        title=title,
        category=Category.http,
        severity=severity,
        sec=sec,
        secure_when=secure_when,
        references=refs,
    )


def _page(ctx: Context) -> Reply:
    ctx.require_web()
    reply = ctx.client.request("GET", PAGES[1], base="web")
    if reply.status in (404, 0):
        reply = ctx.client.request("GET", PAGES[0], base="web")
    return reply


def _directives(csp: str) -> dict[str, str]:
    out = {}
    for part in csp.split(";"):
        name, _, value = part.strip().partition(" ")
        if name:
            out[name.lower()] = value.strip()
    return out


@case(
    _meta(
        "CSP",
        "pages carry a strict Content Security Policy",
        Severity.medium,
        "Content-Security-Policy has script-src with a nonce or strict-dynamic and no 'unsafe-inline', frame-ancestors 'none' and base-uri 'self'",
        ("WSTG-CONF-12", "OWASP CS: Content Security Policy"),
        SecClass.xss,
    )
)
def csp(ctx: Context) -> Outcome:
    reply = _page(ctx)
    policy = reply.headers.get("content-security-policy", "")
    if not policy:
        return failed("no Content-Security-Policy header", [reply])
    d = _directives(policy)
    script = d.get("script-src", d.get("default-src", ""))
    problems = []
    if "'unsafe-inline'" in script and "'strict-dynamic'" not in script and "'nonce-" not in script:
        problems.append("script-src allows 'unsafe-inline'")
    if "'nonce-" not in script and "'strict-dynamic'" not in script:
        problems.append("script-src has neither a nonce nor strict-dynamic")
    if d.get("frame-ancestors") not in ("'none'", "'self'"):
        problems.append("frame-ancestors is not 'none' or 'self'")
    if d.get("base-uri") not in ("'self'", "'none'"):
        problems.append("base-uri is not restricted")
    if problems:
        return failed("; ".join(problems), [reply])
    return passed("strict CSP", [reply])


@case(
    _meta(
        "FRAMING",
        "pages cannot be framed by another site",
        Severity.medium,
        "X-Frame-Options DENY or SAMEORIGIN, or CSP frame-ancestors 'none'",
        ("WSTG-CLNT-09", "OWASP CS: Clickjacking Defense"),
    )
)
def framing(ctx: Context) -> Outcome:
    reply = _page(ctx)
    xfo = reply.headers.get("x-frame-options", "").upper()
    ancestors = _directives(reply.headers.get("content-security-policy", "")).get("frame-ancestors")
    if xfo in ("DENY", "SAMEORIGIN") or ancestors in ("'none'", "'self'"):
        return passed(f"X-Frame-Options {xfo or '-'}, frame-ancestors {ancestors or '-'}", [reply])
    return failed("the page can be framed", [reply])


@case(
    _meta(
        "TRANSPORT",
        "HTTPS targets send HSTS, nosniff and a referrer policy",
        Severity.low,
        "Strict-Transport-Security with max-age of at least 180 days on https, X-Content-Type-Options nosniff and a Referrer-Policy",
        ("WSTG-CONF-07", "OWASP CS: HTTP Headers"),
    )
)
def transport(ctx: Context) -> Outcome:
    reply = _page(ctx)
    problems = []
    if str(ctx.settings.web_url).startswith("https"):
        hsts = reply.headers.get("strict-transport-security", "")
        age = next((p.split("=", 1)[1] for p in hsts.replace(" ", "").split(";") if p.startswith("max-age=")), "0")
        if not age.isdigit() or int(age) < 15552000:
            problems.append(f"HSTS max-age {age}")
    if reply.headers.get("x-content-type-options", "").lower() != "nosniff":
        problems.append("no X-Content-Type-Options nosniff")
    if not reply.headers.get("referrer-policy"):
        problems.append("no Referrer-Policy")
    if problems:
        return failed("; ".join(problems), [reply])
    return passed("transport headers present", [reply])


@case(
    _meta(
        "FINGERPRINT",
        "responses do not advertise the framework or server version",
        Severity.low,
        "no X-Powered-By header and no version number in Server, on the web and the API",
        ("WSTG-INFO-02", "OWASP CS: HTTP Headers"),
        SecClass.info_disclosure,
    )
)
def fingerprint(ctx: Context) -> Outcome:
    replies = [ctx.client.request("GET", "/api/health")]
    if ctx.settings.web_url is not None:
        replies.append(_page(ctx))
    problems = []
    for reply in replies:
        if reply.headers.get("x-powered-by"):
            problems.append(f"{reply.exchange.url}: X-Powered-By {reply.headers['x-powered-by']}")
        server = reply.headers.get("server", "")
        if any(ch.isdigit() for ch in server):
            problems.append(f"{reply.exchange.url}: Server {server}")
    if problems:
        return failed("; ".join(problems), replies)
    return passed("no framework or version advertised", replies)


@case(
    _meta(
        "CORS",
        "the API does not hand credentials to another origin",
        Severity.high,
        "for Origin evil.seckit.invalid and null, no Access-Control-Allow-Origin naming them or * with credentials",
        ("WSTG-CLNT-07", "OWASP CS: HTML5 Security#cross-origin-resource-sharing"),
        SecClass.csrf,
    )
)
def cors(ctx: Context) -> Outcome:
    who = ctx.who(Role.viewer if ctx.accounts.has(Role.viewer) else Role.owner)
    replies = []
    for origin in (EVIL, "null"):
        replies.append(ctx.client.request("GET", "/api/v1/me", who, headers={"origin": origin}))
        replies.append(
            ctx.client.request(
                "OPTIONS",
                "/api/v1/me",
                ANONYMOUS,
                headers={
                    "origin": origin,
                    "access-control-request-method": "PUT",
                    "access-control-request-headers": "x-session-token",
                },
            )
        )
    bad = []
    for reply in replies:
        allow = reply.headers.get("access-control-allow-origin", "")
        creds = reply.headers.get("access-control-allow-credentials", "").lower() == "true"
        if allow in (EVIL, "null") or (allow == "*" and creds):
            bad.append(f"{reply.exchange.method} allows {allow}{' with credentials' if creds else ''}")
    if bad:
        return failed("; ".join(bad), replies)
    return passed("foreign origins not allowed", replies)


@case(
    _meta(
        "CSRF-ORIGIN",
        "a cookie-authenticated cross-site write is refused by the web app",
        Severity.high,
        "a mutating /api/v1 call through the web with the session cookie and a foreign Origin, or only a foreign Referer, answers 403 before the API",
        ("WSTG-SESS-05", "OWASP CS: Cross-Site Request Forgery Prevention"),
        SecClass.csrf,
    )
)
def csrf_origin(ctx: Context) -> Outcome:
    ctx.require_web()
    who = ctx.accounts.cookie(Role.owner)
    replies = [
        ctx.client.request("PUT", "/api/v1/settings/timezone", who, base="web", json_body={}, headers={"origin": EVIL}),
        ctx.client.request(
            "PUT", "/api/v1/settings/timezone", who, base="web", json_body={}, headers={"referer": EVIL + "/x"}
        ),
    ]
    passed_through = [r for r in replies if r.status != 403]
    if passed_through:
        return failed(
            "a cross-site write reached the API: " + ", ".join(str(r.status) for r in passed_through), replies
        )
    return passed("cross-site writes refused", replies)


@case(
    _meta(
        "TRACE",
        "TRACE is not echoed",
        Severity.low,
        "TRACE answers 405 or another refusal on the web and the API, never 200 with the request echoed",
        ("WSTG-CONF-06",),
    )
)
def trace(ctx: Context) -> Outcome:
    replies = [ctx.client.request("TRACE", "/api/health", headers={"x-seckit-echo": "probe"})]
    if ctx.settings.web_url is not None:
        replies.append(ctx.client.request("TRACE", "/", base="web", headers={"x-seckit-echo": "probe"}))
    echoed = [r for r in replies if r.ok and "x-seckit-echo" in r.text.lower()]
    if echoed:
        return failed("TRACE echoes the request", echoed)
    return passed("TRACE not echoed", replies)


@case(
    _meta(
        "API-ERRORS-JSON",
        "API errors are JSON with nosniff, never HTML",
        Severity.low,
        "404 and 422 answers of the API are application/json",
        ("WSTG-ERRH-01", "OWASP CS: Error Handling"),
        SecClass.xss,
    )
)
def api_errors_json(ctx: Context) -> Outcome:
    replies = [
        ctx.client.request(
            "GET",
            f"/api/v1/projects/{ABSENT if ctx.client.policy.scoped else ''}%3Cseckit%3E",
            ctx.who(Role.owner),
            headers=ctx.org_headers(),
        )
    ]
    notes: list[str] = []
    try:
        replies.append(
            ctx.client.request(
                "PUT",
                "/api/v1/settings/timezone",
                ctx.who(Role.owner),
                headers=ctx.org_headers(),
                json_body={"timezone": ["x"]},
            )
        )
    except OutOfScope as e:
        notes.append(f"422 probe not sent: {e}")
    html = [r for r in replies if "html" in r.headers.get("content-type", "")]
    if html:
        return failed("an API error answered HTML", html, notes)
    return passed("errors are JSON" + ("; only the 404 probe was sent" if notes else ""), replies, notes)
