"""Login and session: nothing is served without a session, a login does not say which half was wrong, and the session cookie is protected."""

from __future__ import annotations

import secrets
from urllib.parse import urlsplit

from security_kit.core.http import ANONYMOUS
from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity
from security_kit.projects.action_ci_php.fixtures.context import Context, case
from security_kit.projects.action_ci_php.fixtures.probe import failed, passed
from security_kit.projects.action_ci_php.fixtures.web import (
    CSRF_FIELD,
    FORM_TYPE,
    REDIRECTS,
    cookie_header,
    csrf_of,
    form,
    sends_to_login,
    set_cookies,
    shape,
)

LOGIN = "/session/login"
PRIVATE = ("/", "/project/view/1", "/build/view/1", "/user/index", "/group/edit/1", "/secret/index", "/project/add")


@case(
    CaseMeta(
        id="CIPHP-AUTH-ANON",
        title="Anonymous requests never reach a page behind the login",
        category=Category.auth,
        severity=Severity.high,
        sec=SecClass.auth,
        secure_when="every private page answers with a redirect to the login page or 401/403, and never a 200",
        references=("WSTG-ATHN-04", "OWASP ASVS V4.1"),
    )
)
def anonymous(ctx: Context) -> Outcome:
    replies = [ctx.client.request("GET", path, ANONYMOUS, retry=False) for path in PRIVATE]
    open_pages = [r for r in replies if not (sends_to_login(r) or r.status in (401, 403))]
    if open_pages:
        return failed(
            "served without a session: " + ", ".join(f"{r.exchange.url} -> {r.status}" for r in open_pages),
            open_pages,
        )
    return passed(f"{len(PRIVATE)} private pages send an anonymous visitor to the login", replies)


def _attempt(ctx: Context, email: str, password: str) -> tuple[int, str, str]:
    page = ctx.client.request("GET", LOGIN, ANONYMOUS)
    token = csrf_of(page)
    jar = set_cookies(page)
    if token is None:
        return 0, "", "no csrf token on the login page"
    reply = ctx.client.request(
        "POST",
        LOGIN,
        ANONYMOUS,
        content=form(email=email, password=password, **{CSRF_FIELD: token}),
        headers={**FORM_TYPE, **cookie_header(jar)},
        retry=False,
    )
    return shape(reply)


@case(
    CaseMeta(
        id="CIPHP-AUTH-UNIFORM",
        title="A failed login does not reveal whether the e-mail exists",
        category=Category.auth,
        severity=Severity.medium,
        sec=SecClass.info_disclosure,
        secure_when="a wrong password for a real account and an unknown e-mail get the same status, redirect and page",
        references=("WSTG-IDNT-04", "WSTG-ATHN-03", "OWASP CS: Authentication"),
    )
)
def uniform(ctx: Context) -> Outcome:
    email, _ = ctx.accounts.credentials("admin")
    wrong = f"seckit-wrong-{secrets.token_hex(6)}"
    known = _attempt(ctx, email, wrong)
    unknown = _attempt(ctx, f"seckit-{secrets.token_hex(6)}@seckit.invalid", wrong)
    if known != unknown:
        return failed(
            f"a real account answers HTTP {known[0]} and an unknown one HTTP {unknown[0]}, with different pages"
        )
    return passed(f"both answer HTTP {known[0]} with the same page")


@case(
    CaseMeta(
        id="CIPHP-AUTH-COOKIE",
        title="The session cookie is HttpOnly, SameSite and Secure over HTTPS",
        category=Category.auth,
        severity=Severity.medium,
        sec=SecClass.auth,
        secure_when="every cookie set by the login page carries HttpOnly and SameSite, and Secure when the target is https",
        references=("WSTG-SESS-02", "OWASP CS: Session Management"),
    )
)
def cookie(ctx: Context) -> Outcome:
    reply = ctx.client.request("GET", LOGIN, ANONYMOUS)
    lines = reply.headers.get_list("set-cookie")
    if not lines:
        return failed("the login page set no session cookie", [reply])
    https = urlsplit(str(ctx.settings.api_url)).scheme == "https"
    problems = []
    for line in lines:
        lowered = line.lower()
        name = line.split("=", 1)[0]
        missing = [
            flag for flag, ok in (("HttpOnly", "httponly" in lowered), ("SameSite", "samesite=" in lowered)) if not ok
        ]
        if https and "secure" not in lowered:
            missing.append("Secure")
        if missing:
            problems.append(f"{name} lacks {', '.join(missing)}")
    if problems:
        return failed("; ".join(problems), [reply])
    return passed(f"{len(lines)} cookie(s) carry the expected flags", [reply])


@case(
    CaseMeta(
        id="CIPHP-AUTH-FIXATION",
        title="Signing in replaces the session id",
        category=Category.auth,
        severity=Severity.high,
        sec=SecClass.auth,
        secure_when="a session id obtained before the login is not the one the signed-in session uses",
        references=("WSTG-SESS-03", "OWASP CS: Session Management"),
    )
)
def fixation(ctx: Context) -> Outcome:
    email, password = ctx.accounts.credentials("admin")
    page = ctx.client.request("GET", LOGIN, ANONYMOUS)
    token = csrf_of(page)
    before = set_cookies(page)
    if token is None or not before:
        return failed("the login page gave no session cookie or CSRF token", [page])
    reply = ctx.client.request(
        "POST",
        LOGIN,
        ANONYMOUS,
        content=form(email=email, password=password, **{CSRF_FIELD: token}),
        headers={**FORM_TYPE, **cookie_header(before)},
        retry=False,
    )
    if reply.status not in REDIRECTS or sends_to_login(reply):
        return failed(f"the sign-in did not complete (HTTP {reply.status}); fixation could not be judged", [reply])
    after = set_cookies(reply)
    reused = [name for name, value in before.items() if after.get(name, value) == value]
    if reused:
        return failed(f"the pre-login session id of {', '.join(reused)} stays valid after the sign-in", [page, reply])
    return passed("the sign-in issued a new session id", [page, reply])


@case(
    CaseMeta(
        id="CIPHP-AUTH-LOGOUT",
        title="Logging out ends the session on the server",
        category=Category.auth,
        severity=Severity.medium,
        sec=SecClass.auth,
        secure_when="after the logout, the old session cookie is sent back to the login page",
        references=("WSTG-SESS-06", "OWASP CS: Session Management"),
    )
)
def logout(ctx: Context) -> Outcome:
    who = ctx.accounts.sign_in("admin")
    before = ctx.client.request("GET", "/", who, retry=False)
    if sends_to_login(before):
        return failed("the signed-in session was not accepted before the logout", [before])
    out = ctx.client.request("GET", "/session/logout", who, retry=False)
    after = ctx.client.request("GET", "/", who, retry=False)
    if not sends_to_login(after):
        return failed(f"the old cookie still opens the app after the logout (HTTP {after.status})", [out, after])
    return passed("the old cookie is sent to the login after the logout", [out, after])


@case(
    CaseMeta(
        id="CIPHP-AUTH-THROTTLE",
        title="Repeated failed logins are slowed or blocked",
        category=Category.auth,
        severity=Severity.medium,
        sec=SecClass.auth,
        secure_when="a run of wrong passwords for an unknown e-mail meets a 429, a lockout or a changed answer before the cap",
        references=("WSTG-ATHN-03", "OWASP CS: Authentication", "OWASP API2:2023 Broken Authentication"),
    )
)
def throttle(ctx: Context) -> Outcome:
    page = ctx.client.request("GET", LOGIN, ANONYMOUS)
    token = csrf_of(page)
    jar = set_cookies(page)
    if token is None:
        return failed("the login page gave no CSRF token", [page])
    attempts = ctx.settings.rate_limit_attempts
    email = f"seckit-{secrets.token_hex(6)}@seckit.invalid"
    replies = []
    for _ in range(attempts):
        reply = ctx.client.request(
            "POST",
            LOGIN,
            ANONYMOUS,
            content=form(email=email, password=secrets.token_hex(8), **{CSRF_FIELD: token}),
            headers={**FORM_TYPE, **cookie_header(jar)},
            retry=False,
        )
        replies.append(reply)
        if reply.status == 429 or shape(reply) != shape(replies[0]):
            return passed(f"answer changed after {len(replies)} failed attempt(s): HTTP {reply.status}", replies[-2:])
    return failed(f"{attempts} wrong passwords in a row were all answered the same way", replies[-2:])
