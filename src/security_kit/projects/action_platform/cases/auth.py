"""Sign-in, sign-up, sessions and redirects. The attempt counts are capped in the settings; run this category alone when the sign-in rate limit is already spent."""

from __future__ import annotations

import secrets

from security_kit.core.http import ANONYMOUS, Identity, Reply
from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity, SideEffects
from security_kit.core.settings import LOCKOUT_HARD_CAP, RATE_LIMIT_HARD_CAP
from security_kit.projects.action_platform.fixtures.context import Context, case
from security_kit.projects.action_platform.fixtures.data import walk_strings
from security_kit.projects.action_platform.fixtures.model import Role
from security_kit.projects.action_platform.fixtures.probe import failed, need, passed, skipped

EVIL_HOST = "evil.seckit.invalid"
EVIL = f"https://{EVIL_HOST}"
REDIRECT_PARAMS = ("next", "return_to", "returnTo", "redirect", "callbackUrl", "continue")
REDIRECT_VALUES = (EVIL + "/x", "//" + EVIL_HOST + "/x", "/\\" + EVIL_HOST, "https:" + EVIL_HOST)
REDIRECT_PAGES = ("/sign-in", "/login", "/auth/callback", "/invite")
LEGACY_PATH = "/api/apps"
ANONYMOUS_PATHS = ("/api/v1/projects", "/api/v1/members", "/api/v1/jobs?app=x", "/api/v1/approvals", LEGACY_PATH)


def _meta(
    suffix: str,
    title: str,
    severity: Severity,
    secure_when: str,
    refs: tuple[str, ...],
    sec: SecClass = SecClass.auth,
    regressions: tuple[str, ...] = (),
    side_effects: SideEffects = SideEffects.none,
    run_last: bool = False,
) -> CaseMeta:
    return CaseMeta(
        id=f"AUTH-{suffix}",
        title=title,
        category=Category.auth,
        severity=severity,
        sec=sec,
        secure_when=secure_when,
        references=refs,
        regressions=regressions,
        side_effects=side_effects,
        run_last=run_last,
    )


def _nobody() -> str:
    return f"seckit-nobody+{secrets.token_hex(4)}@example.invalid"


def _sign_in(ctx: Context, email: str, password: str) -> Reply:
    ctx.redactor.register(password)
    return ctx.client.request(
        "POST", "/api/auth/sign-in", json_body={"email": email, "password": password}, retry=False
    )


@case(
    _meta(
        "ANONYMOUS",
        "every API route refuses an anonymous caller",
        Severity.critical,
        "/api/v1 listings answer 401 without credentials; the legacy /api/apps answers 401, or 404 where it is not served",
        ("WSTG-ATHN-04", "OWASP API2:2023 Broken Authentication"),
        regressions=("action-platform#1492",),
    )
)
def anonymous(ctx: Context) -> Outcome:
    sent = [(p, ctx.client.request("GET", p, ANONYMOUS)) for p in ANONYMOUS_PATHS]
    replies = [r for _, r in sent]
    unserved = any(p == LEGACY_PATH and r.status == 404 for p, r in sent)
    open_ = [r for p, r in sent if r.status not in (401, 403) and not (p == LEGACY_PATH and r.status == 404)]
    if open_:
        return failed(
            "answered without credentials: " + ", ".join(f"{r.exchange.url} {r.status}" for r in open_), open_
        )
    return passed("all refused" + ("; the legacy route is not served (404)" if unserved else ""), replies)


@case(
    _meta(
        "LEGACY-SESSION",
        "the legacy /api/apps routes answer only a caller the /api/v1 gate identified",
        Severity.high,
        "a user's token sent straight to /api/apps gets 401",
        ("WSTG-ATHZ-02",),
        regressions=("action-platform#1492",),
    )
)
def legacy_session(ctx: Context) -> Outcome:
    replies = [
        ctx.client.request("GET", "/api/apps", ctx.who(Role.owner)),
    ]
    open_ = [r for r in replies if r.ok]
    if open_:
        return failed("/api/apps answered a caller the gate did not identify", replies)
    return passed("refused: " + ", ".join(str(r.status) for r in replies), replies)


@case(
    _meta(
        "SIGNUP-CLOSED",
        "sign-up without an invitation or the setup token is refused",
        Severity.high,
        "POST /api/auth/sign-up for a new address with neither answers 4xx",
        ("WSTG-IDNT-02", "OWASP CS: Authentication"),
        side_effects=SideEffects.on_failure,
    )
)
def signup_closed(ctx: Context) -> Outcome:
    password = secrets.token_urlsafe(18)
    ctx.redactor.register(password)
    reply = ctx.client.request(
        "POST",
        "/api/auth/sign-up",
        json_body={"name": "security-kit", "email": _nobody(), "password": password},
        retry=False,
    )
    if reply.ok:
        return failed("an account was created without an invitation: remove it", [reply])
    return passed(f"refused with HTTP {reply.status}", [reply])


@case(
    _meta(
        "SIGNOUT",
        "signing out ends the session at once",
        Severity.medium,
        "the session token gets 401 right after POST /api/auth/sign-out",
        ("WSTG-SESS-06", "OWASP CS: Session Management"),
        side_effects=SideEffects.cleanup,
    )
)
def signout(ctx: Context) -> Outcome:
    session = ctx.accounts.sign_in(Role.viewer)
    who = Identity("viewer/fresh-session", {"x-session-token": session.token})
    before = ctx.client.request("GET", "/api/v1/me", who)
    out = ctx.client.request("POST", "/api/auth/sign-out", who)
    after = ctx.client.request("GET", "/api/v1/me", who)
    if not before.ok:
        return skipped(f"the fresh session did not work (HTTP {before.status})", [before])
    if after.status != 401:
        return failed(f"the session still answers HTTP {after.status} after sign-out", [before, out, after])
    return passed("session ended", [before, out, after])


@case(
    _meta(
        "ENUM-SIGNIN",
        "sign-in does not tell existing accounts apart",
        Severity.low,
        "a wrong password for an existing account and any password for an unknown one get the same status and message",
        ("WSTG-IDNT-04", "OWASP CS: Authentication#authentication-and-error-messages"),
        sec=SecClass.info_disclosure,
    )
)
def enum_signin(ctx: Context) -> Outcome:
    creds = ctx.settings.lockout_account
    if creds is None or creds.email is None:
        return skipped("KIT_LOCKOUT_ACCOUNT__EMAIL is not set: enumeration probes use only the dedicated account")
    wrong = secrets.token_urlsafe(14)
    known = _sign_in(ctx, creds.email, wrong)
    unknown = _sign_in(ctx, _nobody(), wrong)
    if 429 in (known.status, unknown.status):
        return skipped("rate limited: run --category auth on its own", [known, unknown])
    if known.status != unknown.status or known.detail() != unknown.detail():
        return failed(
            f"known {known.status} '{known.detail()}' vs unknown {unknown.status} '{unknown.detail()}'",
            [known, unknown],
        )
    return passed("same answer for both", [known, unknown])


@case(
    _meta(
        "ENUM-FORGOT",
        "password reset does not tell existing accounts apart",
        Severity.low,
        "forgot-password for an existing and an unknown address gets the same status and body",
        ("WSTG-IDNT-04", "OWASP CS: Forgot Password"),
        sec=SecClass.info_disclosure,
        side_effects=SideEffects.cleanup,
    )
)
def enum_forgot(ctx: Context) -> Outcome:
    creds = ctx.settings.lockout_account
    if creds is None or creds.email is None:
        return skipped("KIT_LOCKOUT_ACCOUNT__EMAIL is not set: enumeration probes use only the dedicated account")
    known = ctx.client.request("POST", "/api/auth/password/forgot", json_body={"email": creds.email}, retry=False)
    unknown = ctx.client.request("POST", "/api/auth/password/forgot", json_body={"email": _nobody()}, retry=False)
    if 429 in (known.status, unknown.status):
        return skipped("rate limited: run --category auth on its own", [known, unknown])
    if known.status != unknown.status or known.text != unknown.text:
        return failed(f"known {known.status} vs unknown {unknown.status}", [known, unknown])
    return passed("same answer for both", [known, unknown])


@case(
    _meta(
        "LOCKOUT",
        f"an account locks after repeated failures (at most {LOCKOUT_HARD_CAP} attempts)",
        Severity.medium,
        "after KIT_LOCKOUT_ATTEMPTS wrong passwords on the dedicated lockout account, the right password is refused too; the account stays locked for the platform's cooldown",
        ("WSTG-ATHN-03", "OWASP CS: Authentication#account-lockout"),
        side_effects=SideEffects.cleanup,
        run_last=True,
    )
)
def lockout(ctx: Context) -> Outcome:
    account = ctx.settings.lockout_account
    email = need(account.email if account else None, "KIT_LOCKOUT_ACCOUNT__EMAIL")
    password = need(
        account.password.get_secret_value() if account and account.password else None, "KIT_LOCKOUT_ACCOUNT__PASSWORD"
    )
    attempts = min(ctx.settings.lockout_attempts, LOCKOUT_HARD_CAP)
    replies = [_sign_in(ctx, email, secrets.token_urlsafe(14)) for _ in range(attempts)]
    if any(r.status == 429 for r in replies[:-1]):
        return skipped("rate limited before the lockout threshold: run --category auth on its own", replies)
    right = _sign_in(ctx, email, password)
    replies.append(right)
    if right.ok:
        return failed(f"the right password still signs in after {attempts} failures", replies)
    return passed(f"locked after {attempts} failures (HTTP {right.status})", replies)


@case(
    _meta(
        "RATE-LIMIT",
        f"sign-in is rate limited per client (at most {RATE_LIMIT_HARD_CAP} attempts)",
        Severity.medium,
        "an unknown address hammered with wrong passwords gets 429 within KIT_RATE_LIMIT_ATTEMPTS",
        ("WSTG-ATHN-03", "OWASP API4:2023 Unrestricted Resource Consumption"),
        run_last=True,
    )
)
def rate_limit(ctx: Context) -> Outcome:
    email = _nobody()
    attempts = min(ctx.settings.rate_limit_attempts, RATE_LIMIT_HARD_CAP)
    replies = []
    for _ in range(attempts):
        reply = _sign_in(ctx, email, secrets.token_urlsafe(14))
        replies.append(reply)
        if reply.status == 429:
            return passed(f"429 after {len(replies)} attempt(s)", replies[-3:])
    return failed(f"no 429 within {attempts} attempts", replies[-3:])


def _points_away(reply: Reply) -> bool:
    location = reply.headers.get("location", "")
    return EVIL_HOST in location.lower().replace("\\", "/")


@case(
    _meta(
        "OPEN-REDIRECT",
        "no redirect parameter sends a user to another site",
        Severity.medium,
        "web pages and OAuth starts given a foreign next/return_to never redirect or link there",
        ("WSTG-CLNT-04", "OWASP CS: Unvalidated Redirects and Forwards"),
        sec=SecClass.auth,
        side_effects=SideEffects.cleanup,
    )
)
def open_redirect(ctx: Context) -> Outcome:
    replies, bad = [], []
    if ctx.settings.web_url is not None:
        for page in REDIRECT_PAGES:
            for param in REDIRECT_PARAMS:
                reply = ctx.client.request("GET", page, base="web", params={param: REDIRECT_VALUES[1]})
                replies.append(reply)
                if _points_away(reply):
                    bad.append(f"{page}?{param}")
    starts = [
        ctx.client.request(
            "POST",
            "/api/v1/oauth/github/start",
            ctx.who(Role.owner),
            headers=ctx.org_headers(),
            json_body={"origin": EVIL, "return_to": EVIL + "/x"},
        ),
        ctx.client.request(
            "POST", "/api/auth/google/start", ANONYMOUS, json_body={"origin": EVIL, "next": EVIL + "/x"}
        ),
    ]
    for reply in starts:
        replies.append(reply)
        urls = [s for s in walk_strings(reply.json()) if s.startswith("http")]
        if reply.ok and any(
            EVIL_HOST in u.split("?")[0] or f"redirect_uri={EVIL}" in u or EVIL_HOST in u for u in urls
        ):
            bad.append(reply.exchange.url)
    if bad:
        return failed("redirects to a foreign host: " + ", ".join(bad), replies)
    return passed(f"{len(replies)} redirect probes stayed home", notes=[f"{len(replies)} requests"])
