"""State-changing requests and who may make them: a token on every POST, and an administrator for the destructive ones."""

from __future__ import annotations

from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity
from security_kit.projects.action_ci_php.fixtures.context import Context, case
from security_kit.projects.action_ci_php.fixtures.probe import failed, passed
from security_kit.projects.action_ci_php.fixtures.web import CSRF_FIELD, FORM_TYPE, form

ABSENT = "2147483646"
REFUSED = frozenset({400, 401, 403})


@case(
    CaseMeta(
        id="CIPHP-CSRF-POST",
        title="A POST without a CSRF token is refused before it is processed",
        category=Category.http,
        severity=Severity.high,
        sec=SecClass.csrf,
        secure_when="a signed-in POST to a state-changing route with no token, and a GET to a POST-only route, answer 403",
        references=("WSTG-SESS-05", "OWASP CS: Cross-Site Request Forgery Prevention"),
    )
)
def post_without_token(ctx: Context) -> Outcome:
    who = ctx.accounts.who("admin")
    post = ctx.client.request("POST", f"/project/delete/{ABSENT}", who, content=b"", headers=FORM_TYPE, retry=False)
    wrong = ctx.client.request(
        "POST",
        f"/project/delete/{ABSENT}",
        who,
        content=form(**{CSRF_FIELD: "seckit-not-the-token"}),
        headers=FORM_TYPE,
        retry=False,
    )
    get = ctx.client.request("GET", f"/project/delete/{ABSENT}", who, retry=False)
    bad = [
        (label, r)
        for label, r in (("no token", post), ("a wrong token", wrong), ("GET", get))
        if r.status not in REFUSED
    ]
    if bad:
        return failed(
            "processed instead of refused: " + ", ".join(f"{label} -> HTTP {r.status}" for label, r in bad),
            [r for _, r in bad],
        )
    return passed("no token, a wrong token and a GET are all refused", [post, wrong, get])


@case(
    CaseMeta(
        id="CIPHP-AUTHZ-ADMIN",
        title="A non-administrator cannot reach administration or destructive routes",
        category=Category.authz,
        severity=Severity.high,
        sec=SecClass.authz,
        secure_when="the user list, user creation and project deletion answer 403 (or a login redirect) to an ordinary user",
        references=("WSTG-ATHZ-02", "OWASP API5:2023 Broken Function Level Authorization"),
    )
)
def non_admin(ctx: Context) -> Outcome:
    who = ctx.accounts.who("user")
    token = ctx.accounts.csrf("user")
    pages = [
        ctx.client.request("GET", path, who, retry=False) for path in ("/user/index", "/user/add", "/group/edit/1")
    ]
    delete = ctx.client.request(
        "POST",
        f"/project/delete/{ABSENT}",
        who,
        content=form(**{CSRF_FIELD: token}),
        headers=FORM_TYPE,
        retry=False,
    )
    bad = [r for r in (*pages, delete) if r.status not in REFUSED and not 300 <= r.status < 400]
    if bad:
        return failed(
            "reachable as an ordinary user: " + ", ".join(f"{r.exchange.url} -> {r.status}" for r in bad), bad
        )
    return passed("administration and deletion are refused to an ordinary user", [*pages, delete])
