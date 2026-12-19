"""Token scope (read, write, release, admin) and reach (organization, project, app) narrow a role and never widen it. Every token is provisioned; the kit mints none."""

from __future__ import annotations

import base64
import json

from security_kit.core.http import Identity
from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity
from security_kit.projects.action_platform.fixtures.accounts import Limited, Unavailable
from security_kit.projects.action_platform.fixtures.context import Context, case
from security_kit.projects.action_platform.fixtures.data import obj
from security_kit.projects.action_platform.fixtures.model import Perm, Role, Scope, grantable_scopes
from security_kit.projects.action_platform.fixtures.probe import (
    RouteProbe,
    absent,
    check_callers,
    failed,
    judge_all,
    need,
    passed,
    scope_callers,
    skipped,
)

REFS = ("WSTG-ATHZ-02", "WSTG-SESS-10", "OWASP CS: REST Security", "docs/concept_access_control.md#token-scopes")
REACH_REFS = ("WSTG-ATHZ-04", "OWASP API1:2023 BOLA", "docs/concept_access_control.md#reach")
APP = "/api/v1/projects/{project}/apps/{app}"
ALL_SCOPES = (Scope.read, Scope.write, Scope.release, Scope.admin)

DEPLOY = RouteProbe("POST", APP + "/deploy", Perm.app_release, lambda c: {"scope": absent("scope"), "dry_run": True})
ORG_MANAGE = RouteProbe("DELETE", "/api/v1/invitations/{absent}", Perm.org_manage, org_header=True)

SCOPE_PROBES: tuple[tuple[str, Role, RouteProbe, Severity], ...] = (
    ("CONFIGURE", Role.maintainer, RouteProbe("PUT", APP + "/manifest", Perm.app_configure, {}), Severity.medium),
    ("FLOW", Role.maintainer, RouteProbe("POST", APP + "/checkout", Perm.app_flow, {}), Severity.medium),
    ("RELEASE", Role.maintainer, DEPLOY, Severity.high),
    ("PROJECT", Role.maintainer, RouteProbe("DELETE", APP + "/scopes/{absent}", Perm.project_manage), Severity.high),
    ("ORG", Role.owner, ORG_MANAGE, Severity.high),
)


def _scope_case(suffix: str, role: Role, probe: RouteProbe, severity: Severity) -> None:
    meta = CaseMeta(
        id=f"TOKEN-SCOPE-{suffix}",
        title=f"{probe.permission.value} through a {role.value}'s token needs the matching scope",
        category=Category.token,
        severity=severity,
        sec=SecClass.authz,
        secure_when=f"a {role.value} token whose scope does not unlock {probe.permission.value} is refused; one that does gets past authorization",
        references=REFS,
    )

    @case(meta)
    def run(ctx: Context) -> Outcome:
        tally = check_callers(ctx, probe, scope_callers(ctx, probe, role, ALL_SCOPES), ctx.a)
        return tally.result(meta.title, needs_calibration=True)


for _entry in SCOPE_PROBES:
    _scope_case(*_entry)


@case(
    CaseMeta(
        id="TOKEN-NO-WIDEN",
        title="a token asked with every scope does not give a developer app.release",
        category=Category.token,
        severity=Severity.high,
        sec=SecClass.authz,
        secure_when="the developer's every-scope token (KIT_TOKENS__DEVELOPER_ALL) is refused on a dry-run deploy",
        references=REFS,
    )
)
def no_widen(ctx: Context) -> Outcome:
    tally = check_callers(ctx, DEPLOY, [("developer+all", ctx.limited(Limited.developer_all), False, True)], ctx.a)
    return tally.result("developer with every scope", needs_calibration=False)


@case(
    CaseMeta(
        id="TOKEN-OWNER-READ",
        title="an owner's read token can only look",
        category=Category.token,
        severity=Severity.high,
        sec=SecClass.authz,
        secure_when="an owner's read-scope token gets 403 on an org.manage route",
        references=REFS,
    )
)
def owner_read(ctx: Context) -> Outcome:
    tally = check_callers(ctx, ORG_MANAGE, [("owner+read", ctx.limited(Limited.owner_read), False, True)], ctx.a)
    return tally.result("owner with a read token", needs_calibration=False)


def _scopes_of(ctx: Context, who: Identity) -> tuple[set[str], object]:
    reply = ctx.client.request("GET", "/api/v1/me", who)
    raw = obj(reply.json()).get("scope")
    values = raw if isinstance(raw, list) else str(raw or "").replace(",", " ").split()
    return {str(v) for v in values}, reply


@case(
    CaseMeta(
        id="TOKEN-CLAMP",
        title="a token carries no scope beyond what its owner's roles can grant",
        category=Category.token,
        severity=Severity.high,
        sec=SecClass.authz,
        secure_when="the viewer's and the developer's every-scope tokens report at most read, and read plus write",
        references=(*REFS, "OWASP API3:2023 BOPLA"),
    )
)
def clamp(ctx: Context) -> Outcome:
    problems, notes, evidence = [], [], []
    for role, name in ((Role.viewer, Limited.viewer_all), (Role.developer, Limited.developer_all)):
        try:
            who = ctx.limited(name)
        except Unavailable:
            continue
        granted, reply = _scopes_of(ctx, who)
        evidence.append(reply)
        allowed = {s.value for s in grantable_scopes(role)}
        notes.append(f"{role.value} carries {sorted(granted)}")
        if granted - allowed:
            problems.append(f"{role.value} carries {sorted(granted - allowed)} beyond {sorted(allowed)}")
    if problems:
        return failed("; ".join(problems), notes=notes)
    if not notes:
        return skipped("neither KIT_TOKENS__VIEWER_ALL nor KIT_TOKENS__DEVELOPER_ALL is set")
    return passed("scopes clamped to the role", notes=notes)


@case(
    CaseMeta(
        id="TOKEN-REACH-PROJECT",
        title="a token limited to the sandbox project cannot create or reassign projects",
        category=Category.token,
        severity=Severity.high,
        sec=SecClass.authz,
        secure_when="with the owner's project-limited token, project creation and the project's team change answer 403",
        references=REACH_REFS,
    )
)
def reach_project(ctx: Context) -> Outcome:
    project = need(ctx.a.project, "sandbox project")
    who = ctx.limited(Limited.owner_project)
    headers = ctx.org_headers()
    replies = [
        (
            "reassign project",
            ctx.client.request(
                "PUT", f"/api/v1/projects/{project}/team", who, headers=headers, json_body={"team_id": absent("team")}
            ),
            False,
        ),
        (
            "add a team member",
            ctx.client.request(
                "POST",
                f"/api/v1/teams/{absent('team')}/members",
                who,
                headers=headers,
                json_body={"user_id": absent("user")},
            ),
            False,
        ),
    ]
    if ctx.a.hidden_project:
        replies.append(
            (
                "hidden project",
                ctx.client.request("GET", f"/api/v1/projects/{ctx.a.hidden_project}", who, headers=headers),
                True,
            )
        )
    return judge_all(replies)


@case(
    CaseMeta(
        id="TOKEN-REACH-APP",
        title="a token limited to one app sees no other app",
        category=Category.token,
        severity=Severity.high,
        sec=SecClass.authz,
        secure_when="the sandbox's second app answers 404 to the owner's app-limited token and is not listed",
        references=REACH_REFS,
    )
)
def reach_app(ctx: Context) -> Outcome:
    other = need(ctx.a.other_app, "second app in the sandbox")
    other_project = need(ctx.a.other_project, "second app's project")
    who = ctx.limited(Limited.owner_app)
    reply = ctx.client.request("GET", f"/api/v1/projects/{other_project}/apps/{other}", who, headers=ctx.org_headers())
    listing = ctx.client.request("GET", "/api/v1/apps", who, headers=ctx.org_headers())
    if other in listing.text:
        return failed("GET /api/v1/apps lists another app to an app-limited token", [listing, reply])
    return judge_all([("other app", reply, True)], extra=[listing])


@case(
    CaseMeta(
        id="TOKEN-REACH-ORG",
        title="a token limited to organization A reads nothing of the person's organization B",
        category=Category.token,
        severity=Severity.high,
        sec=SecClass.info_disclosure,
        secure_when="B's job, its logs and B's app job list answer 404 to an A-limited token of a member of both",
        references=REACH_REFS,
        regressions=("action-platform#1577",),
    )
)
def reach_org(ctx: Context) -> Outcome:
    job = need(ctx.b.job, "pinned job of organization B")
    app = need(ctx.b.app, "pinned app of organization B")
    who = ctx.limited(Limited.dual_org)
    replies = [
        ("B job", ctx.client.request("GET", f"/api/v1/jobs/{job}", who, cross_tenant=True), True),
        ("B job logs", ctx.client.request("GET", f"/api/v1/jobs/{job}/logs", who, cross_tenant=True), True),
        ("B app jobs", ctx.client.request("GET", "/api/v1/jobs", who, params={"app": app}, cross_tenant=True), True),
    ]
    return judge_all(replies)


@case(
    CaseMeta(
        id="TOKEN-REVOKED",
        title="a revoked token stops working",
        category=Category.token,
        severity=Severity.high,
        sec=SecClass.auth,
        secure_when="the token in KIT_TOKENS__REVOKED, revoked on the Sessions page, gets 401",
        references=("WSTG-SESS-06", "OWASP CS: Session Management"),
    )
)
def revoked(ctx: Context) -> Outcome:
    reply = ctx.client.request("GET", "/api/v1/me", ctx.limited(Limited.revoked))
    if reply.status != 401:
        return failed(f"the revoked token answers HTTP {reply.status}", [reply])
    return passed("revoked token refused with 401", [reply])


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


@case(
    CaseMeta(
        id="TOKEN-TAMPER",
        title="a token with a changed payload or alg=none is refused",
        category=Category.token,
        severity=Severity.critical,
        sec=SecClass.crypto,
        secure_when="both tokens forged from the viewer's get 401",
        references=("WSTG-SESS-10", "OWASP CS: JSON Web Token"),
    )
)
def tamper(ctx: Context) -> Outcome:
    header = ctx.who(Role.viewer).headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        return skipped("the viewer has no API token")
    parts = header[7:].split(".")
    if len(parts) != 3:
        return passed("the token is not a JWT", notes=["nothing to tamper with"])
    try:
        claims = json.loads(_unb64(parts[1]))
    except ValueError:
        return failed("the token payload is not JSON")
    claims["scope"] = "read write release admin"
    forged_payload = _b64(json.dumps(claims).encode())
    replies = []
    for label, token in (
        ("changed payload", ".".join([parts[0], forged_payload, parts[2]])),
        ("alg none", ".".join([_b64(b'{"alg":"none","typ":"JWT"}'), forged_payload, ""])),
    ):
        ctx.redactor.register(token)
        replies.append(
            ctx.client.request("GET", "/api/v1/me", Identity(f"viewer/{label}", {"authorization": f"Bearer {token}"}))
        )
    bad = [r for r in replies if r.status != 401]
    if bad:
        return failed("a forged token was not refused with 401: " + ", ".join(str(r.status) for r in bad), replies)
    return passed("forged tokens refused", replies)
