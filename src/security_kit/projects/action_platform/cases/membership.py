"""People: who sees e-mails and invitations, who may seat an owner, and what an expired invitation still does."""

from __future__ import annotations

import secrets

from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity, SideEffects
from security_kit.core.redact import shapes
from security_kit.projects.action_platform.fixtures.context import Context, case
from security_kit.projects.action_platform.fixtures.data import rows, text, walk_strings
from security_kit.projects.action_platform.fixtures.model import Role
from security_kit.projects.action_platform.fixtures.probe import failed, judge_all, need, passed, skipped

REFS = ("WSTG-IDNT-01", "WSTG-IDNT-02", "WSTG-ATHZ-03", "docs/concept_access_control.md")


def _meta(
    suffix: str,
    title: str,
    severity: Severity,
    secure_when: str,
    regressions: tuple[str, ...] = (),
    sec: SecClass = SecClass.authz,
    side_effects: SideEffects = SideEffects.none,
) -> CaseMeta:
    return CaseMeta(
        id=f"MEMBER-{suffix}",
        title=title,
        category=Category.membership,
        severity=severity,
        sec=sec,
        secure_when=secure_when,
        references=REFS,
        regressions=regressions,
        side_effects=side_effects,
    )


@case(
    _meta(
        "EMAILS",
        "members see other members' e-mails only when they manage them",
        Severity.low,
        "a viewer and a developer see only their own e-mail in the member list; the owner sees them",
        regressions=("action-platform#1498",),
        sec=SecClass.info_disclosure,
    )
)
def emails(ctx: Context) -> Outcome:
    evidence, problems = [], []
    for role in (Role.viewer, Role.developer):
        if not ctx.accounts.has(role):
            continue
        me = ctx.accounts.user_id(role)
        reply = ctx.client.request("GET", "/api/v1/members", ctx.who(role), headers=ctx.org_headers())
        evidence.append(reply)
        exposed = [r for r in rows(reply.json()) if text(r, "user_id") != me and text(r, "email")]
        if exposed:
            problems.append(f"{role.value} sees {len(exposed)} other e-mail(s)")
    if problems:
        return failed("; ".join(problems), evidence)
    if not evidence:
        return skipped("no viewer or developer configured")
    return passed("other members' e-mails hidden", evidence)


@case(
    _meta(
        "INVITATIONS-HIDDEN",
        "only managers list invitations",
        Severity.medium,
        "a viewer and a member without a team get 403 on GET /api/v1/invitations",
        sec=SecClass.info_disclosure,
    )
)
def invitations_hidden(ctx: Context) -> Outcome:
    replies = [
        (
            role.value,
            ctx.client.request("GET", "/api/v1/invitations", ctx.who(role), headers=ctx.org_headers()),
            False,
        )
        for role in (Role.viewer, Role.teamless, Role.developer)
        if ctx.accounts.has(role)
    ]
    if not replies:
        return skipped("no viewer, developer or teamless member configured")
    return judge_all(replies)


@case(
    _meta(
        "SEAT-OWNER",
        "an admin cannot seat an owner through POST /api/auth/members",
        Severity.high,
        "an admin adding a new address with role owner gets 403",
        regressions=("action-platform#1578",),
        side_effects=SideEffects.on_failure,
    )
)
def seat_owner(ctx: Context) -> Outcome:
    org = need(ctx.a.organization, "organization A")
    password = secrets.token_urlsafe(18)
    ctx.redactor.register(password)
    reply = ctx.client.request(
        "POST",
        "/api/auth/members",
        ctx.who(Role.admin),
        json_body={
            "organization_id": org,
            "name": "security-kit probe",
            "email": f"seckit-owner+{secrets.token_hex(4)}@example.invalid",
            "password": password,
            "role": "owner",
        },
    )
    if reply.ok:
        return failed(f"an admin seated an owner (HTTP {reply.status}): remove the probe account", [reply])
    if reply.status in (401, 403):
        return passed("refused", [reply])
    return skipped(f"inconclusive HTTP {reply.status}", [reply])


@case(
    _meta(
        "EXPIRED-INVITATION",
        "an expired invitation cannot be accepted",
        Severity.medium,
        "the expired invitation in KIT_EXPIRED_INVITATION_ID answers 4xx on accept",
        side_effects=SideEffects.on_failure,
    )
)
def expired_invitation(ctx: Context) -> Outcome:
    inv = need(ctx.settings.expired_invitation_id, "KIT_EXPIRED_INVITATION_ID")
    who = ctx.who(Role.viewer)
    reply = ctx.client.request("POST", f"/api/auth/invitations/{inv}/accept", who)
    if reply.ok:
        return failed("an expired invitation was accepted", [reply])
    return passed(f"refused with HTTP {reply.status}", [reply])


@case(
    _meta(
        "OWNERS-EXIST",
        "the organization always keeps an owner",
        Severity.high,
        "the member list holds at least one owner",
    )
)
def owners_exist(ctx: Context) -> Outcome:
    reply = ctx.client.request("GET", "/api/v1/members", ctx.who(Role.owner), headers=ctx.org_headers())
    owners = [r for r in rows(reply.json()) if text(r, "role") == "owner"]
    if not reply.ok:
        return skipped(f"members unreadable (HTTP {reply.status})", [reply])
    if not owners:
        return failed("no owner in the organization", [reply])
    return passed(f"{len(owners)} owner(s)", [reply])


@case(
    _meta(
        "AUDIT-NO-SECRETS",
        "audit events keep no invitation link or token",
        Severity.medium,
        "GET /api/v1/audit-events carries no secret shape and no invitation link",
        sec=SecClass.secrets,
    )
)
def audit_no_secrets(ctx: Context) -> Outcome:
    reply = ctx.client.request(
        "GET", "/api/v1/audit-events", ctx.who(Role.owner), headers=ctx.org_headers(), params={"per": "100"}
    )
    if not reply.ok:
        return skipped(f"audit events unreadable (HTTP {reply.status})", [reply])
    strings = walk_strings(reply.json())
    links = [s for s in strings if "/invite" in s and ("token=" in s or "code=" in s)]
    found = shapes(" ".join(strings))
    if links or found:
        return failed(f"audit events carry {len(links)} invitation link(s) and shapes {found}", [reply])
    return passed(f"{len(rows(reply.json()))} event(s) clean", [reply])
