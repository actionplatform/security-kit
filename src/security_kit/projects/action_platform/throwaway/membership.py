"""Membership changes exercised for real: an inviter who loses power, an existing account added by e-mail, a role downgrade on a live token, the shared GitHub App secret."""

from __future__ import annotations

import secrets

from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity, SideEffects
from security_kit.projects.action_platform.fixtures.accounts import Limited
from security_kit.projects.action_platform.fixtures.context import Context, case
from security_kit.projects.action_platform.fixtures.data import text
from security_kit.projects.action_platform.fixtures.model import Role
from security_kit.projects.action_platform.fixtures.probe import absent, failed, need, passed, skipped

REFS = ("WSTG-IDNT-02", "WSTG-ATHZ-03", "docs/concept_access_control.md")


def _meta(
    suffix: str,
    title: str,
    severity: Severity,
    secure_when: str,
    regressions: tuple[str, ...],
    sec: SecClass = SecClass.authz,
) -> CaseMeta:
    return CaseMeta(
        id=f"THROW-{suffix}",
        title=title,
        category=Category.membership,
        severity=severity,
        sec=sec,
        secure_when=secure_when,
        references=REFS,
        regressions=regressions,
        safe_by_default=False,
        side_effects=SideEffects.writes,
    )


@case(
    _meta(
        "INVITER-POWER",
        "an invitation dies with its inviter's power",
        Severity.high,
        "an admin's invitation cannot be used once the admin is demoted to member",
        ("action-platform#1601",),
    )
)
def inviter_power(ctx: Context) -> Outcome:
    admin = ctx.accounts.user_id(Role.admin)
    team = need(ctx.a.team, "team")
    owner = ctx.who(Role.owner)
    email = f"seckit-invitee+{secrets.token_hex(4)}@example.invalid"
    invited = ctx.client.request(
        "POST",
        "/api/v1/invitations",
        ctx.who(Role.admin),
        headers=ctx.org_headers(),
        json_body={"email": email, "role": "member", "teams": [{"team_id": team, "role": "viewer"}]},
    )
    invitation = text(invited.json(), "id")
    if not invited.ok or invitation is None:
        return skipped(f"the admin could not invite (HTTP {invited.status})", [invited])
    demoted = ctx.client.request(
        "PATCH", f"/api/v1/members/{admin}", owner, headers=ctx.org_headers(), json_body={"role": "member"}
    )
    try:
        password = secrets.token_urlsafe(18)
        ctx.redactor.register(password)
        used = ctx.client.request(
            "POST",
            "/api/auth/sign-up",
            json_body={"name": "seckit invitee", "email": email, "password": password, "invitation_id": invitation},
        )
    finally:
        ctx.client.request(
            "PATCH", f"/api/v1/members/{admin}", owner, headers=ctx.org_headers(), json_body={"role": "admin"}
        )
        ctx.client.request("DELETE", f"/api/v1/invitations/{invitation}", owner, headers=ctx.org_headers())
    if not demoted.ok:
        return skipped(f"could not demote the admin (HTTP {demoted.status})", [invited, demoted])
    if used.ok:
        return failed("the invitation still worked after its inviter lost org.manage", [invited, demoted, used])
    return passed(f"refused with HTTP {used.status}", [invited, demoted, used])


@case(
    _meta(
        "EXISTING-ACCOUNT",
        "adding an existing account by e-mail invites it instead of seating it",
        Severity.medium,
        "POST /api/auth/members with an existing account's address outside the organization (KIT_OUTSIDER_EMAIL) answers existed=true with an invitation, and the account is not seated",
        ("action-platform#1602",),
    )
)
def existing_account(ctx: Context) -> Outcome:
    email = need(ctx.settings.outsider_email, "KIT_OUTSIDER_EMAIL")
    password = secrets.token_urlsafe(18)
    ctx.redactor.register(password)
    reply = ctx.client.request(
        "POST",
        "/api/auth/members",
        ctx.who(Role.owner),
        json_body={
            "organization_id": need(ctx.a.organization, "organization A"),
            "name": "seckit",
            "email": email,
            "password": password,
            "role": "viewer",
        },
    )
    body = reply.json()
    invitation = text(body, "invitation", "id")
    if invitation:
        ctx.client.request(
            "DELETE", f"/api/v1/invitations/{invitation}", ctx.who(Role.owner), headers=ctx.org_headers()
        )
    members = ctx.client.request("GET", "/api/v1/members", ctx.who(Role.owner), headers=ctx.org_headers())
    if email in members.text:
        return failed("the existing account was seated without accepting", [reply, members])
    if isinstance(body, dict) and body.get("existed") is True and invitation:
        return passed("an invitation was issued (cancelled again)", [reply])
    return failed(f"unexpected answer HTTP {reply.status}", [reply])


@case(
    _meta(
        "DOWNGRADE-LIVE",
        "a team role downgrade takes effect on tokens already issued",
        Severity.high,
        "a maintainer's admin token is refused on project.manage right after the role becomes viewer",
        ("docs/concept_access_control.md#tokens",),
    )
)
def downgrade_live(ctx: Context) -> Outcome:
    team = need(ctx.a.team, "team")
    project, app = need(ctx.a.project, "project"), need(ctx.a.app, "app")
    who = ctx.limited(Limited.maintainer_admin)
    user = ctx.accounts.user_id(Role.maintainer)
    path = f"/api/v1/projects/{project}/apps/{app}/scopes/{absent('scope')}"
    before = ctx.client.request("DELETE", path, who)
    changed = ctx.client.request(
        "PUT",
        f"/api/v1/teams/{team}/members/{user}",
        ctx.who(Role.owner),
        headers=ctx.org_headers(),
        json_body={"role": "viewer"},
    )
    try:
        after = ctx.client.request("DELETE", path, who)
    finally:
        ctx.client.request(
            "PUT",
            f"/api/v1/teams/{team}/members/{user}",
            ctx.who(Role.owner),
            headers=ctx.org_headers(),
            json_body={"role": "maintainer"},
        )
    if not changed.ok:
        return skipped(f"could not change the role (HTTP {changed.status})", [changed])
    if after.status in (401, 403) and before.status not in (401, 403):
        return passed(f"before {before.status}, after {after.status}", [before, changed, after])
    return failed(
        f"the old token kept its power: before {before.status}, after {after.status}", [before, changed, after]
    )


@case(
    _meta(
        "WEBHOOK-ROTATE",
        "only managers rotate the GitHub App webhook secret",
        Severity.critical,
        "POST /api/v1/oauth/apps/github/webhook as a maintainer answers 403",
        ("action-platform#1613",),
        SecClass.secrets,
    )
)
def webhook_rotate(ctx: Context) -> Outcome:
    reply = ctx.client.request(
        "POST", "/api/v1/oauth/apps/github/webhook", ctx.who(Role.maintainer), headers=ctx.org_headers()
    )
    if reply.ok:
        return failed("a maintainer rotated the webhook secret", [reply])
    if reply.status == 403:
        return passed("refused", [reply])
    return failed(f"unexpected HTTP {reply.status}", [reply])
