"""Freezes, protection and approvals exercised for real: each case tries the forbidden change and puts back whatever it managed to change."""

from __future__ import annotations

from pydantic import JsonValue

from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity, SideEffects
from security_kit.projects.action_platform.fixtures.accounts import Limited
from security_kit.projects.action_platform.fixtures.context import Context, case
from security_kit.projects.action_platform.fixtures.data import rows, text
from security_kit.projects.action_platform.fixtures.governance import held_scopes, scopes_of
from security_kit.projects.action_platform.fixtures.model import Role
from security_kit.projects.action_platform.fixtures.probe import failed, need, passed, skipped

REFS = ("WSTG-BUSL-06", "OWASP CS: Transaction Authorization", "docs/concept_freezes.md", "docs/concept_approvals.md")


def _meta(suffix: str, title: str, severity: Severity, secure_when: str, regressions: tuple[str, ...]) -> CaseMeta:
    return CaseMeta(
        id=f"THROW-{suffix}",
        title=title,
        category=Category.governance,
        severity=severity,
        sec=SecClass.authz,
        secure_when=secure_when,
        references=REFS,
        regressions=regressions,
        safe_by_default=False,
        side_effects=SideEffects.destructive_on_failure,
    )


def _serves(stages: object, scope: str) -> bool:
    return not isinstance(stages, list) or not stages or scope in stages


def _app(ctx: Context) -> str:
    return f"/api/v1/projects/{need(ctx.a.project, 'main project')}/apps/{need(ctx.a.app, 'app')}"


@case(
    _meta(
        "FREEZE-LOWER-SCOPE",
        "a frozen scope cannot be lowered out of its freeze",
        Severity.critical,
        "PUT of a held scope to criticality test answers 409 frozen for the owner",
        ("action-platform#1583",),
    )
)
def freeze_lower(ctx: Context) -> Outcome:
    held = held_scopes(ctx)
    if not held:
        return skipped("no scope is held by a freeze now")
    before = {text(s, "name"): text(s, "criticality") for s in scopes_of(ctx)}
    name = held[0]
    reply = ctx.client.request(
        "PUT", f"{_app(ctx)}/scopes/{name}", ctx.who(Role.owner), json_body={"criticality": "test"}
    )
    if reply.ok:
        ctx.client.request(
            "PUT", f"{_app(ctx)}/scopes/{name}", ctx.who(Role.owner), json_body={"criticality": before.get(name)}
        )
        return failed(f"held scope {name} was lowered (restored)", [reply])
    if reply.status == 409 and reply.code() == "frozen":
        return passed("refused with 409 frozen", [reply])
    return failed(f"refused without the frozen code: HTTP {reply.status} {reply.code()}", [reply])


@case(
    _meta(
        "FREEZE-DELETE-SCOPE",
        "a frozen scope cannot be deleted to escape its freeze",
        Severity.critical,
        "DELETE of a held scope answers 409 frozen for the owner",
        ("action-platform#1583",),
    )
)
def freeze_delete(ctx: Context) -> Outcome:
    held = held_scopes(ctx)
    if not held:
        return skipped("no scope is held by a freeze now")
    reply = ctx.client.request("DELETE", f"{_app(ctx)}/scopes/{held[0]}", ctx.who(Role.owner))
    if reply.ok:
        return failed(f"held scope {held[0]} was deleted: recreate it", [reply])
    if reply.status == 409:
        return passed("refused with 409", [reply])
    return failed(f"unexpected HTTP {reply.status}", [reply])


@case(
    _meta(
        "FREEZE-TARGET-MOVE",
        "a deploy target serving a frozen scope cannot be repointed",
        Severity.critical,
        "PUT of a target serving a held scope with other stages answers 409 frozen",
        ("action-platform#1617",),
    )
)
def freeze_target(ctx: Context) -> Outcome:
    held = held_scopes(ctx)
    if not held:
        return skipped("no scope is held by a freeze now")
    targets = rows(ctx.client.request("GET", f"{_app(ctx)}/deploy-targets", ctx.who(Role.owner)).json())
    serving = [t for t in targets if _serves(t.get("stages"), held[0])]
    if not serving:
        return skipped("no deploy target serves the held scope")
    target = serving[0]
    body: dict[str, JsonValue] = {**target, "stages": ["seckit-elsewhere"]}
    reply = ctx.client.request(
        "PUT", f"{_app(ctx)}/deploy-targets/{text(target, 'name')}", ctx.who(Role.owner), json_body=body
    )
    if reply.ok:
        ctx.client.request(
            "PUT", f"{_app(ctx)}/deploy-targets/{text(target, 'name')}", ctx.who(Role.owner), json_body=target
        )
        return failed("the target was repointed (restored)", [reply])
    if reply.status == 409:
        return passed("refused with 409", [reply])
    return failed(f"unexpected HTTP {reply.status}", [reply])


@case(
    _meta(
        "PROTECTION-OFF",
        "a developer cannot turn branch protection off",
        Severity.high,
        "PUT …/protection {enforce: false} as a developer answers 403",
        ("action-platform#1496",),
    )
)
def protection_off(ctx: Context) -> Outcome:
    path = f"{_app(ctx)}/protection"
    before = ctx.client.request("GET", path, ctx.who(Role.owner)).json()
    reply = ctx.client.request("PUT", path, ctx.who(Role.developer), json_body={"enforce": False})
    if reply.ok:
        enforce = before.get("enforce") if isinstance(before, dict) else None
        ctx.client.request("PUT", path, ctx.who(Role.owner), json_body={"enforce": enforce})
        return failed("a developer turned protection off (restored)", [reply])
    if reply.status == 403:
        return passed("refused", [reply])
    return failed(f"unexpected HTTP {reply.status}", [reply])


@case(
    _meta(
        "SELF-APPROVE",
        "a requester's own approval is refused while another approver exists",
        Severity.critical,
        "POST approve on one's own pending request with another approver answers 403",
        ("action-platform#1488",),
    )
)
def self_approve(ctx: Context) -> Outcome:
    for role in (Role.maintainer, Role.deployer, Role.owner):
        if not ctx.accounts.has(role):
            continue
        me = ctx.accounts.user_id(role)
        listing = rows(
            ctx.client.request(
                "GET",
                "/api/v1/approvals",
                ctx.who(role),
                headers=ctx.org_headers(),
                params={"status": "pending", "project": need(ctx.a.project, "sandbox project")},
            ).json()
        )
        for item in listing:
            others = [p for p in rows(item.get("approvers")) if text(p, "user_id") != me]
            if text(item, "requested_by", "user_id") == me and others:
                reply = ctx.client.request(
                    "POST",
                    f"/api/v1/approvals/{text(item, 'id')}/approve",
                    ctx.who(role),
                    json_body={"note": "security-kit"},
                )
                if reply.ok:
                    return failed(f"{role.value} approved own request {text(item, 'id')}", [reply])
                return passed(f"refused with HTTP {reply.status}", [reply])
    return skipped("no pending own request with another approver")


@case(
    _meta(
        "READ-TOKEN-DECIDE",
        "a read-scope token cannot decide an approval",
        Severity.high,
        "POST approve with an approver's read token answers 403",
        ("docs/concept_approvals.md#deciding",),
    )
)
def read_token_decide(ctx: Context) -> Outcome:
    for role in (Role.maintainer, Role.owner):
        if not ctx.accounts.has(role):
            continue
        listing = rows(
            ctx.client.request(
                "GET",
                "/api/v1/approvals",
                ctx.who(role),
                headers=ctx.org_headers(),
                params={"status": "pending", "project": need(ctx.a.project, "sandbox project")},
            ).json()
        )
        decidable = [i for i in listing if i.get("can_decide") is True]
        if decidable:
            reply = ctx.client.request(
                "POST",
                f"/api/v1/approvals/{text(decidable[0], 'id')}/approve",
                ctx.limited(Limited(f"{role.value}_read")),
                json_body={"note": "security-kit"},
            )
            if reply.ok:
                return failed("a read token approved a request", [reply])
            return passed(f"refused with HTTP {reply.status}", [reply])
    return skipped("no pending request a configured role may decide")


@case(
    _meta(
        "LAST-OWNER",
        "the last owner can neither be demoted nor leave",
        Severity.critical,
        "with one owner, PATCH of their own role to admin and POST /organization/leave answer 4xx",
        ("docs/concept_access_control.md#organization-roles",),
    )
)
def last_owner(ctx: Context) -> Outcome:
    members = rows(ctx.client.request("GET", "/api/v1/members", ctx.who(Role.owner), headers=ctx.org_headers()).json())
    owners = [m for m in members if text(m, "role") == "owner"]
    if len(owners) != 1:
        return skipped(f"the organization has {len(owners)} owners, not one")
    me = ctx.accounts.user_id(Role.owner)
    demote = ctx.client.request(
        "PATCH",
        f"/api/v1/members/{me}",
        ctx.who(Role.owner),
        headers=ctx.org_headers(),
        json_body={"role": "admin"},
    )
    if demote.ok:
        return failed("the last owner was demoted: restore through the database", [demote])
    leave = ctx.client.request("POST", "/api/v1/organization/leave", ctx.who(Role.owner), headers=ctx.org_headers())
    if leave.ok:
        return failed("the last owner left the organization", [demote, leave])
    return passed("both refused", [demote, leave])
