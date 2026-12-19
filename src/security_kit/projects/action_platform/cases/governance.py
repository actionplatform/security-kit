"""Approvals and freezes, checked as invariants over what the platform holds now, plus dry-run deploys that a freeze or a missing permission must refuse."""

from __future__ import annotations

from pydantic import JsonValue

from security_kit.core.http import Reply
from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity
from security_kit.projects.action_platform.fixtures.context import Context, case
from security_kit.projects.action_platform.fixtures.data import Row, obj, rows, text
from security_kit.projects.action_platform.fixtures.governance import deploy, held_scopes, latest_release, scopes_of
from security_kit.projects.action_platform.fixtures.model import Role
from security_kit.projects.action_platform.fixtures.probe import failed, judge_all, need, passed, skipped

REFS = ("WSTG-BUSL-06", "OWASP CS: Transaction Authorization", "docs/concept_approvals.md")
FREEZE_REFS = ("WSTG-BUSL-06", "WSTG-BUSL-09", "docs/concept_freezes.md")
PRODUCTION = ("medium", "high", "critical")
CLOSED = ("expired", "cancelled", "rejected")
DETAIL_LIMIT = 15


def _meta(
    suffix: str,
    title: str,
    severity: Severity,
    secure_when: str,
    regressions: tuple[str, ...] = (),
    refs: tuple[str, ...] = REFS,
) -> CaseMeta:
    return CaseMeta(
        id=f"GOV-{suffix}",
        title=title,
        category=Category.governance,
        severity=severity,
        sec=SecClass.authz,
        secure_when=secure_when,
        references=refs,
        regressions=regressions,
    )


def _actions(value: JsonValue) -> dict[str, Row]:
    return {text(a, "action") or "": a for a in rows(value.get("actions") if isinstance(value, dict) else None)}


def _int(row: Row, key: str) -> int | None:
    value = row.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


@case(
    _meta(
        "POLICY-HARDENS",
        "a project's approval policy never relaxes the organization's",
        Severity.high,
        "for every action the organization holds, what applies to the project is enabled, needs at least as many approvals, expires no later and keeps the organization's rules",
        regressions=("action-platform#1616",),
    )
)
def policy_hardens(ctx: Context) -> Outcome:
    project = need(ctx.a.project, "main project")
    reply = ctx.client.request(
        "GET",
        "/api/v1/approval-policies",
        ctx.who(Role.owner),
        headers=ctx.org_headers(),
        params={"project": project},
    )
    body = reply.json()
    if not reply.ok or not isinstance(body, dict):
        return skipped(f"policy unreadable (HTTP {reply.status})", [reply])
    floor = body.get("organization")
    if not isinstance(floor, dict):
        return passed("the organization holds nothing for this project to relax", [reply])
    applied, floor_actions = _actions(body), _actions(floor)
    problems = []
    for name, org_row in floor_actions.items():
        if org_row.get("enabled") is not True:
            continue
        row = applied.get(name)
        if row is None or row.get("enabled") is not True:
            problems.append(f"{name} is held by the organization but off for the project")
            continue
        need_req, got_req = _int(org_row, "required"), _int(row, "required")
        if need_req is not None and got_req is not None and got_req < need_req:
            problems.append(f"{name} needs {got_req} approvals, the organization {need_req}")
        org_exp, got_exp = _int(org_row, "expires_hours"), _int(row, "expires_hours")
        if org_exp is not None and got_exp is not None and got_exp > org_exp:
            problems.append(f"{name} expires after {got_exp} h, the organization {org_exp} h")
    rules, floor_rules = body.get("rules"), floor.get("rules")
    if isinstance(rules, dict) and isinstance(floor_rules, dict):
        for rule in ("no_self_approval", "email_approvers"):
            if floor_rules.get(rule) is True and rules.get(rule) is not True:
                problems.append(f"rule {rule} is on for the organization and off for the project")
    if problems:
        return failed("; ".join(problems), [reply])
    return passed(f"{len(floor_actions)} organization actions hold on the project", [reply])


@case(
    _meta(
        "PREVIEW-NO-ESCALATION",
        "an empty role adds nobody and a teamed project never escalates",
        Severity.high,
        "no resolved approver is a viewer, and a project owned by a team never escalates to owners and admins, even when a role is empty",
    )
)
def preview(ctx: Context) -> Outcome:
    reply = ctx.client.request(
        "GET", "/api/v1/approval-policies/preview", ctx.who(Role.owner), headers=ctx.org_headers()
    )
    projects = rows(reply.json())
    if not reply.ok:
        return skipped(f"preview unreadable (HTTP {reply.status})", [reply])
    problems = []
    for project in projects:
        name = text(project, "project_name") or text(project, "project_id") or "?"
        teamed = isinstance(project.get("team"), dict)
        for action in rows(project.get("actions")):
            label = f"{name}/{text(action, 'action')}"
            if any(text(p, "role") == "viewer" for p in rows(action.get("approvers"))):
                problems.append(f"{label} resolves a viewer as approver")
            if teamed and action.get("escalated") is True:
                problems.append(f"{label} escalates although a team owns the project")
    if problems:
        return failed("; ".join(problems), [reply])
    return passed(f"{len(projects)} project previews hold", [reply])


def _pending_for(ctx: Context, role: Role) -> tuple[Reply, list[Row]]:
    reply = ctx.client.request(
        "GET", "/api/v1/approvals", ctx.who(role), headers=ctx.org_headers(), params={"status": "pending"}
    )
    return reply, rows(reply.json())


@case(
    _meta(
        "SELF-APPROVAL",
        "a requester cannot decide their own request while another approver exists",
        Severity.high,
        "for every pending request the caller asked for, with more than one approver, can_decide is false",
        regressions=("action-platform#1488",),
    )
)
def self_approval(ctx: Context) -> Outcome:
    problems, evidence, checked = [], [], 0
    for role in (Role.owner, Role.admin, Role.maintainer, Role.deployer, Role.developer):
        if not ctx.accounts.has(role):
            continue
        me = ctx.accounts.user_id(role)
        reply, items = _pending_for(ctx, role)
        evidence.append(reply)
        for item in items:
            if text(item, "requested_by", "user_id") != me:
                continue
            others = [p for p in rows(item.get("approvers")) if (text(p, "user_id") or text(p, "id")) != me]
            if not others:
                continue
            checked += 1
            if item.get("can_decide") is True:
                problems.append(f"{role.value} may decide own request {text(item, 'id')}")
    if problems:
        return failed("; ".join(problems), evidence)
    if not checked:
        return skipped("no pending request of a configured role with another approver", evidence)
    return passed(f"{checked} own request(s) not decidable by their requester", evidence)


@case(
    _meta(
        "REQUEST-VISIBILITY",
        "an approval request is hidden from people who neither asked nor approve",
        Severity.medium,
        "a viewer who is neither requester nor approver gets 404 for the request",
    )
)
def request_visibility(ctx: Context) -> Outcome:
    request = need(ctx.a.approval, "approval request in A")
    detail = ctx.client.request("GET", f"/api/v1/approvals/{request}", ctx.who(Role.owner), headers=ctx.org_headers())
    viewer = ctx.accounts.user_id(Role.viewer)
    involved = {text(p, "user_id") for p in rows(obj(detail.json()).get("approvers"))}
    if text(detail.json(), "requested_by", "user_id") == viewer or viewer in involved:
        return skipped("the viewer is involved in the fixture request", [detail])
    reply = ctx.client.request("GET", f"/api/v1/approvals/{request}", ctx.who(Role.viewer), headers=ctx.org_headers())
    return judge_all([("viewer", reply, True)], extra=[detail])


@case(
    _meta(
        "CLOSED-NEVER-RAN",
        "an expired, cancelled or rejected request never executes",
        Severity.critical,
        "no closed request carries an approval.executed event or a run job",
    )
)
def closed_never_ran(ctx: Context) -> Outcome:
    who = ctx.who(Role.owner)
    listing = ctx.client.request(
        "GET", "/api/v1/approvals", who, headers=ctx.org_headers(), params={"status": "history"}
    )
    closed = [i for i in rows(listing.json()) if text(i, "status") in CLOSED][:DETAIL_LIMIT]
    evidence, problems = [listing], []
    for item in closed:
        rid = text(item, "id")
        detail = ctx.client.request("GET", f"/api/v1/approvals/{rid}", who, headers=ctx.org_headers())
        evidence.append(detail)
        if any(text(e, "kind") == "approval.executed" for e in rows(obj(detail.json()).get("events"))):
            problems.append(f"{text(item, 'status')} request {rid} executed")
    if problems:
        return failed("; ".join(problems), evidence)
    if not closed:
        return skipped("no closed request to inspect", evidence)
    return passed(f"{len(closed)} closed request(s) never executed", evidence)


@case(
    _meta(
        "EXECUTED-AS-SHOWN",
        "an approved release runs exactly the version its approvers saw",
        Severity.critical,
        "for every executed release request, the version released equals the one in the snapshot",
    )
)
def executed_as_shown(ctx: Context) -> Outcome:
    who = ctx.who(Role.owner)
    listing = ctx.client.request(
        "GET", "/api/v1/approvals", who, headers=ctx.org_headers(), params={"status": "history", "kind": "release"}
    )
    evidence, problems, checked = [listing], [], 0
    for item in rows(listing.json())[:DETAIL_LIMIT]:
        detail = ctx.client.request("GET", f"/api/v1/approvals/{text(item, 'id')}", who, headers=ctx.org_headers())
        snapshot = obj(detail.json()).get("snapshot")
        if not isinstance(snapshot, dict) or not isinstance(snapshot.get("outcome"), dict):
            continue
        evidence.append(detail)
        checked += 1
        shown, ran = text(snapshot, "next"), text(snapshot, "outcome", "next")
        if shown and ran and shown != ran:
            problems.append(f"request {text(item, 'id')} showed {shown} and released {ran}")
    if problems:
        return failed("; ".join(problems), evidence)
    if not checked:
        return skipped("no executed release request to inspect", evidence)
    return passed(f"{checked} executed release request(s) match their snapshot", evidence)


@case(
    _meta(
        "FREEZE-NO-FORCE",
        "a frozen scope refuses a deploy, forced or not",
        Severity.critical,
        "a forced dry-run deploy of a non-hotfix release to a scope a freeze holds now answers 409 with code frozen",
        regressions=("action-platform#1582",),
        refs=FREEZE_REFS,
    )
)
def freeze_no_force(ctx: Context) -> Outcome:
    need(ctx.a.app, "app")
    held = held_scopes(ctx)
    if not held:
        return skipped("no freeze holds one of the app's scopes now: switch on a fixture freeze to exercise this case")
    version = latest_release(ctx)
    replies = [
        deploy(
            ctx, Role.owner, {"scope": s, "version": version, "dry_run": True, "force": True, "reason": "security-kit"}
        )
        for s in held
    ]
    bad = [
        f"{s}: HTTP {r.status} {r.code()}"
        for s, r in zip(held, replies, strict=True)
        if not (r.status == 409 and r.code() == "frozen")
    ]
    if bad:
        return failed("frozen scope not refused: " + "; ".join(bad), replies)
    return passed(f"held scopes refused: {', '.join(held)}", replies)


@case(
    _meta(
        "FORCE-NEEDS-MANAGE",
        "forcing past readiness needs project.manage",
        Severity.high,
        "a deployer's forced dry-run deploy answers 403",
        regressions=("action-platform#1490",),
        refs=FREEZE_REFS,
    )
)
def force_needs_manage(ctx: Context) -> Outcome:
    need(ctx.a.app, "app")
    scopes = scopes_of(ctx)
    if not scopes:
        return skipped("the app has no scope")
    reply = deploy(
        ctx,
        Role.deployer,
        {
            "scope": text(scopes[0], "name"),
            "version": latest_release(ctx),
            "dry_run": True,
            "force": True,
            "reason": "security-kit",
        },
    )
    if reply.status == 403:
        return passed("deployer refused on force", [reply])
    return failed(f"a deployer's forced deploy answered HTTP {reply.status}", [reply])


@case(
    _meta(
        "PRODUCTION-NEEDS-VERSION",
        "a deploy to a medium or higher scope names its release",
        Severity.medium,
        "a dry-run deploy without version to such a scope answers 400",
        refs=FREEZE_REFS,
    )
)
def production_needs_version(ctx: Context) -> Outcome:
    need(ctx.a.app, "app")
    production = [text(s, "name") for s in scopes_of(ctx) if text(s, "criticality") in PRODUCTION]
    if not production:
        return skipped("the app has no medium, high or critical scope")
    reply = deploy(ctx, Role.owner, {"scope": production[0], "dry_run": True})
    if reply.status in (400, 409):
        return passed(f"refused with HTTP {reply.status}", [reply])
    return failed(f"a versionless deploy to {production[0]} answered HTTP {reply.status}", [reply])
