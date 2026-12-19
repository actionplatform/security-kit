"""The web hides what the API refuses: it reads the rule table and each caller's grants from the API, so those must match what the API enforces."""

from __future__ import annotations

from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity
from security_kit.projects.action_platform.fixtures.context import Context, case
from security_kit.projects.action_platform.fixtures.data import rows, text
from security_kit.projects.action_platform.fixtures.model import (
    ORG_A_ROLES,
    ROLE_PERMISSIONS,
    SCOPE_UNLOCKS,
    Perm,
    Role,
    Scope,
    grantable_scopes,
)
from security_kit.projects.action_platform.fixtures.probe import failed, passed, skipped

REFS = ("WSTG-ATHZ-02", "OWASP CS: Authorization", "docs/concept_access_control.md#permissions")
ORG_PERMS = frozenset({Perm.org_manage})
TEAM_ROLES = (Role.maintainer, Role.deployer, Role.developer, Role.viewer)


def _meta(suffix: str, title: str, severity: Severity, secure_when: str) -> CaseMeta:
    return CaseMeta(
        id=f"WEBAPI-{suffix}",
        title=title,
        category=Category.web_api,
        severity=severity,
        sec=SecClass.authz,
        secure_when=secure_when,
        references=REFS,
    )


def _perms(values: object) -> set[str]:
    return {str(v) for v in values} if isinstance(values, list) else set()


@case(
    _meta(
        "RULE-TABLE",
        "the rule table the web reads matches the documented model",
        Severity.medium,
        "GET /api/v1/access gives each team role and each token scope exactly the documented permissions",
    )
)
def rule_table(ctx: Context) -> Outcome:
    reply = ctx.client.request(
        "GET", "/api/v1/access", ctx.who(Role.viewer if ctx.accounts.has(Role.viewer) else Role.owner)
    )
    body = reply.json()
    if not isinstance(body, dict):
        return skipped(f"rule table unreadable (HTTP {reply.status})", [reply])
    problems = []
    team = {text(r, "id"): _perms(r.get("permissions")) for r in rows(body.get("team_roles"))}
    for role in TEAM_ROLES:
        want = {p.value for p in ROLE_PERMISSIONS[role]}
        got = team.get(role.value)
        if got is None:
            problems.append(f"team role {role.value} missing")
        elif got != want:
            problems.append(f"{role.value}: extra {sorted(got - want)} missing {sorted(want - got)}")
    scopes = {text(r, "id"): _perms(r.get("permissions")) for r in rows(body.get("scopes"))}
    for scope in Scope:
        want = {p.value for p in SCOPE_UNLOCKS[scope] - {Perm.owner}}
        got = scopes.get(scope.value)
        if got is not None and got != want:
            problems.append(f"scope {scope.value}: extra {sorted(got - want)} missing {sorted(want - got)}")
    if problems:
        return failed("; ".join(problems), [reply])
    return passed("team roles and scopes match the model", [reply])


@case(
    _meta(
        "CALLER-GRANTS",
        "each caller's grants match what the API enforces for them",
        Severity.medium,
        "GET /api/v1/organizations gives org.manage only to owners and admins, and offers no scope beyond the role's",
    )
)
def caller_grants(ctx: Context) -> Outcome:
    evidence, problems, seen = [], [], 0
    for role in ORG_A_ROLES:
        if not ctx.accounts.has(role):
            continue
        reply = ctx.client.request("GET", "/api/v1/organizations", ctx.who(role))
        evidence.append(reply)
        row = next((r for r in rows(reply.json()) if text(r, "id") == ctx.a.organization), None)
        if row is None:
            continue
        seen += 1
        grants = row.get("permissions")
        manage = isinstance(grants, dict) and grants.get(Perm.org_manage.value) is True
        if manage != (Perm.org_manage in ROLE_PERMISSIONS[role]):
            problems.append(f"{role.value} org.manage={manage}")
        offered = _perms(row.get("grantable_scopes"))
        allowed = {s.value for s in grantable_scopes(role)}
        if offered - allowed:
            problems.append(f"{role.value} offered {sorted(offered - allowed)}")
    if problems:
        return failed("; ".join(problems), evidence)
    if not seen:
        return skipped("organization A not listed for any configured role", evidence)
    return passed(f"{seen} role(s) consistent", evidence)
