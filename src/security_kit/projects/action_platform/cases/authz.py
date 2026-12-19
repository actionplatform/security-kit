"""Every role of organization A against every mutating route, with bodies that change nothing for a caller who is allowed."""

from __future__ import annotations

import secrets
from collections.abc import Callable

from pydantic import JsonValue

from security_kit.core.http import Reply
from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity, SideEffects
from security_kit.projects.action_platform.fixtures.context import Context, registry
from security_kit.projects.action_platform.fixtures.data import rows, text
from security_kit.projects.action_platform.fixtures.model import Perm, Role
from security_kit.projects.action_platform.fixtures.probe import RouteProbe, absent, check_callers, role_callers

REFS = ("WSTG-ATHZ-02", "WSTG-ATHZ-03", "OWASP API5:2023 BFLA", "OWASP CS: Authorization")
APP = "/api/v1/projects/{project}/apps/{app}"
NEVER = "2099-01-02T00:00:00"
BEFORE = "2099-01-01T00:00:00"


def echo(path: str) -> Callable[[Context], JsonValue]:
    """The current value, read as the owner: writing it back changes nothing."""

    def body(ctx: Context) -> JsonValue:
        return ctx.client.request("GET", path, ctx.who(Role.owner), headers=ctx.org_headers()).json()

    return body


def org_name(ctx: Context) -> JsonValue:
    for row in rows(ctx.client.request("GET", "/api/v1/organizations", ctx.who(Role.owner)).json()):
        if text(row, "id") == ctx.a.organization:
            return {"name": text(row, "name")}
    return {"name": None}


def delete_created(path: str) -> Callable[[Context, Reply], None]:
    def cleanup(ctx: Context, reply: Reply) -> None:
        created = text(reply.json(), "id")
        if created:
            ctx.client.request("DELETE", path.format(id=created), ctx.who(Role.owner), headers=ctx.org_headers())

    return cleanup


def invite_body(ctx: Context) -> JsonValue:
    chosen = ctx.settings.invite_email if ctx.settings.org_writes else None
    email = chosen or f"seckit-probe+{secrets.token_hex(4)}@example.invalid"
    return {"email": email, "role": "member", "teams": []}


def team_body(ctx: Context) -> JsonValue:
    return {"name": f"seckit-probe-{secrets.token_hex(4)}"}


def freeze_body(project: bool) -> Callable[[Context], JsonValue]:
    def body(ctx: Context) -> JsonValue:
        return {
            "name": "seckit-probe",
            "starts_at": NEVER,
            "ends_at": BEFORE,
            "criticalities": ["test"],
            "project_id": ctx.a.project if project else None,
            "enabled": False,
        }

    return body


def scope_cleanup(ctx: Context, reply: Reply) -> None:
    name = text(reply.json(), "name") or "seckit-probe"
    ctx.client.request(
        "DELETE", f"/api/v1/projects/{ctx.a.project}/apps/{ctx.a.app}/scopes/{name}", ctx.who(Role.owner)
    )


Entry = tuple[str, str, Severity, RouteProbe, SideEffects]

ENTRIES: tuple[Entry, ...] = (
    (
        "DEPLOY",
        "deploy needs app.release",
        Severity.high,
        RouteProbe("POST", APP + "/deploy", Perm.app_release, lambda c: {"scope": absent("scope"), "dry_run": True}),
        SideEffects.none,
    ),
    (
        "RELEASE",
        "release needs app.release",
        Severity.high,
        RouteProbe("POST", APP + "/release", Perm.app_release, {"dry_run": True, "level": "seckit-not-a-level"}),
        SideEffects.none,
    ),
    (
        "MERGE",
        "merge needs app.release",
        Severity.high,
        RouteProbe("POST", APP + "/merge", Perm.app_release, {"number": "seckit-not-a-number", "dry_run": True}),
        SideEffects.none,
    ),
    (
        "COMMIT",
        "commit needs app.configure",
        Severity.medium,
        RouteProbe("POST", APP + "/commit", Perm.app_configure, {"push": "seckit-not-a-bool"}),
        SideEffects.none,
    ),
    (
        "COMMIT-DIRECT",
        "a direct commit onto a protected branch needs app.release",
        Severity.high,
        RouteProbe(
            "POST",
            APP + "/commit",
            Perm.app_release,
            {"direct": True, "push": "seckit-not-a-bool"},
            regressions=("action-platform#1580",),
        ),
        SideEffects.none,
    ),
    (
        "PUSH",
        "push needs app.flow",
        Severity.medium,
        RouteProbe("POST", APP + "/push", Perm.app_flow, {"branch": "seckit/absent"}),
        SideEffects.none,
    ),
    (
        "BRANCH",
        "starting a branch needs app.flow",
        Severity.medium,
        RouteProbe("POST", APP + "/branches", Perm.app_flow, {}),
        SideEffects.none,
    ),
    (
        "CHECKOUT",
        "checkout needs app.flow",
        Severity.medium,
        RouteProbe("POST", APP + "/checkout", Perm.app_flow, {}),
        SideEffects.none,
    ),
    (
        "PULL-REQUEST",
        "opening a pull request needs app.flow",
        Severity.medium,
        RouteProbe("POST", APP + "/pull-request", Perm.app_flow, {"draft": "seckit-not-a-bool"}),
        SideEffects.none,
    ),
    (
        "ISSUE",
        "opening an issue needs app.flow",
        Severity.low,
        RouteProbe("POST", APP + "/issues", Perm.app_flow, {}),
        SideEffects.none,
    ),
    (
        "MANIFEST",
        "editing platform.toml needs app.configure",
        Severity.medium,
        RouteProbe("PUT", APP + "/manifest", Perm.app_configure, {}),
        SideEffects.none,
    ),
    (
        "CLOUD",
        "setting the cloud needs app.configure",
        Severity.medium,
        RouteProbe("PUT", APP + "/cloud", Perm.app_configure, {}),
        SideEffects.none,
    ),
    (
        "SERVICES",
        "adding a service needs app.configure",
        Severity.medium,
        RouteProbe("POST", APP + "/services", Perm.app_configure, {}),
        SideEffects.none,
    ),
    (
        "RUNTIME",
        "changing the runtime needs app.configure",
        Severity.medium,
        RouteProbe("POST", APP + "/runtime", Perm.app_configure, lambda c: {"runtime": absent("runtime")}),
        SideEffects.none,
    ),
    (
        "SYNC",
        "syncing an app needs app.sync",
        Severity.low,
        RouteProbe("POST", APP + "/sync", Perm.app_sync, None, positive=False),
        SideEffects.on_failure,
    ),
    (
        "IMPORTS",
        "importing an app's history needs app.sync",
        Severity.low,
        RouteProbe("POST", APP + "/imports", Perm.app_sync, None, positive=False),
        SideEffects.on_failure,
    ),
    (
        "HOST",
        "changing an app's code host needs project.manage",
        Severity.high,
        RouteProbe(
            "PUT",
            APP + "/host",
            Perm.project_manage,
            lambda c: {"source_host_id": absent("host")},
            regressions=("action-platform#1600",),
        ),
        SideEffects.none,
    ),
    (
        "CI-LINK",
        "pointing an app at a CI job needs app.release",
        Severity.high,
        RouteProbe(
            "PUT",
            APP + "/ci",
            Perm.app_release,
            lambda c: {"ci_host_id": absent("ci"), "job": "seckit-absent"},
            positive=False,
            regressions=("action-platform#1489",),
        ),
        SideEffects.on_failure,
    ),
    (
        "CI-RUN",
        "starting a CI run needs app.flow",
        Severity.medium,
        RouteProbe("POST", APP + "/ci/run", Perm.app_flow, {"ref": "refs/heads/seckit-absent"}, positive=False),
        SideEffects.on_failure,
    ),
    (
        "SCOPE-CREATE",
        "creating a scope needs project.manage",
        Severity.high,
        RouteProbe(
            "POST",
            APP + "/scopes",
            Perm.project_manage,
            {"name": "seckit-probe", "criticality": "test"},
            positive=False,
            cleanup=scope_cleanup,
        ),
        SideEffects.on_failure,
    ),
    (
        "SCOPE-DELETE",
        "deleting a scope needs project.manage",
        Severity.high,
        RouteProbe("DELETE", APP + "/scopes/{absent}", Perm.project_manage),
        SideEffects.none,
    ),
    (
        "TARGET-DELETE",
        "removing a deploy target needs app.configure",
        Severity.medium,
        RouteProbe("DELETE", APP + "/deploy-targets/{absent}", Perm.app_configure),
        SideEffects.none,
    ),
    (
        "READINESS",
        "re-checking readiness needs app.release",
        Severity.low,
        RouteProbe(
            "POST", APP + "/releases/{absent}/readiness", Perm.app_release, {}, regressions=("action-platform#1493",)
        ),
        SideEffects.none,
    ),
    (
        "PROMOTE",
        "promoting a deployment needs app.release",
        Severity.high,
        RouteProbe("POST", APP + "/deployments/{absent}/promote", Perm.app_release),
        SideEffects.none,
    ),
    (
        "ABORT",
        "aborting a deployment needs app.release",
        Severity.medium,
        RouteProbe("POST", APP + "/deployments/{absent}/abort", Perm.app_release),
        SideEffects.none,
    ),
    (
        "RECORD-DEPLOYMENT",
        "recording a deployment needs app.release",
        Severity.medium,
        RouteProbe(
            "POST",
            APP + "/deployments",
            Perm.app_release,
            lambda c: {"target": absent("target"), "version": "0.0.0"},
            positive=False,
        ),
        SideEffects.on_failure,
    ),
    (
        "CHANGE-RUN-MERGE",
        "merging a change run needs app.release",
        Severity.high,
        RouteProbe("POST", APP + "/change-runs/{absent}/merge", Perm.app_release, {"dry_run": True}),
        SideEffects.none,
    ),
    (
        "SYNC-DEVELOP",
        "back-merging develop needs app.release",
        Severity.medium,
        RouteProbe("POST", APP + "/sync-develop", Perm.app_release, {"dry_run": True}),
        SideEffects.none,
    ),
    (
        "ADD-APP",
        "adding an app to a project needs project.manage",
        Severity.high,
        RouteProbe(
            "POST", "/api/v1/projects/{project}/apps", Perm.project_manage, {"url": "seckit-not-a-url"}, org_header=True
        ),
        SideEffects.none,
    ),
    (
        "PROJECT-TEAM",
        "giving a project to another team needs project.manage",
        Severity.high,
        RouteProbe(
            "PUT",
            "/api/v1/projects/{project}/team",
            Perm.project_manage,
            lambda c: {"team_id": absent("team")},
            org_header=True,
        ),
        SideEffects.none,
    ),
    (
        "PROJECT-INSTALL",
        "installing the platform files needs project.manage",
        Severity.medium,
        RouteProbe(
            "POST", "/api/v1/projects/{project}/install", Perm.project_manage, {"dry_run": True}, org_header=True
        ),
        SideEffects.none,
    ),
    (
        "RISK-ACCEPT",
        "accepting a vulnerability risk needs project.manage",
        Severity.medium,
        RouteProbe(
            "POST",
            "/api/v1/projects/{project}/security/risks",
            Perm.project_manage,
            lambda c: {"vuln_id": absent("vuln"), "reason": "security-kit probe"},
            positive=False,
            org_header=True,
        ),
        SideEffects.on_failure,
    ),
    (
        "SECURITY-SCAN",
        "starting a security scan needs app.sync",
        Severity.low,
        RouteProbe(
            "POST", "/api/v1/projects/{project}/security/scan", Perm.app_sync, None, positive=False, org_header=True
        ),
        SideEffects.on_failure,
    ),
    (
        "PROJECT-POLICY",
        "saving a project's approval policy needs project.manage",
        Severity.high,
        RouteProbe(
            "PUT",
            "/api/v1/approval-policies?project={project}",
            Perm.project_manage,
            {"actions": [{"action": "seckit-absent"}]},
            org_header=True,
        ),
        SideEffects.none,
    ),
    (
        "PROJECT-FREEZE",
        "creating a project freeze needs project.manage",
        Severity.high,
        RouteProbe("POST", "/api/v1/freezes", Perm.project_manage, freeze_body(True), org_header=True),
        SideEffects.none,
    ),
    (
        "IDENTITY-TOKEN",
        "minting a cloud identity token needs app.release",
        Severity.high,
        RouteProbe(
            "POST",
            "/api/v1/identity/token",
            Perm.app_release,
            lambda c: {"audience": "security-kit", "project_id": c.a.project},
            positive=False,
            org_header=True,
        ),
        SideEffects.none,
    ),
    (
        "INVITE",
        "inviting needs org.manage",
        Severity.high,
        RouteProbe("POST", "/api/v1/invitations", Perm.org_manage, invite_body, org_header=True),
        SideEffects.none,
    ),
    (
        "INVITATION-CANCEL",
        "cancelling an invitation needs org.manage",
        Severity.medium,
        RouteProbe("DELETE", "/api/v1/invitations/{absent}", Perm.org_manage, org_header=True),
        SideEffects.none,
    ),
    (
        "INVITATION-RESEND",
        "resending an invitation needs org.manage",
        Severity.medium,
        RouteProbe("POST", "/api/v1/invitations/{absent}/resend", Perm.org_manage, org_header=True),
        SideEffects.none,
    ),
    (
        "MEMBER-ROLE",
        "changing an organization role needs org.manage",
        Severity.high,
        RouteProbe("PATCH", "/api/v1/members/{absent}", Perm.org_manage, {"role": "admin"}, org_header=True),
        SideEffects.none,
    ),
    (
        "MEMBER-REMOVE",
        "removing a member needs org.manage",
        Severity.high,
        RouteProbe("DELETE", "/api/v1/members/{absent}", Perm.org_manage, org_header=True),
        SideEffects.none,
    ),
    (
        "TEAM-CREATE",
        "creating a team needs org.manage",
        Severity.medium,
        RouteProbe(
            "POST",
            "/api/v1/teams",
            Perm.org_manage,
            team_body,
            positive=False,
            org_header=True,
            cleanup=delete_created("/api/v1/teams/{id}"),
        ),
        SideEffects.on_failure,
    ),
    (
        "TEAM-RENAME",
        "renaming a team needs org.manage",
        Severity.medium,
        RouteProbe("PUT", "/api/v1/teams/{absent}", Perm.org_manage, {"name": "seckit"}, org_header=True),
        SideEffects.none,
    ),
    (
        "TEAM-DELETE",
        "deleting a team needs org.manage",
        Severity.high,
        RouteProbe("DELETE", "/api/v1/teams/{absent}", Perm.org_manage, org_header=True),
        SideEffects.none,
    ),
    (
        "TEAM-MEMBER-ADD",
        "adding a team member needs team.manage",
        Severity.high,
        RouteProbe(
            "POST",
            "/api/v1/teams/{team}/members",
            Perm.team_manage,
            lambda c: {"user_id": absent("user"), "role": "viewer"},
            org_header=True,
        ),
        SideEffects.none,
    ),
    (
        "TEAM-MEMBER-ROLE",
        "changing a team role needs team.manage",
        Severity.high,
        RouteProbe(
            "PUT", "/api/v1/teams/{team}/members/{absent}", Perm.team_manage, {"role": "maintainer"}, org_header=True
        ),
        SideEffects.none,
    ),
    (
        "TEAM-MEMBER-REMOVE",
        "removing a team member needs team.manage",
        Severity.high,
        RouteProbe("DELETE", "/api/v1/teams/{team}/members/{absent}", Perm.team_manage, org_header=True),
        SideEffects.none,
    ),
    (
        "ORG-RENAME",
        "renaming the organization needs org.manage",
        Severity.medium,
        RouteProbe("PATCH", "/api/v1/organization", Perm.org_manage, org_name, positive=False, org_header=True),
        SideEffects.on_failure,
    ),
    (
        "TIMEZONE",
        "the organization's time zone needs org.manage",
        Severity.medium,
        RouteProbe(
            "PUT",
            "/api/v1/settings/timezone",
            Perm.org_manage,
            echo("/api/v1/settings/timezone"),
            positive=False,
            org_header=True,
        ),
        SideEffects.on_failure,
    ),
    (
        "GIT-AUTHOR",
        "the commit identity needs org.manage",
        Severity.medium,
        RouteProbe(
            "PUT",
            "/api/v1/settings/git-author",
            Perm.org_manage,
            echo("/api/v1/settings/git-author"),
            positive=False,
            org_header=True,
        ),
        SideEffects.on_failure,
    ),
    (
        "DEFAULT-PROTECTION",
        "the default branch protection needs org.manage",
        Severity.high,
        RouteProbe(
            "PUT",
            "/api/v1/settings/protection",
            Perm.org_manage,
            echo("/api/v1/settings/protection"),
            positive=False,
            org_header=True,
        ),
        SideEffects.on_failure,
    ),
    (
        "BACK-MERGE",
        "the back-merge mode needs org.manage",
        Severity.low,
        RouteProbe(
            "PUT",
            "/api/v1/settings/back-merge",
            Perm.org_manage,
            echo("/api/v1/settings/back-merge"),
            positive=False,
            org_header=True,
        ),
        SideEffects.on_failure,
    ),
    (
        "CHANGE-FLOW",
        "the change flow mode needs org.manage",
        Severity.medium,
        RouteProbe(
            "PUT",
            "/api/v1/settings/change-flow",
            Perm.org_manage,
            echo("/api/v1/settings/change-flow"),
            positive=False,
            org_header=True,
        ),
        SideEffects.on_failure,
    ),
    (
        "ORG-POLICY",
        "saving the organization's approval policy needs org.manage",
        Severity.high,
        RouteProbe(
            "PUT",
            "/api/v1/approval-policies",
            Perm.org_manage,
            {"actions": [{"action": "seckit-absent"}]},
            org_header=True,
        ),
        SideEffects.none,
    ),
    (
        "ORG-FREEZE",
        "creating an organization freeze needs org.manage",
        Severity.high,
        RouteProbe("POST", "/api/v1/freezes", Perm.org_manage, freeze_body(False), org_header=True),
        SideEffects.none,
    ),
    (
        "FREEZE-DELETE",
        "deleting a freeze needs org.manage",
        Severity.high,
        RouteProbe("DELETE", "/api/v1/freezes/{absent}", Perm.org_manage, org_header=True),
        SideEffects.none,
    ),
    (
        "OAUTH-APP",
        "changing an OAuth app needs org.manage",
        Severity.high,
        RouteProbe(
            "PUT",
            "/api/v1/oauth/apps/{absent}",
            Perm.org_manage,
            {"client_id": "seckit", "client_secret": "seckit-probe"},
            org_header=True,
            regressions=("action-platform#1594",),
        ),
        SideEffects.none,
    ),
    (
        "OAUTH-APP-DELETE",
        "deleting an OAuth app needs org.manage",
        Severity.high,
        RouteProbe("DELETE", "/api/v1/oauth/apps/{absent}", Perm.org_manage, org_header=True),
        SideEffects.none,
    ),
    (
        "OAUTH-READ",
        "reading the OAuth apps needs org.manage",
        Severity.medium,
        RouteProbe(
            "GET", "/api/v1/oauth/apps", Perm.org_manage, org_header=True, regressions=("action-platform#1613",)
        ),
        SideEffects.none,
    ),
    (
        "HOST-ADD",
        "connecting a code host needs org.manage",
        Severity.high,
        RouteProbe(
            "POST",
            "/api/v1/hosts",
            Perm.org_manage,
            lambda c: {"kind": absent("kind"), "token": "seckit-probe"},
            org_header=True,
        ),
        SideEffects.none,
    ),
    (
        "HOST-DELETE",
        "removing a code host needs org.manage",
        Severity.high,
        RouteProbe("DELETE", "/api/v1/hosts/{absent}", Perm.org_manage, org_header=True),
        SideEffects.none,
    ),
    (
        "HOST-TOKEN",
        "replacing a code host token needs org.manage",
        Severity.high,
        RouteProbe("PUT", "/api/v1/hosts/{absent}/token", Perm.org_manage, {"token": "seckit-probe"}, org_header=True),
        SideEffects.none,
    ),
    (
        "HOST-ACCESS",
        "probing a code host's access needs org.manage",
        Severity.medium,
        RouteProbe(
            "GET",
            "/api/v1/hosts/{absent}/access",
            Perm.org_manage,
            org_header=True,
            regressions=("action-platform#1497",),
        ),
        SideEffects.none,
    ),
    (
        "CI-HOST-ADD",
        "connecting a CI server needs org.manage",
        Severity.high,
        RouteProbe(
            "POST",
            "/api/v1/ci-hosts",
            Perm.org_manage,
            lambda c: {
                "kind": absent("kind"),
                "name": "seckit-probe",
                "base_url": "https://seckit.invalid",
                "token": "seckit-probe",
            },
            positive=False,
            org_header=True,
            cleanup=delete_created("/api/v1/ci-hosts/{id}"),
        ),
        SideEffects.on_failure,
    ),
    (
        "CI-HOST-TEST",
        "testing a CI server's credential needs org.manage",
        Severity.medium,
        RouteProbe(
            "POST",
            "/api/v1/ci-hosts/{absent}/test",
            Perm.org_manage,
            org_header=True,
            regressions=("action-platform#1497",),
        ),
        SideEffects.none,
    ),
    (
        "PLUGIN-OPTIONS",
        "changing plugin options needs org.manage",
        Severity.high,
        RouteProbe("PUT", "/api/v1/plugins/{absent}/options", Perm.org_manage, {"options": {}}, org_header=True),
        SideEffects.none,
    ),
    (
        "TEMPLATE-SOURCE-DELETE",
        "removing a template source needs org.manage",
        Severity.medium,
        RouteProbe("DELETE", "/api/v1/template-sources/{absent}", Perm.org_manage, org_header=True),
        SideEffects.none,
    ),
    (
        "CONNECTION-DELETE",
        "removing a service connection needs org.manage",
        Severity.high,
        RouteProbe("DELETE", "/api/v1/connections/{absent}", Perm.org_manage, org_header=True),
        SideEffects.none,
    ),
    (
        "IMPORT",
        "importing an organization needs org.manage",
        Severity.medium,
        RouteProbe(
            "POST",
            "/api/v1/import",
            Perm.org_manage,
            lambda c: {"host_id": absent("host"), "organization": "seckit"},
            org_header=True,
        ),
        SideEffects.none,
    ),
    (
        "ACCESS-GRANT",
        "granting service access needs org.manage",
        Severity.high,
        RouteProbe(
            "POST",
            "/api/v1/access/people/{absent}/grants",
            Perm.org_manage,
            {"service": "github", "resource": "seckit-absent", "level": "read"},
            org_header=True,
        ),
        SideEffects.none,
    ),
    (
        "AUDIT-READ",
        "reading the audit trail needs org.manage",
        Severity.medium,
        RouteProbe("GET", "/api/v1/audit-events", Perm.org_manage, org_header=True),
        SideEffects.none,
    ),
    (
        "TEST-EMAIL",
        "the instance test e-mail is the owner's alone",
        Severity.low,
        RouteProbe("POST", "/api/v1/instance/test-email", Perm.owner, None, positive=False, org_header=True),
        SideEffects.on_failure,
    ),
)


def _runner(probe: RouteProbe, title: str) -> Callable[[Context], Outcome]:
    def run(ctx: Context) -> Outcome:
        tally = check_callers(ctx, probe, role_callers(ctx, probe), ctx.a)
        return tally.result(title, probe.positive)

    run.__module__ = __name__
    return run


def _meta(suffix: str, title: str, severity: Severity, probe: RouteProbe, effects: SideEffects) -> CaseMeta:
    return CaseMeta(
        id=f"AUTHZ-{suffix}",
        title=f"{probe.method} {probe.path.replace(APP, '…/apps/{app}')}: {title}",
        category=Category.authz,
        severity=severity,
        sec=SecClass.authz,
        secure_when=f"every role without {probe.permission.value} gets 401, 403 or 404 and nothing changes; "
        + ("a role holding it gets past authorization" if probe.positive else "roles holding it are not sent"),
        references=REFS,
        regressions=probe.regressions,
        side_effects=effects,
    )


CASES = tuple((_meta(*entry), entry[3]) for entry in ENTRIES)

for _meta_, _probe in CASES:
    registry.add(_meta_, _runner(_probe, _meta_.title), __name__)
