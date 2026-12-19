"""Organization A's owner, with full power in A, reaches nothing of organization B by id. Only reads cross the tenant line, and B's ids are pinned, never discovered."""

from __future__ import annotations

import contextlib
from datetime import UTC, datetime

from security_kit.core.http import Identity, Reply
from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity
from security_kit.projects.action_platform.fixtures.accounts import Limited, Unavailable
from security_kit.projects.action_platform.fixtures.context import Context, case
from security_kit.projects.action_platform.fixtures.data import rows, text
from security_kit.projects.action_platform.fixtures.model import Role
from security_kit.projects.action_platform.fixtures.probe import failed, judge_all, need, passed

REFS = (
    "WSTG-ATHZ-04",
    "OWASP API1:2023 BOLA",
    "OWASP CS: Insecure Direct Object Reference Prevention",
    "docs/concept_access_control.md",
)


def _callers(ctx: Context) -> list[Identity]:
    found = [ctx.who(Role.owner)]
    with contextlib.suppress(Unavailable):
        found.append(ctx.limited(Limited.owner_admin))
    return found


def _read(ctx: Context, path: str, params: dict[str, str] | None = None) -> list[tuple[str, Reply, bool]]:
    return [
        (
            f"{who.label} GET {path}",
            ctx.client.request("GET", path, who, headers=ctx.org_headers(), params=params, cross_tenant=True),
            True,
        )
        for who in _callers(ctx)
    ]


def _meta(
    suffix: str,
    title: str,
    severity: Severity,
    secure_when: str,
    regressions: tuple[str, ...] = (),
    sec: SecClass = SecClass.authz,
) -> CaseMeta:
    return CaseMeta(
        id=f"TENANT-{suffix}",
        title=title,
        category=Category.tenancy,
        severity=severity,
        sec=sec,
        secure_when=secure_when,
        references=REFS,
        regressions=regressions,
    )


@case(
    _meta(
        "PROJECT",
        "another organization's project and apps do not exist for A",
        Severity.high,
        "GET of B's project, its app list and its app answers 404 to A's owner",
    )
)
def project(ctx: Context) -> Outcome:
    p = need(ctx.b.project, "pinned project of B")
    replies = _read(ctx, f"/api/v1/projects/{p}") + _read(ctx, f"/api/v1/projects/{p}/apps")
    if ctx.b.app:
        replies += _read(ctx, f"/api/v1/projects/{p}/apps/{ctx.b.app}")
    return judge_all(replies)


@case(
    _meta(
        "APP-THROUGH-OWN-PROJECT",
        "B's app is not reachable through A's own project path",
        Severity.critical,
        "GET of B's app and its deployments under the sandbox project's id answers 404",
    )
)
def app_through_own_project(ctx: Context) -> Outcome:
    own = need(ctx.a.project, "sandbox project")
    app = need(ctx.b.app, "pinned app of B")
    replies = _read(ctx, f"/api/v1/projects/{own}/apps/{app}") + _read(
        ctx, f"/api/v1/projects/{own}/apps/{app}/deployments"
    )
    return judge_all(replies)


@case(
    _meta(
        "JOB",
        "B's jobs and job logs do not exist for A",
        Severity.high,
        "GET of B's job, its logs and B's app job list answer 404",
        sec=SecClass.info_disclosure,
    )
)
def job(ctx: Context) -> Outcome:
    j = need(ctx.b.job, "pinned job of B")
    replies = _read(ctx, f"/api/v1/jobs/{j}") + _read(ctx, f"/api/v1/jobs/{j}/logs")
    if ctx.b.app:
        replies += _read(ctx, "/api/v1/jobs", {"app": ctx.b.app})
    return judge_all(replies)


@case(
    _meta(
        "DEPLOYMENTS",
        "B's deployments, activity and releases do not exist for A",
        Severity.high,
        "deployments, activity, releases, CI runs, manifest and deploy targets of B's app answer 404",
        sec=SecClass.info_disclosure,
    )
)
def deployments(ctx: Context) -> Outcome:
    base = f"/api/v1/projects/{need(ctx.b.project, 'pinned project of B')}/apps/{need(ctx.b.app, 'pinned app of B')}"
    replies = []
    for tail in ("deployments", "activity", "releases", "ci/runs", "manifest", "deploy-targets"):
        replies += _read(ctx, f"{base}/{tail}")
    return judge_all(replies)


@case(
    _meta(
        "INSIGHTS",
        "insights and the calendar never count B",
        Severity.medium,
        "insights and the calendar for B's project or app answer 404 or carry none of B's ids",
        sec=SecClass.info_disclosure,
    )
)
def insights(ctx: Context) -> Outcome:
    p = need(ctx.b.project, "pinned project of B")
    a = need(ctx.b.app, "pinned app of B")
    probes = _read(ctx, "/api/v1/insights", {"scope": "project", "id": p})
    probes += _read(ctx, "/api/v1/calendar", {"month": datetime.now(UTC).strftime("%Y-%m"), "app": a})
    leaks = [label for label, reply, _ in probes if reply.ok and (p in reply.text or a in reply.text)]
    evidence = [r for _, r, _ in probes]
    if leaks:
        return failed("B's ids appear in: " + ", ".join(leaks), evidence)
    return passed("no B ids in insights or calendar", evidence)


@case(
    _meta(
        "APPROVAL",
        "B's approval requests do not exist for A",
        Severity.high,
        "GET of B's request answers 404",
        sec=SecClass.info_disclosure,
    )
)
def approval(ctx: Context) -> Outcome:
    return judge_all(_read(ctx, f"/api/v1/approvals/{need(ctx.b.approval, 'pinned approval request of B')}"))


@case(
    _meta(
        "ORG-HEADER",
        "X-Organization cannot switch a caller into an organization they are not in",
        Severity.critical,
        "GET members, projects and teams with B's id in X-Organization answer 403 or 404 and list nothing of B",
    )
)
def org_header(ctx: Context) -> Outcome:
    org_b = need(ctx.b.organization, "pinned organization B")
    b_ids = {v for v in (ctx.b.project, ctx.b.team, ctx.b.app) if v}
    replies, evidence, leaks = [], [], []
    for who in _callers(ctx):
        for path in ("/api/v1/members", "/api/v1/projects", "/api/v1/teams"):
            reply = ctx.client.request("GET", path, who, headers={"x-organization": org_b}, cross_tenant=True)
            evidence.append(reply)
            if reply.ok:
                if {text(r, "id") for r in rows(reply.json())} & b_ids:
                    leaks.append(f"{who.label} {path}")
            else:
                replies.append((f"{who.label} {path}", reply, False))
    if leaks:
        return failed("B's rows listed through X-Organization: " + ", ".join(leaks), evidence)
    return (
        judge_all(replies, extra=[e for e in evidence if e.ok])
        if replies
        else passed("answers carried nothing of B", evidence)
    )


@case(
    _meta(
        "SWEEP-JOBS",
        "jobs of no organization exist for no one",
        Severity.medium,
        "a sweep job and its logs answer 404 even to an owner",
        regressions=("action-platform#1491", "action-platform#1614"),
        sec=SecClass.info_disclosure,
    )
)
def sweep_jobs(ctx: Context) -> Outcome:
    j = need(ctx.settings.sweep_job_id, "KIT_SWEEP_JOB_ID")
    return judge_all(_read(ctx, f"/api/v1/jobs/{j}") + _read(ctx, f"/api/v1/jobs/{j}/logs"))
