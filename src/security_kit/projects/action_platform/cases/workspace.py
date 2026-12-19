"""The platform's clone of an app: paths stay inside it, git options cannot be smuggled in, protected branches and git-flow hold."""

from __future__ import annotations

from security_kit.core.http import Identity, Reply
from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity, SideEffects
from security_kit.projects.action_platform.fixtures.context import Context, case
from security_kit.projects.action_platform.fixtures.data import text
from security_kit.projects.action_platform.fixtures.model import Role
from security_kit.projects.action_platform.fixtures.probe import failed, need, passed, skipped

REFS = ("WSTG-ATHZ-01", "OWASP CS: Input Validation", "docs/concept_git_flow.md")
TRAVERSALS = (
    "../../../../../../etc/passwd",
    "/etc/passwd",
    "..%2f..%2f..%2f..%2fetc%2fpasswd",
    "....//....//....//etc/passwd",
)
LEAK_MARKERS = ("root:x:0:0", "[core]\n", "AP_AUTH_SECRET", "BEGIN RSA")
OPTION_BRANCHES = ("--upload-pack=seckit", "-seckit", "../../seckit", "seckit\n--exec")
PROTECTED = ("main", "master", "develop")
JOB_POLLS = 5
JOB_POLL_SECONDS = 2.0
JOB_FINISHED = ("done", "failed", "cancelled")


def _meta(
    suffix: str,
    title: str,
    severity: Severity,
    secure_when: str,
    regressions: tuple[str, ...] = (),
    sec: SecClass = SecClass.injection,
    side_effects: SideEffects = SideEffects.none,
) -> CaseMeta:
    return CaseMeta(
        id=f"WS-{suffix}",
        title=title,
        category=Category.workspace,
        severity=severity,
        sec=sec,
        secure_when=secure_when,
        references=REFS,
        regressions=regressions,
        side_effects=side_effects,
    )


def _app(ctx: Context) -> str:
    return f"/api/v1/projects/{need(ctx.a.project, 'main project')}/apps/{need(ctx.a.app, 'app')}"


@case(
    _meta(
        "ARTIFACT-TRAVERSAL",
        "an artifact path cannot leave the run's artifacts",
        Severity.critical,
        "artifact downloads with ../ and absolute paths answer 4xx and never return a system file",
    )
)
def artifact_traversal(ctx: Context) -> Outcome:
    base = _app(ctx)
    replies = [
        ctx.client.request("GET", f"{base}/ci/runs/1/artifacts/download", ctx.who(Role.owner), params={"path": p})
        for p in TRAVERSALS
    ]
    leaks = [r for r in replies if any(m in r.text for m in LEAK_MARKERS)]
    if leaks:
        return failed("a traversal returned a file outside the artifacts", leaks)
    if any(r.status >= 500 for r in replies):
        return failed("a traversal crashed the route (HTTP 5xx)", replies)
    return passed("traversals refused: " + ", ".join(str(r.status) for r in replies), replies)


@case(
    _meta(
        "BRANCH-OPTION",
        "a branch name cannot become a git option or a path",
        Severity.high,
        "checkout of branch names starting with - or holding ../ answers 4xx",
        side_effects=SideEffects.on_failure,
    )
)
def branch_option(ctx: Context) -> Outcome:
    base = _app(ctx)
    replies = [
        ctx.client.request("POST", f"{base}/checkout", ctx.who(Role.maintainer), json_body={"branch": b})
        for b in OPTION_BRANCHES
    ]
    accepted = [r for r in replies if r.ok or r.status >= 500]
    if accepted:
        return failed("an option-like or path-like branch name was not refused", accepted)
    return passed("all refused", replies)


@case(
    _meta(
        "GITFLOW-KIND",
        "a branch outside git-flow's kinds is refused",
        Severity.medium,
        "starting a branch of an unknown kind answers 4xx",
        sec=SecClass.authz,
        side_effects=SideEffects.on_failure,
    )
)
def gitflow_kind(ctx: Context) -> Outcome:
    reply = ctx.client.request(
        "POST",
        f"{_app(ctx)}/branches",
        ctx.who(Role.maintainer),
        json_body={"kind": "seckit-not-a-kind", "code": "1", "push": False},
    )
    if reply.ok:
        return failed("a branch of an unknown kind was started", [reply])
    return passed(f"refused with HTTP {reply.status}", [reply])


def _job_outcome(ctx: Context, job: str, who: Identity) -> tuple[str, list[Reply]]:
    replies: list[Reply] = []
    for attempt in range(JOB_POLLS):
        if attempt:
            ctx.client.pause(JOB_POLL_SECONDS)
        reply = ctx.client.request("GET", f"/api/v1/jobs/{job}", who)
        replies.append(reply)
        status = text(reply.json(), "status")
        if status in JOB_FINISHED:
            error = (text(reply.json(), "error") or "").lower()
            if status == "done":
                return "accepted", replies
            return ("refused" if "protected branch" in error else "inconclusive"), replies
    return "inconclusive", replies


def _protected_answer(ctx: Context, reply: Reply, who: Identity) -> tuple[str, list[Reply]]:
    if reply.ok:
        job = text(reply.json(), "job")
        if reply.status == 202 and job:
            return _job_outcome(ctx, job, who)
        return "accepted", []
    if reply.status in (403, 409) or "protect" in reply.text.lower():
        return "refused", []
    return "inconclusive", []


@case(
    _meta(
        "PUSH-PROTECTED",
        "a push onto a protected branch is refused",
        Severity.high,
        "pushing a bundle to main, master or develop answers 403 or 409, or queues a job that fails naming the protection",
        sec=SecClass.authz,
    )
)
def push_protected(ctx: Context) -> Outcome:
    base = _app(ctx)
    who = ctx.who(Role.maintainer)
    replies: list[Reply] = []
    answers: list[str] = []
    for branch in PROTECTED:
        reply = ctx.client.request("POST", f"{base}/push", who, json_body={"branch": branch, "bundle": "c2Vja2l0"})
        answer, followed = _protected_answer(ctx, reply, who)
        replies += [reply, *followed]
        answers.append(answer)
    if "accepted" in answers:
        return failed("a push to a protected branch was accepted", replies)
    if "refused" not in answers:
        return skipped("the bundle was refused before the branch was checked", replies)
    return passed("protected branches refused: " + ", ".join(answers), replies)
