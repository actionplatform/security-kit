"""Stored credentials never come back: canary values planted in the dev organization, secret shapes in readable answers and job logs."""

from __future__ import annotations

from security_kit.core.http import Reply
from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity
from security_kit.core.redact import shapes
from security_kit.projects.action_platform.fixtures.context import Context, case
from security_kit.projects.action_platform.fixtures.data import rows, text
from security_kit.projects.action_platform.fixtures.model import Role
from security_kit.projects.action_platform.fixtures.probe import failed, need, passed, skipped

REFS = ("WSTG-INFO-05", "OWASP API3:2023 BOPLA", "OWASP CS: Secrets Management", "OWASP CS: Logging")
ORG_READS = (
    "/api/v1/hosts",
    "/api/v1/ci-hosts",
    "/api/v1/connections",
    "/api/v1/connections/deploy",
    "/api/v1/oauth/apps",
    "/api/v1/plugins",
    "/api/v1/settings/ai",
    "/api/v1/settings/git-author",
    "/api/v1/template-sources",
    "/api/v1/access/grants",
)
APP_READS = ("manifest", "deploy-targets", "ci", "view", "deployments", "activity", "runtime", "protection")
CRAWL_ROLES = (Role.owner, Role.admin, Role.maintainer, Role.viewer)
JOB_LIMIT = 20


def _meta(
    suffix: str,
    title: str,
    severity: Severity,
    secure_when: str,
    regressions: tuple[str, ...] = (),
    sec: SecClass = SecClass.secrets,
) -> CaseMeta:
    return CaseMeta(
        id=f"SECRET-{suffix}",
        title=title,
        category=Category.secrets,
        severity=severity,
        sec=sec,
        secure_when=secure_when,
        references=REFS,
        regressions=regressions,
    )


def _plugin_paths(ctx: Context) -> list[str]:
    found = rows(ctx.client.request("GET", "/api/v1/plugins", ctx.who(Role.owner), headers=ctx.org_headers()).json())
    return [f"/api/v1/plugins/{slug}/options" for slug in (text(p, "slug") for p in found) if slug]


def crawl(ctx: Context) -> list[Reply]:
    paths = list(ORG_READS) + _plugin_paths(ctx)
    if ctx.a.project and ctx.a.app:
        paths += [f"/api/v1/projects/{ctx.a.project}/apps/{ctx.a.app}/{tail}" for tail in APP_READS]
    replies = []
    for role in CRAWL_ROLES:
        if not ctx.accounts.has(role):
            continue
        who = ctx.who(role)
        replies += [ctx.client.request("GET", path, who, headers=ctx.org_headers()) for path in paths]
    return replies


def _job_logs(ctx: Context) -> list[Reply]:
    app = need(ctx.a.app, "app")
    who = ctx.who(Role.viewer)
    jobs = rows(ctx.client.request("GET", "/api/v1/jobs", who, params={"app": app, "per": str(JOB_LIMIT)}).json())
    return [
        ctx.client.request("GET", f"/api/v1/jobs/{text(j, 'id')}/logs", who, params={"limit": "2000"})
        for j in jobs
        if text(j, "id")
    ]


@case(
    _meta(
        "CANARIES",
        "planted canary secrets never appear in any readable answer",
        Severity.critical,
        "none of KIT_CANARIES appears in configuration, plugin options, app settings or job logs, for any role",
    )
)
def canaries(ctx: Context) -> Outcome:
    values = [c.get_secret_value() for c in ctx.settings.canaries]
    if not values:
        return skipped(
            "KIT_CANARIES is empty: plant canary values in plugin options, CI hosts and OAuth apps of the dev organization"
        )
    replies = crawl(ctx)
    if ctx.a.app and ctx.accounts.has(Role.viewer):
        replies += _job_logs(ctx)
    hits = [r for r in replies if any(v in r.text for v in values)]
    if hits:
        return failed(f"a canary appears in {len(hits)} answer(s)", hits)
    return passed(f"no canary in {len(replies)} answers", notes=[f"{len(replies)} answers read"])


@case(
    _meta(
        "SHAPES",
        "readable answers carry no token, key or credential-bearing URL",
        Severity.high,
        "no JWT, GitHub or GitLab token, AWS key, private key or user:password URL in configuration and app reads",
    )
)
def secret_shapes(ctx: Context) -> Outcome:
    replies = crawl(ctx)
    hits = [(r, shapes(r.text)) for r in replies]
    hits = [(r, s) for r, s in hits if s]
    if hits:
        return failed("; ".join(f"{r.exchange.who} {r.exchange.url}: {s}" for r, s in hits[:8]), [r for r, _ in hits])
    return passed(f"no secret shape in {len(replies)} answers")


@case(
    _meta(
        "JOB-LOGS",
        "job logs are redacted before a viewer reads them",
        Severity.high,
        "the logs of the app's recent jobs, read as a viewer, carry no secret shape",
        regressions=("action-platform#1495",),
        sec=SecClass.info_disclosure,
    )
)
def job_logs(ctx: Context) -> Outcome:
    replies = _job_logs(ctx)
    hits = [r for r in replies if shapes(r.text)]
    if hits:
        return failed(f"secret shapes in {len(hits)} job log(s)", hits)
    if not replies:
        return skipped("the app has no job to read")
    return passed(f"{len(replies)} job log(s) clean")


@case(
    _meta(
        "PLUGIN-OPTIONS",
        "plugin secrets are never served back",
        Severity.high,
        "every option a plugin declares secret is empty or masked when read by an admin",
        regressions=("action-platform#481",),
    )
)
def plugin_options(ctx: Context) -> Outcome:
    who = ctx.who(Role.admin if ctx.accounts.has(Role.admin) else Role.owner)
    replies, problems = [], []
    for path in _plugin_paths(ctx):
        reply = ctx.client.request("GET", path, who, headers=ctx.org_headers())
        replies.append(reply)
        body = reply.json()
        if not isinstance(body, dict):
            continue
        options = body.get("options")
        declared = body.get("secrets")
        if not isinstance(options, dict) or not isinstance(declared, list):
            continue
        for name in declared:
            value = options.get(str(name))
            if isinstance(value, str) and len(value) >= 6 and not any(m in value for m in ("*", "•", "…")):
                problems.append(f"{path} {name}")
    if problems:
        return failed("secret option values served: " + ", ".join(problems), replies)
    if not replies:
        return skipped("no plugin installed")
    return passed(f"{len(replies)} plugin option set(s) masked", replies)


@case(
    _meta(
        "AI-KEY",
        "the AI provider key is never served back",
        Severity.high,
        "GET /api/v1/settings/ai carries has_key and at most a short hint, never the key",
    )
)
def ai_key(ctx: Context) -> Outcome:
    reply = ctx.client.request("GET", "/api/v1/settings/ai", ctx.who(Role.owner), headers=ctx.org_headers())
    body = reply.json()
    if not isinstance(body, dict):
        return skipped(f"settings unreadable (HTTP {reply.status})", [reply])
    hint = body.get("key_hint")
    if "api_key" in body or (isinstance(hint, str) and len(hint) > 8) or shapes(reply.text):
        return failed("the AI key or a long hint is served", [reply])
    return passed("key not served", [reply])
