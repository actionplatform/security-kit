"""Hostile input in ids and query strings: no SQL error, no stack trace, no 5xx, no reflected markup, and the body cap holds."""

from __future__ import annotations

import re
import secrets

from security_kit.core.http import Reply
from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity
from security_kit.core.scope import ABSENT
from security_kit.projects.action_platform.fixtures.context import Context, case
from security_kit.projects.action_platform.fixtures.model import Role
from security_kit.projects.action_platform.fixtures.probe import failed, passed

QUOTES = ("'", '"', "')--", "1 OR 1=1", "%27%22", "${7*7}", "{{7*7}}")
SQL_ERRORS = re.compile(
    r"(?i)(sqlalchemy|psycopg|sqlite3|syntax error at or near|unterminated quoted string|ProgrammingError|OperationalError|Traceback \(most recent call last\)|File \"/)"
)
BODY_CAP = 2 * 1024 * 1024


def _meta(
    suffix: str, title: str, severity: Severity, secure_when: str, refs: tuple[str, ...], sec: SecClass
) -> CaseMeta:
    return CaseMeta(
        id=f"INPUT-{suffix}",
        title=title,
        category=Category.input,
        severity=severity,
        sec=sec,
        secure_when=secure_when,
        references=refs,
    )


def _targets(ctx: Context, value: str) -> list[tuple[str, dict[str, str]]]:
    prefix = ABSENT if ctx.client.policy.scoped else ""
    targets = [
        ("/api/v1/jobs", {"app": value}),
        ("/api/v1/approvals", {"status": value, "kind": value, "project": value}),
        ("/api/v1/calendar", {"month": value}),
        ("/api/v1/insights", {"scope": "project", "id": value}),
        ("/api/v1/members", {"page": value}),
        (f"/api/v1/projects/{prefix}{value}", {}),
        (f"/api/v1/jobs/{value}/logs", {}),
    ]
    if ctx.a.project:
        targets.append((f"/api/v1/projects/{ctx.a.project}/apps/{prefix}{value}", {}))
    return targets


@case(
    _meta(
        "SQL-ERRORS",
        "quotes and operators in ids and filters never surface a database error",
        Severity.medium,
        "every probe answers 4xx or an empty result, never 5xx, an SQL error or a stack trace",
        ("WSTG-INPV-05", "WSTG-ERRH-01", "OWASP CS: SQL Injection Prevention", "OWASP CS: Error Handling"),
        SecClass.injection,
    )
)
def sql_errors(ctx: Context) -> Outcome:
    who = ctx.who(Role.owner)
    replies: list[Reply] = []
    for value in QUOTES:
        for path, params in _targets(ctx, value):
            replies.append(ctx.client.request("GET", path, who, headers=ctx.org_headers(), params=params or None))
    leaks = [r for r in replies if SQL_ERRORS.search(r.text)]
    crashes = [r for r in replies if r.status >= 500]
    if leaks:
        return failed(f"database or stack details in {len(leaks)} answer(s)", leaks[:6])
    if crashes:
        return failed(f"{len(crashes)} probe(s) answered 5xx", crashes[:6])
    return passed(f"{len(replies)} probes handled", notes=[f"{len(replies)} requests"])


@case(
    _meta(
        "REFLECTION",
        "input echoed in an error is never served as HTML",
        Severity.medium,
        "a markup marker in path ids and query strings comes back only inside application/json",
        ("WSTG-INPV-01", "OWASP CS: Cross Site Scripting Prevention"),
        SecClass.xss,
    )
)
def reflection(ctx: Context) -> Outcome:
    marker = f"<seckit{secrets.token_hex(3)}>"
    who = ctx.who(Role.owner)
    replies = [
        ctx.client.request("GET", path, who, headers=ctx.org_headers(), params=params or None)
        for path, params in _targets(ctx, marker)
    ]
    if ctx.settings.web_url is not None:
        replies.append(ctx.client.request("GET", "/sign-in", base="web", params={"next": marker, "error": marker}))
    unsafe = [r for r in replies if marker in r.text and "json" not in r.headers.get("content-type", "")]
    if unsafe:
        return failed("the marker is reflected outside JSON", unsafe)
    return passed(f"{len(replies)} probes: no unsafe reflection", notes=[f"{len(replies)} requests"])


@case(
    _meta(
        "BODY-CAP",
        "the API refuses a body over its 2 MB cap",
        Severity.low,
        "a 2 MB + 1 byte body answers 413 or another 4xx, never 2xx or 5xx",
        ("WSTG-BUSL-05", "OWASP API4:2023 Unrestricted Resource Consumption"),
        SecClass.infra,
    )
)
def body_cap(ctx: Context) -> Outcome:
    body = b'{"name":"' + b"a" * BODY_CAP + b'"}'
    reply = ctx.client.request(
        "POST",
        "/api/v1/teams",
        ctx.who(Role.viewer if ctx.accounts.has(Role.viewer) else Role.owner),
        headers={**ctx.org_headers(), "content-type": "application/json"},
        content=body,
        retry=False,
    )
    if reply.ok or reply.status >= 500:
        return failed(f"an oversized body answered HTTP {reply.status}", [reply])
    return passed(f"refused with HTTP {reply.status}", [reply])
