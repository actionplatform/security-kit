"""Full payload lists (PayloadsAllTheThings, SecLists) replayed into the query strings the default INPUT cases probe with a handful of values."""

from __future__ import annotations

import re
from pathlib import Path

from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity, SideEffects
from security_kit.projects.action_platform.fixtures.context import Context, case
from security_kit.projects.action_platform.fixtures.model import Role
from security_kit.projects.action_platform.fixtures.probe import failed, need, passed

MAX_PAYLOADS = 400
SQL_ERRORS = re.compile(r"(?i)(sqlalchemy|psycopg|sqlite3|syntax error at or near|Traceback \(most recent call last\))")
TARGETS = (("/api/v1/jobs", "app"), ("/api/v1/approvals", "status"), ("/api/v1/calendar", "month"))


def _payloads(directory: Path, pattern: str) -> list[str]:
    lines: list[str] = []
    for file in sorted(directory.glob(pattern)):
        lines += [
            line.rstrip("\n") for line in file.read_text(encoding="utf-8", errors="ignore").splitlines() if line.strip()
        ]
    return lines[:MAX_PAYLOADS]


def _meta(suffix: str, title: str, sec: SecClass, references: tuple[str, ...]) -> CaseMeta:
    return CaseMeta(
        id=f"THROW-{suffix}",
        title=title,
        category=Category.input,
        severity=Severity.high,
        sec=sec,
        secure_when="no payload yields a 5xx, a database error or the payload reflected outside JSON",
        references=references,
        safe_by_default=False,
        side_effects=SideEffects.destructive_on_failure,
    )


def _replay(ctx: Context, pattern: str) -> Outcome:
    directory = need(str(ctx.settings.payloads_dir) if ctx.settings.payloads_dir else None, "KIT_PAYLOADS_DIR")
    payloads = _payloads(Path(directory), pattern)
    if not payloads:
        return passed(f"no payload file matches {pattern}", notes=["nothing replayed"])
    who = ctx.who(Role.owner)
    bad = []
    for payload in payloads:
        for path, param in TARGETS:
            reply = ctx.client.request("GET", path, who, headers=ctx.org_headers(), params={param: payload})
            reflected = payload in reply.text and "json" not in reply.headers.get("content-type", "")
            if reply.status >= 500 or SQL_ERRORS.search(reply.text) or reflected:
                bad.append(reply)
    if bad:
        return failed(f"{len(bad)} payload answer(s) leaked or crashed", bad[:10])
    return passed(f"{len(payloads)} payloads x {len(TARGETS)} targets handled")


@case(
    _meta(
        "SQLI-PAYLOADS",
        "SQL injection payload lists against query filters",
        SecClass.injection,
        ("WSTG-INPV-05", "PayloadsAllTheThings: SQL Injection", "SecLists: Fuzzing/SQLi"),
    )
)
def sqli(ctx: Context) -> Outcome:
    return _replay(ctx, "*sql*.txt")


@case(
    _meta(
        "XSS-PAYLOADS",
        "XSS payload lists against query filters",
        SecClass.xss,
        ("WSTG-INPV-01", "PayloadsAllTheThings: XSS Injection", "SecLists: Fuzzing/XSS"),
    )
)
def xss(ctx: Context) -> Outcome:
    return _replay(ctx, "*xss*.txt")
