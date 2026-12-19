"""What the app says when it is given hostile ids: no database error, no stack trace, no 5xx."""

from __future__ import annotations

import re

from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity
from security_kit.projects.action_ci_php.fixtures.context import Context, case
from security_kit.projects.action_ci_php.fixtures.probe import failed, passed

LEAKS = re.compile(r"(?i)(SQLSTATE|PDOException|syntax error|Stack trace|Fatal error|Uncaught |on line \d+|Traceback)")
IDS = ("'", "1'%20OR%20'1'='1", "1;SELECT%201", "%00", "-1", "99999999999999999999")
ROUTES = ("/project/view/{}", "/build/view/{}", "/user/edit/{}")


@case(
    CaseMeta(
        id="CIPHP-INPUT-ERRORS",
        title="Hostile ids never produce a database error, a stack trace or a 5xx",
        category=Category.input,
        severity=Severity.medium,
        sec=SecClass.injection,
        secure_when="every probe answers 4xx or a redirect, and no body shows SQL, a PHP error or a stack trace",
        references=("WSTG-INPV-05", "WSTG-ERRH-01", "OWASP CS: SQL Injection Prevention", "OWASP CS: Error Handling"),
    )
)
def hostile_ids(ctx: Context) -> Outcome:
    who = ctx.accounts.who("admin")
    replies = [ctx.client.request("GET", route.format(value), who, retry=False) for route in ROUTES for value in IDS]
    bad = [r for r in replies if r.status >= 500 or LEAKS.search(r.text)]
    if bad:
        return failed(
            f"{len(bad)} of {len(replies)} probes broke: "
            + ", ".join(f"{r.exchange.url} -> {r.status}" for r in bad[:4]),
            bad[:4],
        )
    return passed(f"{len(replies)} probes answered without a leak or a 5xx", replies[:2])
