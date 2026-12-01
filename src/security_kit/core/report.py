"""The run report: JSON for machines (schema `SCHEMA_VERSION`), Markdown for people, and the exit code `--fail-on` asks for."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime

from security_kit import __version__
from security_kit.core.models import (
    CaseResult,
    Counts,
    Report,
    Severity,
    Status,
    Target,
)

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERRORS = 2


def build_report(
    results: Sequence[CaseResult],
    *,
    target: Target,
    started_at: datetime,
    finished_at: datetime,
    selection: dict[str, list[str]],
    fail_on: Severity | None,
    warnings: Sequence[str] = (),
) -> Report:
    totals = Counts()
    by_category: dict[str, Counts] = {}
    for result in results:
        totals.add(result)
        by_category.setdefault(result.meta.category.value, Counts()).add(result)
    findings = [
        r.meta.id for r in results if r.is_finding and (fail_on is None or r.meta.severity.rank >= fail_on.rank)
    ]
    return Report(
        kit_version=__version__,
        started_at=started_at,
        finished_at=finished_at,
        target=target,
        selection=selection,
        fail_on=fail_on,
        totals=totals,
        by_category=by_category,
        findings=findings,
        warnings=list(warnings),
        results=list(results),
    )


def exit_code(report: Report) -> int:
    if report.fail_on is not None and report.findings:
        return EXIT_FINDINGS
    if report.totals.error:
        return EXIT_ERRORS
    return EXIT_CLEAN


def to_json(report: Report) -> str:
    return report.model_dump_json(indent=2)


def _row(counts: Counts) -> str:
    return f"{counts.passed} | {counts.failed} | {counts.accepted} | {counts.skipped} | {counts.error}"


def to_markdown(report: Report) -> str:
    lines = [
        "# Security kit report",
        "",
        f"- Target: `{report.target.api_host}`"
        + (f", web `{report.target.web_host}`" if report.target.web_host else "")
        + f" ({report.target.environment})",
        f"- Kit {report.kit_version}, schema {report.schema_version}",
        f"- Started {report.started_at.isoformat()}, finished {report.finished_at.isoformat()}",
        f"- Fail on: {report.fail_on.value if report.fail_on else 'never'}",
        "",
        "| Category | Pass | Fail | Accepted | Skip | Error |",
        "|---|---|---|---|---|---|",
    ]
    for category, counts in sorted(report.by_category.items()):
        lines.append(f"| {category} | {_row(counts)} |")
    lines.append(f"| **total** | {_row(report.totals)} |")

    if report.warnings:
        lines += ["", "## Warnings", ""] + [f"- {w}" for w in report.warnings]

    failed = [r for r in report.results if r.status is Status.failed]
    failed.sort(key=lambda r: -r.meta.severity.rank)
    lines += ["", "## Findings", ""]
    if not failed:
        lines.append("None.")
    for result in failed:
        meta = result.meta
        tag = "accepted" if result.accepted else meta.severity.label
        lines += [
            f"### {meta.id}: {meta.title}",
            "",
            f"`{tag}` `{meta.sec.label}` `{meta.category.value}`",
            "",
            f"- Result: {result.detail}",
            f"- Secure when: {meta.secure_when}",
            f"- References: {', '.join(meta.references)}",
        ]
        if meta.regressions:
            lines.append(f"- Regression of: {', '.join(meta.regressions)}")
        if result.accepted:
            lines.append(f"- Accepted until {result.accepted.expires.isoformat()}: {result.accepted.reason}")
        lines += [f"- Note: {n}" for n in result.notes]
        if result.evidence:
            lines += ["", "| Who | Request | Status | Body (redacted) |", "|---|---|---|---|"]
            for ex in result.evidence[:12]:
                body = ex.body[:160].replace("|", "\\|").replace("\n", " ")
                lines.append(f"| {ex.who} | `{ex.method} {ex.url}` | {ex.status} | {body} |")
        lines.append("")

    lines += ["## All cases", "", "| Case | Status | Severity | Detail |", "|---|---|---|---|"]
    for result in report.results:
        detail = result.detail.replace("|", "\\|").replace("\n", " ")[:200]
        status = "ACCEPTED" if result.accepted and result.status is Status.failed else result.status.value
        lines.append(f"| {result.meta.id} | {status} | {result.meta.severity.value} | {detail} |")
    return "\n".join(lines) + "\n"
