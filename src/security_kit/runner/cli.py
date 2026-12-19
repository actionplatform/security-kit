"""`seckit`: list, check, run (or plan it with --dry-run), setup, teardown and sinkhole."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from datetime import UTC, date, datetime
from pathlib import Path

from pydantic import JsonValue, ValidationError

from security_kit import __version__
from security_kit.core.baseline import load_baseline
from security_kit.core.errors import Unavailable
from security_kit.core.guard import TargetRefused, check_target, host_of, scoped_target
from security_kit.core.http import Client
from security_kit.core.models import CaseResult, Category, Report, Severity, Target
from security_kit.core.redact import Redactor
from security_kit.core.registry import Registered, Registry
from security_kit.core.report import EXIT_ERRORS, build_report, exit_code, to_json, to_markdown
from security_kit.core.scope import OutOfScope
from security_kit.core.settings import OrgAccounts, Settings
from security_kit.core.sinkhole import Sinkhole
from security_kit.projects.action_ci_php.fixtures import accounts as ci_accounts
from security_kit.projects.action_ci_php.fixtures.context import Context as CiContext
from security_kit.projects.action_ci_php.fixtures.context import registry as ci_registry
from security_kit.projects.action_platform.fixtures.accounts import Accounts
from security_kit.projects.action_platform.fixtures.context import Context
from security_kit.projects.action_platform.fixtures.model import Role
from security_kit.projects.action_platform.fixtures.setup import Provisioner
from security_kit.projects.action_platform.fixtures.snapshot import OrgSnapshot, OrgState, RestoreFailed
from security_kit.projects.action_platform.fixtures.world import discover
from security_kit.runner.engine import DEFAULT_PROJECT, PROJECTS, load_cases, registry, run_all

EXIT_REFUSED = 3
THROWAWAY_ACK = "--i-understand-this-is-throwaway"
WRITES_ACK = "--i-understand-this-writes"
ORG_WRITES_ACK = "--i-understand-org-writes"
SANDBOX_THROWAWAY = frozenset(
    {
        "THROW-FREEZE-DELETE-SCOPE",
        "THROW-FREEZE-LOWER-SCOPE",
        "THROW-FREEZE-TARGET-MOVE",
        "THROW-PROTECTION-OFF",
        "THROW-SELF-APPROVE",
        "THROW-READ-TOKEN-DECIDE",
        "THROW-DOWNGRADE-LIVE",
    }
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seckit", description="Authenticated, read-only security checks for the Action Platform."
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    def selection(p: argparse.ArgumentParser) -> None:
        p.add_argument("--project", choices=sorted(PROJECTS), default=DEFAULT_PROJECT, help="the project under test")
        p.add_argument("--id", action="append", default=[], help="run only this case id (repeatable)")
        p.add_argument("--category", action="append", default=[], choices=[c.value for c in Category])
        p.add_argument("--severity", choices=[s.value for s in Severity], help="only cases at or above this severity")
        p.add_argument(
            "--throwaway", action="store_true", help="select the throwaway cases instead of the default ones"
        )

    listing = sub.add_parser("list", help="list the cases")
    selection(listing)

    run = sub.add_parser("run", help="run the cases against the configured target")
    selection(run)
    run.add_argument("--list", action="store_true", help="print the selection and stop")
    run.add_argument("--dry-run", action="store_true", help="check the target and print the plan; nothing is sent")
    run.add_argument("--fail-on", choices=[s.value for s in Severity], default=Severity.high.value)
    run.add_argument("--report-dir", type=Path, default=Path("reports"))
    run.add_argument("--baseline", type=Path)
    run.add_argument(THROWAWAY_ACK, dest="ack_throwaway", action="store_true")
    run.add_argument(ORG_WRITES_ACK, dest="ack_org_writes", action="store_true")

    check = sub.add_parser("check", help="check the target against the allowlist and the production denylist")
    check.add_argument("--project", choices=sorted(PROJECTS), default=DEFAULT_PROJECT)

    setup = sub.add_parser("setup", help="create the sandbox project in the scoped organization")
    setup.add_argument(WRITES_ACK, dest="ack_writes", action="store_true")
    teardown = sub.add_parser("teardown", help="delete the sandbox project")
    teardown.add_argument(WRITES_ACK, dest="ack_writes", action="store_true")

    sink = sub.add_parser("sinkhole", help="run the SSRF callback listener")
    sink.add_argument("--host", default="127.0.0.1")
    sink.add_argument("--port", type=int, default=8099)
    return parser


def _select(args: argparse.Namespace) -> list[Registered[Context]]:
    load_cases(args.project)
    return registry.select(
        ids=args.id,
        categories=[Category(c) for c in args.category],
        min_severity=Severity(args.severity) if args.severity else None,
        throwaway=args.throwaway,
    )


def _select_ci(args: argparse.Namespace) -> list[Registered[CiContext]]:
    load_cases(args.project)
    return _choose(ci_registry, args)


def _choose[C](found: Registry[C], args: argparse.Namespace) -> list[Registered[C]]:
    return found.select(
        ids=args.id,
        categories=[Category(c) for c in args.category],
        min_severity=Severity(args.severity) if args.severity else None,
        throwaway=args.throwaway,
    )


def _print_cases[C](selected: Sequence[Registered[C]]) -> None:
    for r in selected:
        m = r.meta
        flag = "" if m.safe_by_default else " [throwaway]"
        print(f"{m.id:<34} {m.category.value:<13} {m.severity.value:<8} {m.side_effects.value:<12} {m.title}{flag}")
    print(f"{len(selected)} case(s)")


def _settings() -> Settings:
    try:
        return Settings.model_validate({})
    except ValidationError as e:
        raise SystemExit(f"configuration error:\n{e}") from None


def _progress(result: CaseResult) -> None:
    print(f"{result.status.value:<5} {result.meta.id:<34} {result.detail[:110]}", flush=True)


def _report(
    args: argparse.Namespace,
    settings: Settings,
    results: list[CaseResult],
    version: JsonValue,
    started: datetime,
    warnings: list[str],
) -> Report:
    report = build_report(
        results,
        target=Target(
            api_host=host_of(str(settings.api_url)),
            web_host=host_of(str(settings.web_url)) if settings.web_url else None,
            environment=settings.environment,
            api_version=version,
        ),
        started_at=started,
        finished_at=datetime.now(UTC),
        selection={"ids": args.id, "categories": args.category, "severity": [args.severity] if args.severity else []},
        fail_on=Severity(args.fail_on),
        warnings=warnings,
    )
    args.report_dir.mkdir(parents=True, exist_ok=True)
    stamp = started.strftime("%Y%m%dT%H%M%SZ")
    (args.report_dir / f"seckit-{stamp}.json").write_text(to_json(report), encoding="utf-8")
    (args.report_dir / f"seckit-{stamp}.md").write_text(to_markdown(report), encoding="utf-8")
    t = report.totals
    print(
        f"pass {t.passed} fail {t.failed} accepted {t.accepted} skip {t.skipped} error {t.error}; reports in {args.report_dir}/seckit-{stamp}.*"
    )
    return report


def _run_ci(args: argparse.Namespace) -> int:
    selected = _select_ci(args)
    if args.list:
        _print_cases(selected)
        return 0
    settings = _settings()
    hosts = check_target(settings, throwaway=args.throwaway, acknowledged=args.ack_throwaway)
    if args.dry_run:
        print(f"target {', '.join(hosts)} ({settings.environment}); nothing will be sent")
        print(f"at most {settings.max_requests} requests, {settings.requests_per_second}/s")
        print(f"accounts: {', '.join(sorted(settings.accounts)) or 'none'}")
        _print_cases(selected)
        return 0
    redactor = Redactor()
    for canary in settings.canaries:
        redactor.register(canary.get_secret_value())
    client = Client(settings, redactor)
    client.policy.throwaway = args.throwaway
    baseline = load_baseline(args.baseline, date.today())
    started = datetime.now(UTC)
    try:
        ctx = CiContext(settings, client, ci_accounts.Accounts(client, settings), redactor)
        results = run_all(ctx, selected, baseline, _progress)
    finally:
        client.close()
    report = _report(args, settings, results, None, started, list(baseline.warnings))
    return exit_code(report)


def _run(args: argparse.Namespace) -> int:
    if args.project == "action-ci-php":
        return _run_ci(args)
    selected = _select(args)
    if args.list:
        _print_cases(selected)
        return 0
    settings = _settings()
    hosts = check_target(settings, throwaway=args.throwaway, acknowledged=args.ack_throwaway)
    scoped = scoped_target(settings)
    if settings.org_writes and not args.ack_org_writes:
        raise TargetRefused(f"KIT_ORG_WRITES writes org-level settings: pass {ORG_WRITES_ACK}")
    if args.throwaway and scoped:
        selected = [r for r in selected if r.meta.id in SANDBOX_THROWAWAY]
    if args.dry_run:
        return _plan(settings, hosts, selected)
    redactor = Redactor()
    for canary in settings.canaries:
        redactor.register(canary.get_secret_value())
    client = Client(settings, redactor)
    client.policy.throwaway = args.throwaway
    accounts = Accounts(client, settings)
    baseline = load_baseline(args.baseline, date.today())
    started = datetime.now(UTC)
    state: OrgState | None = None
    snapshot: OrgSnapshot | None = None
    restored: list[str] = []
    restore_error: str | None = None
    try:
        version = client.request("GET", "/api/version").json()
        world = discover(client, accounts, settings)
        if settings.org_writes and scoped and world.a.organization:
            state = OrgState(client, accounts.who(Role.owner), world.a.organization, settings.invite_email)
            snapshot = state.take()
        ctx = Context(settings, client, accounts, world, redactor)
        results = run_all(ctx, selected, baseline, _progress)
    finally:
        try:
            if state is not None and snapshot is not None:
                restored = state.restore(snapshot)
        except Exception as e:
            restore_error = f"{type(e).__name__}: {e}"
            print(f"RESTORE FAILED, the organization differs from its snapshot: {restore_error}", file=sys.stderr)
        finally:
            accounts.close()
            client.close()
    for line in restored:
        print(f"restored {line}")
    report = _report(args, settings, results, version, started, [*world.notes, *baseline.warnings])
    if restore_error is not None:
        return EXIT_ERRORS
    return exit_code(report)


def _plan(settings: Settings, hosts: Sequence[str], selected: Sequence[Registered[Context]]) -> int:
    scoped = scoped_target(settings)
    print(f"target {', '.join(hosts)} ({settings.environment}); nothing will be sent")
    if scoped:
        print(
            f"shared instance: organization {settings.org_scope} only, writes only inside project {settings.sandbox_project!r}"
        )
    print(
        f"at most {settings.max_requests} requests, {settings.requests_per_second}/s, {settings.max_retries} retry(ies)"
    )
    if scoped and settings.org_writes:
        print("org-level writes admitted in the scoped organization; snapshot before, restore after")
    if scoped and any(not r.meta.safe_by_default for r in selected):
        print("throwaway cases limited to the sandbox project")
    configured = [
        r.value
        for r in Role
        if r is not Role.dual and r.value in OrgAccounts.model_fields and getattr(settings.org_a, r.value)
    ]
    limited = [k for k, v in settings.tokens.model_dump().items() if v is not None]
    print(f"accounts: {', '.join(configured) or 'none'}; limited tokens: {', '.join(limited) or 'none'}")
    _print_cases(selected)
    return 0


def _check(project: str) -> int:
    settings = _settings()
    hosts = check_target(settings)
    client = Client(settings, Redactor())
    try:
        probe = "/session/login" if project == "action-ci-php" else "/api/version"
        reply = client.request("GET", probe)
    finally:
        client.close()
    print(f"allowed: {', '.join(hosts)}; {probe} HTTP {reply.status} {reply.text[:120]}")
    return 0 if reply.ok else EXIT_ERRORS


def _setup(args: argparse.Namespace, teardown: bool) -> int:
    if not args.ack_writes:
        print(f"{args.command} changes the sandbox project: pass {WRITES_ACK}", file=sys.stderr)
        return EXIT_REFUSED
    settings = _settings()
    check_target(settings)
    redactor = Redactor()
    client = Client(settings, redactor)
    accounts = Accounts(client, settings)
    try:
        provisioner = Provisioner(client, accounts, settings)
        done = provisioner.teardown() if teardown else provisioner.setup()
    finally:
        accounts.close()
        client.close()
    for step in done.steps:
        print(f"ok    {step}")
    for problem in done.problems:
        print(f"issue {problem}")
    return EXIT_ERRORS if done.problems else 0


def _sinkhole(args: argparse.Namespace) -> int:
    hole = Sinkhole(args.host, args.port)
    print(f"sinkhole listening on {args.host}:{hole.port}; hits at /_seckit/hits/<token>", flush=True)
    try:
        hole.serve()
    except KeyboardInterrupt:
        return 0
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "list":
            if args.project == "action-ci-php":
                _print_cases(_select_ci(args))
            else:
                _print_cases(_select(args))
            return 0
        if args.command == "run":
            return _run(args)
        if args.command == "check":
            return _check(args.project)
        if args.command in ("setup", "teardown"):
            return _setup(args, teardown=args.command == "teardown")
        return _sinkhole(args)
    except (TargetRefused, OutOfScope, Unavailable) as e:
        print(f"refused: {e}", file=sys.stderr)
        return EXIT_REFUSED
    except RestoreFailed as e:
        print(f"RESTORE FAILED, the organization differs from its snapshot: {e}", file=sys.stderr)
        return EXIT_ERRORS


if __name__ == "__main__":
    raise SystemExit(main())
