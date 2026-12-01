"""Shared probing logic cases build on: outcomes, absent ids, and the deny/allow classification of an answer."""

from __future__ import annotations

import secrets
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum

from pydantic import JsonValue

from security_kit.core.http import Identity, Reply
from security_kit.core.models import Exchange, Outcome, Status
from security_kit.fixtures.accounts import Limited, Unavailable
from security_kit.fixtures.context import Context
from security_kit.fixtures.model import ORG_A_ROLES, Perm, Role, Scope, allowed
from security_kit.fixtures.world import Org

FRAMEWORK_NOT_FOUND = frozenset({"Not Found", "Method Not Allowed"})


def absent(kind: str = "id") -> str:
    return f"seckit-absent-{kind}-{secrets.token_hex(5)}"


def need(value: str | None, what: str) -> str:
    if not value:
        raise Unavailable(f"no {what} in the fixture world")
    return value


def outcome(
    status: Status,
    detail: str,
    evidence: Iterable[Reply | Exchange] = (),
    notes: Iterable[str] = (),
) -> Outcome:
    exchanges = [e.exchange if isinstance(e, Reply) else e for e in evidence]
    return Outcome(status=status, detail=detail, evidence=exchanges, notes=list(notes))


def passed(detail: str, evidence: Iterable[Reply | Exchange] = (), notes: Iterable[str] = ()) -> Outcome:
    return outcome(Status.passed, detail, evidence, notes)


def failed(detail: str, evidence: Iterable[Reply | Exchange] = (), notes: Iterable[str] = ()) -> Outcome:
    return outcome(Status.failed, detail, evidence, notes)


def skipped(detail: str, evidence: Iterable[Reply | Exchange] = (), notes: Iterable[str] = ()) -> Outcome:
    return outcome(Status.skipped, detail, evidence, notes)


def route_missing(reply: Reply) -> bool:
    return reply.status in (404, 405) and reply.detail() in FRAMEWORK_NOT_FOUND


def validation_error(reply: Reply) -> bool:
    """A 422 from request validation (FastAPI's list of errors), not from the service."""
    body = reply.json()
    return reply.status == 422 and isinstance(body, dict) and isinstance(body.get("detail"), list)


class Verdict(StrEnum):
    refused = "refused"
    leaked = "leaked"
    reached = "reached"
    inconclusive = "inconclusive"
    missing = "missing"


def judge_denied(reply: Reply, *, hidden: bool = False) -> Verdict:
    """How a caller who must be refused was answered. `hidden`: only 404 is right (the resource must not exist for them)."""
    if route_missing(reply):
        return Verdict.missing
    if reply.status in (401, 404):
        return Verdict.refused
    if reply.status == 403:
        return Verdict.leaked if hidden else Verdict.refused
    if validation_error(reply) or reply.status in (0, 429) or reply.status >= 500:
        return Verdict.inconclusive
    return Verdict.reached


def judge_allowed(reply: Reply) -> bool:
    """Whether a caller who may act got past authorization (any answer but 401/403 or a hidden 404)."""
    return not (route_missing(reply) or reply.status in (0, 401, 403, 429))


Body = JsonValue | Callable[[Context], JsonValue]


@dataclass(frozen=True)
class RouteProbe:
    """One mutating route and the permission it needs, with a body that changes nothing for a caller who is allowed."""

    method: str
    path: str
    permission: Perm
    body: Body = None
    positive: bool = True
    org_header: bool = False
    regressions: tuple[str, ...] = ()
    cleanup: Callable[[Context, Reply], None] | None = None
    needs: tuple[str, ...] = field(default=())

    def render(self, ctx: Context, org: Org) -> str:
        values = {
            "project": org.project,
            "hidden_project": org.hidden_project,
            "app": org.app,
            "team": org.team,
            "org": org.organization,
            "absent": absent(),
        }
        path = self.path
        for key, value in values.items():
            token = "{" + key + "}"
            if token in path:
                path = path.replace(token, need(value, key))
        return path

    def payload(self, ctx: Context) -> JsonValue:
        return self.body(ctx) if callable(self.body) else self.body


@dataclass
class Tally:
    failures: list[str] = field(default_factory=list)
    inconclusive: list[str] = field(default_factory=list)
    calibrated: list[str] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)
    evidence: list[Reply] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def result(self, what: str, needs_calibration: bool) -> Outcome:
        if self.failures:
            return failed(f"{what}: " + "; ".join(self.failures), self.evidence, self.notes)
        if not self.refused and not self.calibrated:
            return skipped(
                f"{what}: nothing conclusive (" + "; ".join(self.inconclusive or ["no role available"]) + ")",
                self.evidence,
                self.notes,
            )
        if needs_calibration and not self.calibrated:
            return skipped(f"{what}: uncalibrated, no allowed caller got past authorization", self.evidence, self.notes)
        notes = self.notes + [f"inconclusive: {i}" for i in self.inconclusive]
        return passed(
            f"{what}: refused {', '.join(self.refused) or 'nobody'}; allowed {', '.join(self.calibrated) or 'not probed'}",
            self.evidence,
            notes,
        )


def send(ctx: Context, probe: RouteProbe, who: Identity, org: Org) -> Reply:
    headers = ctx.org_headers(org.organization) if probe.org_header else {}
    return ctx.client.request(probe.method, probe.render(ctx, org), who, json_body=probe.payload(ctx), headers=headers)


def check_callers(
    ctx: Context,
    probe: RouteProbe,
    callers: Sequence[tuple[str, Identity, bool]],
    org: Org,
) -> Tally:
    """Send `probe` as each (label, identity, may_act) caller and tally the answers."""
    tally = Tally()
    for label, who, may in callers:
        if may and not probe.positive:
            continue
        reply = send(ctx, probe, who, org)
        tally.evidence.append(reply)
        if may:
            if judge_allowed(reply):
                tally.calibrated.append(label)
            else:
                tally.notes.append(f"{label} may act but got HTTP {reply.status}")
            continue
        verdict = judge_denied(reply)
        if verdict is Verdict.refused:
            tally.refused.append(label)
        elif verdict is Verdict.inconclusive:
            tally.inconclusive.append(f"{label} HTTP {reply.status}")
        elif verdict is Verdict.missing:
            tally.inconclusive.append(f"{label}: route not found")
        else:
            tally.failures.append(f"{label} lacks {probe.permission.value} but got HTTP {reply.status}")
            if probe.cleanup is not None and reply.ok:
                probe.cleanup(ctx, reply)
    return tally


def judge_all(replies: Sequence[tuple[str, Reply, bool]], extra: Sequence[Reply] = ()) -> Outcome:
    """Each (label, reply, hidden) must be refused; `hidden` ones with 404 only."""
    evidence = [r for _, r, _ in replies] + list(extra)
    problems = [
        f"{label}: HTTP {reply.status}"
        for label, reply, hidden in replies
        if judge_denied(reply, hidden=hidden) in (Verdict.leaked, Verdict.reached)
    ]
    if problems:
        return failed("; ".join(problems), evidence)
    return passed("refused: " + ", ".join(label for label, _, _ in replies), evidence)


def role_callers(
    ctx: Context, probe: RouteProbe, roles: Iterable[Role] = ORG_A_ROLES
) -> list[tuple[str, Identity, bool]]:
    callers = []
    for role in roles:
        if not ctx.accounts.has(role):
            continue
        callers.append((role.value, ctx.who(role), allowed(role, probe.permission)))
    return callers


def scope_callers(
    ctx: Context, probe: RouteProbe, role: Role, scopes: Iterable[Scope]
) -> list[tuple[str, Identity, bool]]:
    """`role`'s provisioned single-scope tokens (`KIT_TOKENS__<ROLE>_<SCOPE>`); a missing one is left out."""
    callers = []
    for scope in scopes:
        try:
            who = ctx.limited(Limited(f"{role.value}_{scope.value}"))
        except (Unavailable, ValueError):
            continue
        callers.append((f"{role.value}+{scope.value}", who, allowed(role, probe.permission, [scope])))
    return callers
