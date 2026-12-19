"""Shared probing logic cases build on: outcomes, absent ids, and the deny/allow classification of an answer."""

from __future__ import annotations

import secrets
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum

from pydantic import JsonValue

from security_kit.core.http import Identity, Reply
from security_kit.core.models import Exchange, Outcome, Status
from security_kit.projects.action_platform.fixtures.accounts import Limited, Unavailable
from security_kit.projects.action_platform.fixtures.context import Context
from security_kit.projects.action_platform.fixtures.model import (
    ORG_A_ROLES,
    REACHES_MAIN_PROJECT,
    Perm,
    Role,
    Scope,
    allowed,
)
from security_kit.projects.action_platform.fixtures.world import Org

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


def api_shaped(reply: Reply) -> bool:
    """An answer from the API itself (a JSON object), not a proxy or WAF page."""
    return isinstance(reply.json(), dict)


def api_answer(reply: Reply) -> bool:
    """A body the API itself sent back: a JSON object or list, or nothing at all with 204."""
    if reply.status == 204 and not reply.text.strip():
        return True
    return isinstance(reply.json(), dict | list)


def judge_denied(reply: Reply, *, hidden: bool = False, reaches: bool = False) -> Verdict:
    """How a caller who must be refused was answered.

    `hidden`: the resource must not exist for them, so only 404 is right. `reaches`: they reach the
    resource and lack only the permission, so the docs promise 403, and a 404 cannot be told apart
    from a handler that never checked.
    """
    if route_missing(reply):
        return Verdict.missing
    if reply.status in (401, 403, 404) and not api_shaped(reply):
        return Verdict.inconclusive
    if reply.status == 401:
        return Verdict.refused
    if reply.status == 404:
        return Verdict.inconclusive if reaches else Verdict.refused
    if reply.status == 403:
        return Verdict.leaked if hidden else Verdict.refused
    if validation_error(reply) or reply.status in (0, 429) or reply.status >= 500:
        return Verdict.inconclusive
    return Verdict.reached


def judge_allowed(reply: Reply) -> bool:
    """Whether a caller who may act got past authorization: an API answer other than 401, 403, 429 or a server error."""
    if not api_answer(reply) or route_missing(reply):
        return False
    return reply.status not in (0, 401, 403, 429) and reply.status < 500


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


Caller = tuple[str, Identity, bool, bool]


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


def check_callers(ctx: Context, probe: RouteProbe, callers: Sequence[Caller], org: Org) -> Tally:
    """Send `probe` as each (label, identity, may_act, reaches) caller and tally the answers."""
    tally = Tally()
    for label, who, may, reach in callers:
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
        verdict = judge_denied(reply, reaches=reach)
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
    """Each (label, reply, hidden) must be refused, `hidden` ones with 404 only; an answer that cannot be judged makes the case a skip, never a pass."""
    evidence = [r for _, r, _ in replies] + list(extra)
    verdicts = [(label, reply, judge_denied(reply, hidden=hidden)) for label, reply, hidden in replies]
    problems = [f"{label}: HTTP {r.status}" for label, r, v in verdicts if v in (Verdict.leaked, Verdict.reached)]
    if problems:
        return failed("; ".join(problems), evidence)
    unclear = [f"{label}: HTTP {r.status}" for label, r, v in verdicts if v in (Verdict.inconclusive, Verdict.missing)]
    if unclear:
        return skipped("inconclusive: " + "; ".join(unclear), evidence)
    return passed("refused: " + ", ".join(label for label, _, _ in replies), evidence)


def reaches(probe: RouteProbe, role: Role) -> bool:
    """Whether `role` reaches what `probe` targets: every member reaches the organization, only teamed roles the sandbox project."""
    if "{project}" in probe.path or "{app}" in probe.path:
        return role in REACHES_MAIN_PROJECT
    return True


def role_callers(ctx: Context, probe: RouteProbe, roles: Iterable[Role] = ORG_A_ROLES) -> list[Caller]:
    callers = []
    for role in roles:
        if not ctx.accounts.has(role):
            continue
        callers.append((role.value, ctx.who(role), allowed(role, probe.permission), reaches(probe, role)))
    return callers


def scope_callers(ctx: Context, probe: RouteProbe, role: Role, scopes: Iterable[Scope]) -> list[Caller]:
    """`role`'s provisioned single-scope tokens (`KIT_TOKENS__<ROLE>_<SCOPE>`); a missing one is left out."""
    callers = []
    for scope in scopes:
        try:
            who = ctx.limited(Limited(f"{role.value}_{scope.value}"))
        except (Unavailable, ValueError):
            continue
        callers.append(
            (f"{role.value}+{scope.value}", who, allowed(role, probe.permission, [scope]), reaches(probe, role))
        )
    return callers
