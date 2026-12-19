"""Outcomes for the Action CI PHP cases."""

from __future__ import annotations

from collections.abc import Iterable

from security_kit.core.http import Reply
from security_kit.core.models import Exchange, Outcome, Status


def outcome(status: Status, detail: str, evidence: Iterable[Reply | Exchange] = ()) -> Outcome:
    exchanges = [e.exchange if isinstance(e, Reply) else e for e in evidence]
    return Outcome(status=status, detail=detail, evidence=exchanges)


def passed(detail: str, evidence: Iterable[Reply | Exchange] = ()) -> Outcome:
    return outcome(Status.passed, detail, evidence)


def failed(detail: str, evidence: Iterable[Reply | Exchange] = ()) -> Outcome:
    return outcome(Status.failed, detail, evidence)
