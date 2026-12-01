"""Accepted risks: a TOML file of case ids, each with a reason and an expiry date after which the finding counts again."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from pydantic import TypeAdapter

from security_kit.core.models import Acceptance

ENTRIES: TypeAdapter[list[Acceptance]] = TypeAdapter(list[Acceptance])


@dataclass
class Baseline:
    entries: dict[str, Acceptance] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def accepts(self, case_id: str) -> Acceptance | None:
        return self.entries.get(case_id)


def load_baseline(path: Path | None, today: date) -> Baseline:
    if path is None:
        return Baseline()
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    entries = ENTRIES.validate_python(raw.get("accepted", []))
    baseline = Baseline()
    for entry in entries:
        if entry.expires < today:
            baseline.warnings.append(
                f"baseline entry {entry.id} expired on {entry.expires.isoformat()}: its finding counts again"
            )
            continue
        baseline.entries[entry.id] = entry
    return baseline
