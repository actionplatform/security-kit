from __future__ import annotations

from pathlib import Path

import pytest

from security_kit.core.models import Status
from security_kit.fixtures.context import registry
from tests.conftest import Build
from tests.fake import FakePlatform
from tests.scenarios import SCENARIOS

IDS = sorted(r.meta.id for r in registry.all())


def test_every_case_has_a_scenario() -> None:
    assert set(SCENARIOS) == set(IDS)


def _payloads(tmp: Path) -> None:
    (tmp / "sqli.txt").write_text("' OR 1=1--\n", encoding="utf-8")
    (tmp / "xss.txt").write_text("<svg onload=1>\n", encoding="utf-8")


def _run(case_id: str, vulnerable: bool, build: Build, tmp_path: Path) -> tuple[Status, str]:
    _payloads(tmp_path)
    fake = FakePlatform()
    secure, broken = SCENARIOS[case_id]
    (broken if vulnerable else secure)(fake)
    ctx = build(fake)
    ctx.client.policy.throwaway = not registry.get(case_id).meta.safe_by_default
    outcome = registry.get(case_id).run(ctx)
    return outcome.status, outcome.detail


@pytest.mark.parametrize("case_id", IDS)
def test_secure_target_passes(case_id: str, build: Build, tmp_path: Path) -> None:
    status, detail = _run(case_id, False, build, tmp_path)
    assert status is Status.passed, detail


@pytest.mark.parametrize("case_id", IDS)
def test_vulnerable_target_fails(case_id: str, build: Build, tmp_path: Path) -> None:
    status, detail = _run(case_id, True, build, tmp_path)
    assert status is Status.failed, detail
