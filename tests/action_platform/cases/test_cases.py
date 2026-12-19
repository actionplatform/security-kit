from __future__ import annotations

from pathlib import Path

import pytest

from security_kit.core.models import Status
from security_kit.projects.action_platform.fixtures.context import registry
from tests.action_platform.conftest import Build
from tests.action_platform.fake import FakePlatform, static
from tests.action_platform.scenarios import SCENARIOS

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


def test_anonymous_accepts_404_only_on_the_legacy_route(build: Build) -> None:
    fake = FakePlatform()
    fake.on("GET", r"^/api/apps$", static(404, text="<html>not found</html>"))
    fake.on("GET", r"^/api/v1/projects$", static(404, text="<html>not found</html>"))
    outcome = registry.get("AUTH-ANONYMOUS").run(build(fake))
    assert outcome.status is Status.failed, outcome.detail


@pytest.mark.parametrize(
    ("push", "job", "expected"),
    [
        (static(409, {"detail": "main is protected"}), None, Status.passed),
        (static(202, {"job": "job-push"}), static(200, {"status": "queued"}), Status.skipped),
        (static(202, {"job": "job-push"}), static(200, {"status": "failed", "error": "bad bundle"}), Status.skipped),
        (
            static(202, {"job": "job-push"}),
            static(200, {"status": "failed", "error": "unprotected worker crashed"}),
            Status.skipped,
        ),
        (
            static(202, {"job": "job-push"}),
            static(200, {"status": "failed", "error": "'main' is a protected branch"}),
            Status.passed,
        ),
        (static(200, {}), None, Status.failed),
    ],
)
def test_push_protected_follows_the_job(push, job, expected, build: Build) -> None:
    fake = FakePlatform()
    fake.on("POST", r"^/api/v1/projects/proj-a/apps/app-a/push$", push)
    if job is not None:
        fake.on("GET", r"^/api/v1/jobs/job-push$", job)
    outcome = registry.get("WS-PUSH-PROTECTED").run(build(fake))
    assert outcome.status is expected, outcome.detail


def test_push_protected_stops_polling_after_five_reads(build: Build) -> None:
    fake = FakePlatform()
    fake.on("POST", r"^/api/v1/projects/proj-a/apps/app-a/push$", static(202, {"job": "job-push"}))
    fake.on("GET", r"^/api/v1/jobs/job-push$", static(200, {"status": "running"}))
    outcome = registry.get("WS-PUSH-PROTECTED").run(build(fake))
    assert outcome.status is Status.skipped, outcome.detail
    polls = [e for e in outcome.evidence if e.url.endswith("/api/v1/jobs/job-push")]
    assert len(polls) == 5 * 3
