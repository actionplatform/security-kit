from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from security_kit.core.models import Status
from security_kit.core.redact import Redactor
from security_kit.core.settings import Settings
from security_kit.projects.action_ci_php.fixtures.accounts import Accounts
from security_kit.projects.action_ci_php.fixtures.context import Context, registry
from security_kit.runner.engine import load_cases
from tests.action_ci_php.fake import ADMIN, HOST, USER, FakeCi
from tests.action_ci_php.scenarios import FLAWS

load_cases("action-ci-php")

DOCS = Path(__file__).resolve().parent.parent.parent / "docs" / "cases" / "action-ci-php"
IDS = sorted(r.meta.id for r in registry.all())


def settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "api_url": f"https://{HOST}",
        "environment": "dev",
        "allowed_hosts": [HOST],
        "requests_per_second": 10,
        "accounts": {
            "admin": {"email": ADMIN[0], "password": ADMIN[1]},
            "user": {"email": USER[0], "password": USER[1]},
        },
        "named_ids": {"project": "7"},
    }
    values.update(overrides)
    return Settings.model_validate(values)


def context(fake: FakeCi, config: Settings) -> Context:
    from security_kit.core.http import Client

    redactor = Redactor()
    client = Client(config, redactor, transport=httpx.MockTransport(fake), sleep=lambda _: None)
    return Context(config, client, Accounts(client, config), redactor)


def run(case_id: str, flaws: frozenset[str]) -> tuple[Status, str]:
    ctx = context(FakeCi(flaws), settings())
    try:
        result = registry.get(case_id).run(ctx)
    finally:
        ctx.client.close()
    return result.status, result.detail


def test_every_case_has_a_scenario() -> None:
    assert set(FLAWS) == set(IDS)


def test_every_case_is_documented() -> None:
    text = "".join(path.read_text(encoding="utf-8") for path in DOCS.glob("*.md"))
    for case_id in IDS:
        assert f"`{case_id}`" in text, case_id


@pytest.mark.parametrize("case_id", IDS)
def test_secure_target_passes(case_id: str) -> None:
    status, detail = run(case_id, frozenset())
    assert status is Status.passed, detail


@pytest.mark.parametrize("case_id", IDS)
def test_vulnerable_target_fails(case_id: str) -> None:
    status, detail = run(case_id, FLAWS[case_id])
    assert status is Status.failed, detail


def test_a_case_needing_an_account_skips_without_one() -> None:
    from security_kit.core.errors import Unavailable

    ctx = context(FakeCi(), settings(accounts={}))
    with pytest.raises(Unavailable):
        registry.get("CIPHP-CSRF-POST").run(ctx)


def test_a_case_needing_the_project_id_skips_without_it() -> None:
    from security_kit.core.errors import Unavailable

    ctx = context(FakeCi(), settings(named_ids={}))
    with pytest.raises(Unavailable):
        registry.get("CIPHP-WEBHOOK-UNSIGNED").run(ctx)


def test_the_kit_never_carries_a_cookie_between_identities() -> None:
    fake = FakeCi()
    ctx = context(fake, settings())
    ctx.accounts.who("admin")
    anonymous = ctx.client.request("GET", "/project/view/1")
    assert anonymous.status == 302
    ctx.client.close()
