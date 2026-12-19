from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path

import httpx
import pytest

from security_kit.core.http import Client
from security_kit.core.redact import Redactor
from security_kit.core.settings import Settings
from security_kit.projects.action_platform.fixtures.accounts import Accounts
from security_kit.projects.action_platform.fixtures.context import Context
from security_kit.projects.action_platform.fixtures.model import ORG_A_ROLES, Role, Scope
from security_kit.projects.action_platform.fixtures.world import discover
from security_kit.runner.engine import load_cases
from tests.action_platform.fake import A_ORG, API, EMAIL, LOCK_EMAIL, PASSWORD, SINK, WEB, FakePlatform

load_cases()

ALL = [Scope.read, Scope.write, Scope.release, Scope.admin]


def base_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "api_url": f"https://{API}",
        "web_url": f"https://{WEB}",
        "environment": "dev",
        "allowed_hosts": [API, WEB, SINK],
        "throwaway_hosts": [API, WEB, SINK],
        "requests_per_second": 10,
    }
    values.update(overrides)
    return Settings.model_validate(values)


def provisioned(fake: FakePlatform, tmp: Path | None = None) -> Settings:
    accounts = {
        role.value: {
            "token": fake.issue(role, ALL),
            "email": EMAIL.format(role=role.value),
            "password": PASSWORD.format(role=role.value),
        }
        for role in ORG_A_ROLES
    }
    revoked = fake.issue(Role.viewer, [Scope.read])
    fake.revoke(revoked)
    tokens = {
        f"{role.value}_{scope.value}": fake.issue(role, [scope])
        for role in (Role.maintainer, Role.owner)
        for scope in ALL
    }
    tokens |= {
        "developer_all": fake.issue(Role.developer, ALL),
        "viewer_all": fake.issue(Role.viewer, ALL),
        "owner_project": fake.issue(Role.owner, ALL, project="proj-a"),
        "owner_app": fake.issue(Role.owner, [Scope.read], app="app-a"),
        "dual_org": fake.issue(Role.dual, [Scope.read], org=A_ORG),
        "revoked": revoked,
    }
    return base_settings(
        org_a=accounts,
        lockout_account={"email": LOCK_EMAIL, "password": PASSWORD.format(role="lockout")},
        tokens=tokens,
        ids_b={
            "organization": "org-b",
            "project": "proj-b",
            "app": "app-b",
            "team": "team-b",
            "job": "job-b",
            "approval": "appr-b",
        },
        org_scope="org-a",
        sandbox_team="team-a",
        sweep_job_id="sweep-1",
        expired_invitation_id="inv-expired",
        outsider_email="outsider@seckit.test",
        canaries=["canary-value-123456"],
        sinkhole_url=f"https://{SINK}",
        payloads_dir=str(tmp) if tmp else None,
    )


Build = Callable[[FakePlatform], Context]


def context_for(fake: FakePlatform, settings: Settings) -> Context:
    redactor = Redactor()
    client = Client(settings, redactor, transport=httpx.MockTransport(fake), sleep=lambda _: None)
    accounts = Accounts(client, settings)
    return Context(settings, client, accounts, discover(client, accounts, settings), redactor)


@pytest.fixture
def build(tmp_path: Path) -> Iterator[Build]:
    made: list[Context] = []

    def make(fake: FakePlatform) -> Context:
        ctx = context_for(fake, provisioned(fake, tmp_path))
        made.append(ctx)
        return ctx

    yield make
    for ctx in made:
        ctx.client.close()
