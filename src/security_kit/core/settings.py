"""Settings read from `KIT_*` environment variables; nested fields use `__` (`KIT_ORG_A__VIEWER__TOKEN`)."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

LOCKOUT_HARD_CAP = 6
RATE_LIMIT_HARD_CAP = 12
RETRY_HARD_CAP = 3
REQUESTS_PER_SECOND_CAP = 10.0
REQUEST_BUDGET_CAP = 5000
SANDBOX_PROJECT = "pentest-sandbox"


class Account(BaseModel):
    """A provisioned person: an API token for most cases; e-mail and password only for the session cases."""

    model_config = ConfigDict(frozen=True)

    token: SecretStr | None = None
    email: str | None = None
    password: SecretStr | None = None


class OrgAccounts(BaseModel):
    """One account per role in the organization under test; a missing role skips the cases that need it."""

    model_config = ConfigDict(frozen=True)

    owner: Account | None = None
    admin: Account | None = None
    maintainer: Account | None = None
    deployer: Account | None = None
    developer: Account | None = None
    viewer: Account | None = None
    teamless: Account | None = None


class LimitedTokens(BaseModel):
    """Tokens provisioned with a narrower scope or reach than their owner's role; the kit never mints one."""

    model_config = ConfigDict(frozen=True)

    maintainer_read: SecretStr | None = None
    maintainer_write: SecretStr | None = None
    maintainer_release: SecretStr | None = None
    maintainer_admin: SecretStr | None = None
    owner_read: SecretStr | None = None
    owner_write: SecretStr | None = None
    owner_release: SecretStr | None = None
    owner_admin: SecretStr | None = None
    developer_all: SecretStr | None = None
    viewer_all: SecretStr | None = None
    owner_project: SecretStr | None = None
    owner_app: SecretStr | None = None
    dual_org: SecretStr | None = None
    revoked: SecretStr | None = None


class WorldIds(BaseModel):
    """Ids the kit would otherwise discover; set them to pin the fixtures a run uses."""

    model_config = ConfigDict(frozen=True)

    organization: str | None = None
    project: str | None = None
    hidden_project: str | None = None
    app: str | None = None
    other_app: str | None = None
    other_project: str | None = None
    team: str | None = None
    job: str | None = None
    freeze: str | None = None
    invitation: str | None = None
    approval: str | None = None
    deployment: str | None = None


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="KIT_",
        env_nested_delimiter="__",
        extra="forbid",
        frozen=True,
    )

    api_url: HttpUrl
    web_url: HttpUrl | None = None
    environment: Literal["local", "dev", "staging", "cloud"]
    allowed_hosts: list[str] = Field(min_length=1)
    denied_hosts: list[str] = Field(default_factory=list)
    throwaway_hosts: list[str] = Field(default_factory=list)
    shared_hosts: list[str] = Field(default_factory=list)
    org_scope: str | None = None
    sandbox_project: str = SANDBOX_PROJECT
    sandbox_team: str | None = None
    org_writes: bool = False
    sandbox_throwaway: bool = False
    invite_email: str | None = None

    requests_per_second: float = Field(default=2.0, gt=0, le=REQUESTS_PER_SECOND_CAP)
    max_requests: int = Field(default=1500, ge=1, le=REQUEST_BUDGET_CAP)
    max_retries: int = Field(default=1, ge=0, le=RETRY_HARD_CAP)
    timeout_seconds: float = Field(default=20.0, gt=0, le=120)
    lockout_attempts: int = Field(default=LOCKOUT_HARD_CAP, ge=1, le=LOCKOUT_HARD_CAP)
    rate_limit_attempts: int = Field(default=RATE_LIMIT_HARD_CAP, ge=1, le=RATE_LIMIT_HARD_CAP)

    org_a: OrgAccounts = Field(default_factory=OrgAccounts)
    dual: Account | None = None
    lockout_account: Account | None = None
    tokens: LimitedTokens = Field(default_factory=LimitedTokens)
    ids_a: WorldIds = Field(default_factory=WorldIds)
    ids_b: WorldIds = Field(default_factory=WorldIds)
    accounts: dict[str, Account] = Field(default_factory=dict)
    named_ids: dict[str, str] = Field(default_factory=dict)

    sweep_job_id: str | None = None
    outsider_email: str | None = None
    expired_invitation_id: str | None = None
    canaries: list[SecretStr] = Field(default_factory=list)
    sinkhole_url: HttpUrl | None = None
    fixture_repo_url: str | None = None
    fixture_repo_url_2: str | None = None
    sandbox_fixtures: bool = False
    payloads_dir: Path | None = None
