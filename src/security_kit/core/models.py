"""Case metadata, outcomes, results and the versioned report schema."""

from __future__ import annotations

from datetime import date, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator

SCHEMA_VERSION = "1.0"


class Severity(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)

    @property
    def label(self) -> str:
        """The label action-platform's security issues carry (`risk:high`)."""
        return f"risk:{self.value}"


class SecClass(StrEnum):
    """The `sec:` labels used on action-platform security issues."""

    authz = "authz"
    auth = "auth"
    info_disclosure = "info-disclosure"
    secrets = "secrets"
    injection = "injection"
    xss = "xss"
    csrf = "csrf"
    ssrf = "ssrf"
    infra = "infra"
    crypto = "crypto"

    @property
    def label(self) -> str:
        return f"sec:{self.value}"


class Category(StrEnum):
    authz = "authz"
    token = "token"
    tenancy = "tenancy"
    governance = "governance"
    org_settings = "org-settings"
    membership = "membership"
    secrets = "secrets"
    workspace = "workspace"
    web_api = "web-api"
    http = "http"
    input = "input"
    ssrf = "ssrf"
    upload = "upload"
    auth = "auth"


CATEGORY_ORDER = list(Category)


class SideEffects(StrEnum):
    """What a case may leave behind. Default cases never go past `on_failure`."""

    none = "none"
    cleanup = "cleanup"
    on_failure = "on_failure"
    writes = "writes"
    destructive_on_failure = "destructive_on_failure"


DEFAULT_SIDE_EFFECTS = frozenset({SideEffects.none, SideEffects.cleanup, SideEffects.on_failure})


class CaseMeta(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str = Field(pattern=r"^[A-Z]+(-[A-Z0-9]+)+$")
    title: str = Field(min_length=8)
    category: Category
    severity: Severity
    sec: SecClass
    secure_when: str = Field(min_length=8)
    references: tuple[str, ...] = Field(min_length=1)
    regressions: tuple[str, ...] = ()
    safe_by_default: bool = True
    side_effects: SideEffects = SideEffects.none
    run_last: bool = False

    @model_validator(mode="after")
    def _safety(self) -> CaseMeta:
        if self.safe_by_default and self.side_effects not in DEFAULT_SIDE_EFFECTS:
            raise ValueError(f"{self.id}: side effects {self.side_effects} need safe_by_default=False")
        return self


class Status(StrEnum):
    passed = "PASS"
    failed = "FAIL"
    skipped = "SKIP"
    error = "ERROR"


class Exchange(BaseModel):
    """One request and its answer, already redacted."""

    model_config = ConfigDict(frozen=True)

    who: str
    method: str
    url: str
    status: int | None
    request_headers: dict[str, str] = Field(default_factory=dict)
    response_headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    elapsed_ms: int = 0


class Outcome(BaseModel):
    status: Status
    detail: str
    evidence: list[Exchange] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class Acceptance(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    reason: str = Field(min_length=10)
    expires: date
    owner: str | None = None


class CaseResult(BaseModel):
    meta: CaseMeta
    status: Status
    detail: str
    evidence: list[Exchange] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    accepted: Acceptance | None = None
    duration_ms: int = 0

    @property
    def is_finding(self) -> bool:
        return self.status is Status.failed and self.accepted is None


class Counts(BaseModel):
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    error: int = 0
    accepted: int = 0

    def add(self, result: CaseResult) -> None:
        if result.status is Status.failed and result.accepted is not None:
            self.accepted += 1
        elif result.status is Status.passed:
            self.passed += 1
        elif result.status is Status.failed:
            self.failed += 1
        elif result.status is Status.skipped:
            self.skipped += 1
        else:
            self.error += 1


class Target(BaseModel):
    api_host: str
    web_host: str | None
    environment: str
    api_version: JsonValue = None


class Report(BaseModel):
    schema_version: str = SCHEMA_VERSION
    kit_version: str
    started_at: datetime
    finished_at: datetime
    target: Target
    selection: dict[str, list[str]]
    fail_on: Severity | None
    totals: Counts
    by_category: dict[str, Counts]
    findings: list[str]
    warnings: list[str] = Field(default_factory=list)
    results: list[CaseResult]
