from __future__ import annotations

import json
from datetime import UTC, date, datetime
from pathlib import Path

import httpx
import pytest

from security_kit.core.baseline import load_baseline
from security_kit.core.guard import TargetRefused, check_target, check_url
from security_kit.core.http import ANONYMOUS, Client, Identity
from security_kit.core.models import (
    CaseMeta,
    CaseResult,
    Category,
    Outcome,
    Report,
    SecClass,
    Severity,
    SideEffects,
    Status,
    Target,
)
from security_kit.core.redact import MASK, Redactor, shapes
from security_kit.core.registry import Registry
from security_kit.core.report import (
    EXIT_CLEAN,
    EXIT_ERRORS,
    EXIT_FINDINGS,
    build_report,
    exit_code,
    to_json,
    to_markdown,
)
from security_kit.core.scope import ABSENT, BudgetExhausted, OutOfScope, RequestPolicy
from security_kit.core.settings import Settings
from security_kit.projects.action_platform.cases.input import QUOTES
from tests.action_platform.conftest import base_settings

PLAYGROUND = "e301bf93-346f-471a-88be-2fd50d50ce74"
CLOUD = "shared.example.com"


def cloud_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "api_url": f"https://{CLOUD}",
        "web_url": None,
        "environment": "cloud",
        "allowed_hosts": [CLOUD],
        "shared_hosts": [CLOUD],
        "org_scope": PLAYGROUND,
    }
    values.update(overrides)
    return base_settings(**values)


def meta(case_id: str = "X-ONE", **overrides: object) -> CaseMeta:
    values: dict[str, object] = {
        "id": case_id,
        "title": "a test case title",
        "category": Category.authz,
        "severity": Severity.high,
        "sec": SecClass.authz,
        "secure_when": "it is refused",
        "references": ("WSTG-ATHZ-02",),
    }
    values.update(overrides)
    return CaseMeta.model_validate(values)


class TestGuard:
    def test_allowlisted_dev_host_passes(self) -> None:
        assert check_target(base_settings()) == ["api.seckit.test", "web.seckit.test"]

    def test_host_outside_allowlist_is_refused(self) -> None:
        with pytest.raises(TargetRefused, match="not in KIT_ALLOWED_HOSTS"):
            check_url("https://elsewhere.test/x", base_settings())

    @pytest.mark.parametrize("host", ["platform.stackin.io", "api.stackin.io"])
    def test_stackin_is_never_allowed(self, host: str) -> None:
        with pytest.raises(TargetRefused, match="denied"):
            check_target(
                base_settings(api_url=f"https://{host}", allowed_hosts=[host], shared_hosts=[CLOUD], web_url=None)
            )

    def test_user_denylist_wins_over_allowlist(self) -> None:
        with pytest.raises(TargetRefused):
            check_target(base_settings(denied_hosts=["seckit.test"]))

    def test_cloud_needs_the_playground_scope(self) -> None:
        with pytest.raises(TargetRefused, match="shared instance"):
            check_target(cloud_settings(org_scope=None))
        with pytest.raises(TargetRefused, match="shared instance"):
            check_target(cloud_settings(org_scope="another-org"))
        assert check_target(cloud_settings()) == [CLOUD]

    def test_throwaway_needs_acknowledgement_and_disposable_host(self) -> None:
        with pytest.raises(TargetRefused, match="i-understand"):
            check_target(base_settings(), throwaway=True)
        with pytest.raises(TargetRefused, match="THROWAWAY_HOSTS"):
            check_target(base_settings(throwaway_hosts=[]), throwaway=True, acknowledged=True)
        assert check_target(base_settings(), throwaway=True, acknowledged=True)

    def test_throwaway_never_on_cloud(self) -> None:
        with pytest.raises(TargetRefused, match="never run there"):
            check_target(cloud_settings(throwaway_hosts=[CLOUD]), throwaway=True, acknowledged=True)

    def test_sandbox_throwaway_on_cloud_needs_the_opt_in_and_acknowledgement(self) -> None:
        with pytest.raises(TargetRefused, match="i-understand"):
            check_target(cloud_settings(sandbox_throwaway=True), throwaway=True)
        assert check_target(cloud_settings(sandbox_throwaway=True), throwaway=True, acknowledged=True) == [CLOUD]


class TestPolicy:
    def scoped(self) -> RequestPolicy:
        policy = RequestPolicy(max_requests=100, scoped=True, organization=PLAYGROUND, sandbox_name="pentest-sandbox")
        policy.sandbox_projects.add("sandbox")
        policy.sandbox_apps.add("app")
        policy.foreign.add("other-org-project")
        return policy

    def test_writes_stay_in_the_sandbox(self) -> None:
        policy = self.scoped()
        policy.check("POST", "/api/v1/projects/sandbox/apps/app/checkout", {}, {}, None, False)
        policy.check("DELETE", "/api/v1/invitations/seckit-absent-id-1", None, {}, None, False)
        policy.check("PUT", "/api/v1/approval-policies?project=sandbox", {}, {}, None, False)
        for method, path, body in (
            ("POST", "/api/v1/teams", {"name": "x"}),
            ("PUT", "/api/v1/settings/timezone", {"timezone": "UTC"}),
            ("POST", "/api/v1/projects/other/apps", {}),
            ("POST", "/api/v1/projects/sandbox/apps/foreign-app/checkout", {}),
            ("POST", "/api/v1/freezes", {"project_id": None}),
            ("POST", "/api/v1/projects", {"name": "pentest-sandbox"}),
        ):
            with pytest.raises(OutOfScope):
                policy.check(method, path, body, {}, None, False)

    def test_provisioning_creates_only_the_sandbox(self) -> None:
        policy = self.scoped()
        policy.provisioning = True
        policy.check("POST", "/api/v1/projects", {"name": "pentest-sandbox"}, {}, None, False)
        with pytest.raises(OutOfScope):
            policy.check("POST", "/api/v1/projects", {"name": "anything"}, {}, None, False)

    def test_reads_of_other_projects_are_refused(self) -> None:
        policy = self.scoped()
        policy.check("GET", "/api/v1/projects", None, {}, None, False)
        policy.check("GET", "/api/v1/projects/sandbox/apps", None, {}, None, False)
        with pytest.raises(OutOfScope):
            policy.check("GET", "/api/v1/projects/playground-project", None, {}, None, False)

    def test_org_writes_are_off_by_default(self) -> None:
        with pytest.raises(OutOfScope):
            self.scoped().check("PUT", "/api/v1/settings/timezone", {"timezone": "UTC"}, {}, None, False)

    def test_org_writes_admit_only_the_listed_routes(self) -> None:
        policy = self.scoped()
        policy.org_writes = True
        policy.invite_email = "kit@example.test"
        policy.sandbox_team = "sandbox-team"
        for method, path in (
            ("PUT", "/api/v1/settings/timezone"),
            ("PUT", "/api/v1/approval-policies"),
            ("PATCH", "/api/v1/organization"),
            ("POST", "/api/v1/freezes"),
            ("POST", "/api/v1/teams/sandbox-team/members"),
            ("POST", "/api/auth/sign-up"),
            ("TRACE", "/api/health"),
        ):
            policy.check(method, path, {}, {}, None, False)
        policy.check("POST", "/api/v1/invitations", {"email": "kit@example.test"}, {}, None, False)
        for method, path, body in (
            ("POST", "/api/v1/invitations", {"email": "someone@example.com"}),
            ("DELETE", "/api/v1/members/real-user", None),
            ("DELETE", "/api/v1/projects/playground-project", None),
            ("DELETE", "/api/v1/teams/real-team", None),
            ("PUT", "/api/v1/hosts/real-host/token", {}),
            ("POST", "/api/v1/teams/general/members", {}),
            ("PATCH", "/api/v1/organization", {"plan": "x"}),
            ("POST", "/api/v1/projects/sandbox/apps/app/deployments/real-deployment/promote", {}),
        ):
            with pytest.raises(OutOfScope):
                policy.check(method, path, body, {}, None, False)
        with pytest.raises(OutOfScope):
            policy.check("PUT", "/api/v1/settings/timezone", {}, {"x-organization": "another-org"}, None, False)
        policy.restorable.add("probe-team")
        policy.check("DELETE", "/api/v1/teams/probe-team", None, {}, None, False)

    def test_a_record_the_run_created_may_be_deleted(self) -> None:
        policy = self.scoped()
        policy.org_writes = True
        with pytest.raises(OutOfScope):
            policy.check("DELETE", "/api/v1/ci-hosts/host-1", None, {}, None, False)
        policy.created.add(("ci-hosts", "host-1"))
        policy.check("DELETE", "/api/v1/ci-hosts/host-1", None, {}, None, False)
        for path in ("/api/v1/projects/host-1", "/api/v1/teams/host-1", "/api/v1/members/host-1"):
            with pytest.raises(OutOfScope):
                policy.check("DELETE", path, None, {}, None, False)
        policy.check("TRACE", "/", None, {}, None, False)
        policy.check("POST", "/api/auth/google/start", {}, {}, None, False)

    def test_deciding_on_a_shared_instance_needs_a_sandbox_request(self) -> None:
        policy = self.scoped()
        policy.throwaway = True
        policy.sandbox_approvals.add("sandbox-request")
        policy.check("POST", "/api/v1/approvals/sandbox-request/approve", {}, {}, None, False)
        with pytest.raises(OutOfScope, match="sandbox project may be decided"):
            policy.check("POST", "/api/v1/approvals/real-request/approve", {}, {}, None, False)

    def test_sandbox_team_roles_change_only_in_throwaway_runs(self) -> None:
        policy = self.scoped()
        policy.sandbox_team = "sandbox-team"
        with pytest.raises(OutOfScope):
            policy.check("PUT", "/api/v1/teams/sandbox-team/members/user", {}, {}, None, False)
        policy.throwaway = True
        policy.check("PUT", "/api/v1/teams/sandbox-team/members/user", {}, {}, None, False)
        with pytest.raises(OutOfScope):
            policy.check("PUT", "/api/v1/teams/general/members/user", {}, {}, None, False)

    def test_only_the_sandbox_freezes_are_edited(self) -> None:
        policy = self.scoped()
        policy.sandbox_freezes.add("frz")
        policy.check("DELETE", "/api/v1/freezes/frz", None, {}, None, False)
        policy.check("PATCH", "/api/v1/freezes/frz", {}, {}, None, False)
        for method, path in (("DELETE", "/api/v1/freezes/other"), ("DELETE", "/api/v1/teams/frz")):
            with pytest.raises(OutOfScope):
                policy.check(method, path, None, {}, None, False)

    def test_hostile_ids_ride_on_the_absent_prefix(self) -> None:
        policy = self.scoped()
        for value in (*QUOTES, "<seckit>", "%3Cseckit%3E"):
            policy.check("GET", f"/api/v1/projects/{ABSENT}{value}", None, {}, None, False)
            with pytest.raises(OutOfScope):
                policy.check("GET", f"/api/v1/projects/{value}", None, {}, None, False)

    def test_cross_tenant_only_reads(self) -> None:
        policy = self.scoped()
        policy.check("GET", "/api/v1/projects/other-org-project", None, {"x-organization": "b"}, None, True)
        with pytest.raises(OutOfScope, match="only read"):
            policy.check("DELETE", "/api/v1/projects/other-org-project", None, {}, None, True)
        with pytest.raises(OutOfScope, match="another organization"):
            policy.check("GET", "/api/v1/jobs", None, {}, {"app": "other-org-project"}, False)
        with pytest.raises(OutOfScope, match="outside the scope"):
            policy.check("GET", "/api/v1/members", None, {"x-organization": "b"}, None, False)

    def test_never_ships_anywhere(self) -> None:
        policy = RequestPolicy(max_requests=10)
        policy.check("POST", "/api/v1/projects/p/apps/a/deploy", {"dry_run": True}, {}, None, False)
        policy.check("POST", "/api/v1/projects/p/apps/a/release", {"dry_run": True, "level": "x"}, {}, None, False)
        for path, body in (
            ("/deploy", {}),
            ("/deploy/", {"dry_run": False}),
            ("/release", {"dry_run": "seckit"}),
            ("/release", None),
            ("/merge", {"number": 1}),
            ("/sync-develop", {"dry_run": False}),
        ):
            with pytest.raises(OutOfScope):
                policy.check("POST", f"/api/v1/projects/p/apps/a{path}", body, {}, None, False)
        with pytest.raises(OutOfScope):
            policy.check("POST", "/api/v1/projects/p/apps/a/deploy?dry_run=false", {"dry_run": True}, {}, None, False)
        with pytest.raises(OutOfScope, match="throwaway"):
            policy.check("POST", "/api/v1/approvals/real/approve", {}, {}, None, False)
        with pytest.raises(OutOfScope, match="throwaway"):
            policy.check("POST", "/api/v1/approvals/real-seckit-absent-x/approve", {}, {}, None, False)
        policy.check("POST", "/api/v1/approvals/seckit-absent-x/approve", {}, {}, None, False)

    @pytest.mark.parametrize(
        "path",
        [
            "/api/v1/projects/sandbox/../other/apps",
            "/api/v1/projects/sandbox/%2e%2e/other",
            "/api/v1/projects/sandbox%2fother",
            "/api/v1/projects/./sandbox",
        ],
    )
    def test_dot_segments_are_never_sent(self, path: str) -> None:
        with pytest.raises(OutOfScope, match="dot segments"):
            self.scoped().check("GET", path, None, {}, None, False)

    def test_absent_must_be_a_whole_segment(self) -> None:
        with pytest.raises(OutOfScope):
            self.scoped().check("DELETE", "/api/v1/teams/real-team?x=seckit-absent-1", None, {}, None, False)

    def test_budget(self) -> None:
        policy = RequestPolicy(max_requests=2)
        policy.charge()
        policy.charge()
        with pytest.raises(BudgetExhausted):
            policy.charge()


class TestClientPolicy:
    def scoped_client(self) -> tuple[Client, list[httpx.Request]]:
        sent: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(request)
            return httpx.Response(200, json={})

        settings = cloud_settings(web_url=f"https://{CLOUD}")
        client = Client(settings, Redactor(), transport=httpx.MockTransport(handler), sleep=lambda _: None)
        client.policy.sandbox_projects.add("sandbox")
        return client, sent

    def test_web_writes_follow_the_policy(self) -> None:
        client, sent = self.scoped_client()
        with pytest.raises(OutOfScope):
            client.request("PUT", "/api/v1/settings/timezone", base="web", json_body={})
        assert sent == []

    def test_content_bytes_are_checked(self) -> None:
        client, sent = self.scoped_client()
        with pytest.raises(OutOfScope):
            client.request("POST", "/api/v1/projects/sandbox/apps/x/deploy", content=b'{"dry_run": false}')
        assert sent == []

    def test_subdomain_of_a_shared_instance_is_scoped(self) -> None:
        host = f"api.{CLOUD}"
        with pytest.raises(TargetRefused, match="shared instance"):
            check_target(
                base_settings(api_url=f"https://{host}", allowed_hosts=[host], shared_hosts=[CLOUD], web_url=None)
            )


class TestRedact:
    def test_masks_registered_secrets_and_shapes(self) -> None:
        redactor = Redactor()
        redactor.register("hunter2-secret")
        token = ".".join(["eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0", "abcdefghijklmnop"])
        aws = "AKIA" + "ABCDEFGHIJKLMNOP"
        text = f'pw hunter2-secret jwt {token} key {aws} {{"client_secret": "abcdef123"}}'
        out = redactor(text)
        assert "hunter2" not in out
        assert token not in out
        assert "AKIA" not in out
        assert "abcdef123" not in out
        assert set(shapes(text)) >= {"jwt", "aws-access-key"}

    def test_headers(self) -> None:
        redactor = Redactor()
        out = redactor.headers({"Authorization": "Bearer x", "Set-Cookie": "s=abc; HttpOnly; Secure", "Accept": "json"})
        assert out == {"authorization": MASK, "set-cookie": f"s={MASK}; HttpOnly; Secure", "accept": "json"}

    def test_short_values_are_not_registered(self) -> None:
        redactor = Redactor()
        redactor.register("abc")
        redactor.register(None)
        assert redactor.known() == frozenset()


class TestClient:
    def client(self, handler: httpx.MockTransport, **overrides: object) -> tuple[Client, list[float]]:
        waits: list[float] = []
        return Client(base_settings(**overrides), Redactor(), transport=handler, sleep=waits.append), waits

    def test_retry_cap_and_retry_after(self) -> None:
        calls = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request)
            return httpx.Response(503, headers={"retry-after": "120"})

        client, waits = self.client(httpx.MockTransport(handler), max_retries=2)
        reply = client.request("GET", "/x")
        assert reply.status == 503
        assert len(calls) == 3
        assert 30.0 in waits

    def test_no_retry_when_asked(self) -> None:
        calls = []
        client, _ = self.client(httpx.MockTransport(lambda r: calls.append(r) or httpx.Response(429)))
        client.request("GET", "/x", retry=False)
        assert len(calls) == 1

    def test_redirects_are_not_followed_and_evidence_is_redacted(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(302, headers={"location": "https://elsewhere.test/"}, json={"token": "abcdefgh123"})

        client, _ = self.client(httpx.MockTransport(handler))
        reply = client.request("GET", "/x", Identity("me", {"authorization": "Bearer very-secret-token"}))
        assert reply.status == 302
        assert reply.exchange.request_headers["authorization"] == MASK
        assert "abcdefgh123" not in reply.exchange.body
        assert reply.exchange.response_headers["location"] == "https://elsewhere.test/"

    def test_transport_error_becomes_status_zero(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("down")

        client, _ = self.client(httpx.MockTransport(handler), max_retries=0)
        reply = client.request("GET", "/x", ANONYMOUS)
        assert reply.status == 0
        assert reply.json() is None

    def test_budget_stops_sending(self) -> None:
        client, _ = self.client(httpx.MockTransport(lambda r: httpx.Response(200)), max_requests=1)
        client.request("GET", "/x")
        with pytest.raises(BudgetExhausted):
            client.request("GET", "/x")

    def test_reply_helpers(self) -> None:
        client, _ = self.client(
            httpx.MockTransport(lambda r: httpx.Response(409, json={"detail": {"code": "frozen", "detail": "held"}}))
        )
        reply = client.request("GET", "/x")
        assert (reply.code(), reply.detail(), reply.ok) == ("frozen", "held", False)


class TestRegistry:
    def test_select_and_rules(self) -> None:
        registry: Registry[object] = Registry()

        def run(ctx: object) -> Outcome:
            return Outcome(status=Status.passed, detail="ok")

        registry.add(meta("A-ONE"), run, "security_kit.projects.action_platform.cases.x")
        registry.add(
            meta("A-TWO", severity=Severity.low, category=Category.http),
            run,
            "security_kit.projects.action_platform.cases.x",
        )
        registry.add(
            meta("T-ONE", safe_by_default=False, side_effects=SideEffects.writes),
            run,
            "security_kit.projects.action_platform.throwaway.x",
        )
        assert [r.meta.id for r in registry.select()] == ["A-ONE", "A-TWO"]
        assert [r.meta.id for r in registry.select(throwaway=True)] == ["T-ONE"]
        assert [r.meta.id for r in registry.select(min_severity=Severity.high)] == ["A-ONE"]
        assert [r.meta.id for r in registry.select(categories=[Category.http])] == ["A-TWO"]
        with pytest.raises(KeyError):
            registry.select(ids=["NOPE-X"])
        with pytest.raises(ValueError, match="twice"):
            registry.add(meta("A-ONE"), run, "security_kit.projects.action_platform.cases.x")
        with pytest.raises(ValueError, match="throwaway"):
            registry.add(meta("A-THREE"), run, "security_kit.projects.action_platform.throwaway.x")

    def test_destructive_cases_cannot_be_default(self) -> None:
        with pytest.raises(ValueError, match="safe_by_default"):
            meta(side_effects=SideEffects.destructive_on_failure)


class TestReport:
    def results(self) -> list[CaseResult]:
        return [
            CaseResult(meta=meta("A-ONE"), status=Status.failed, detail="leak"),
            CaseResult(meta=meta("A-TWO", severity=Severity.low), status=Status.failed, detail="minor"),
            CaseResult(meta=meta("A-THREE"), status=Status.passed, detail="ok"),
            CaseResult(meta=meta("A-FOUR"), status=Status.skipped, detail="no fixture"),
        ]

    def report(self, results: list[CaseResult], fail_on: Severity | None) -> Report:
        now = datetime.now(UTC)
        return build_report(
            results,
            target=Target(api_host="a", web_host=None, environment="dev"),
            started_at=now,
            finished_at=now,
            selection={},
            fail_on=fail_on,
        )

    def test_findings_and_exit_codes(self) -> None:
        report = self.report(self.results(), Severity.high)
        assert report.findings == ["A-ONE"]
        assert exit_code(report) == EXIT_FINDINGS
        assert exit_code(self.report(self.results(), Severity.critical)) == EXIT_CLEAN
        errored = [CaseResult(meta=meta(), status=Status.error, detail="boom")]
        assert exit_code(self.report(errored, Severity.critical)) == EXIT_ERRORS

    def test_json_schema_and_markdown(self) -> None:
        report = self.report(self.results(), Severity.high)
        data = json.loads(to_json(report))
        assert data["schema_version"] == "1.0"
        assert data["totals"] == {"passed": 1, "failed": 2, "skipped": 1, "error": 0, "accepted": 0}
        markdown = to_markdown(report)
        assert "### A-ONE" in markdown
        assert "`risk:high` `sec:authz`" in markdown

    def test_baseline_accepts_until_expiry(self, tmp_path: Path) -> None:
        path = tmp_path / "baseline.toml"
        path.write_text(
            '[[accepted]]\nid = "A-ONE"\nreason = "accepted while the fix ships"\nexpires = 2099-01-01\n'
            '[[accepted]]\nid = "A-TWO"\nreason = "accepted a long time ago"\nexpires = 2000-01-01\n',
            encoding="utf-8",
        )
        baseline = load_baseline(path, date(2026, 12, 1))
        assert baseline.accepts("A-ONE") is not None
        assert baseline.accepts("A-TWO") is None
        assert "expired" in baseline.warnings[0]
        assert load_baseline(None, date.today()).entries == {}
        results = self.results()
        results[0].accepted = baseline.accepts("A-ONE")
        report = self.report(results, Severity.high)
        assert report.findings == []
        assert report.totals.accepted == 1
        assert "ACCEPTED" in to_markdown(report)
