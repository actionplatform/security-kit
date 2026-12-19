from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import date
from pathlib import Path

import httpx
import pytest

from security_kit.core.baseline import Baseline
from security_kit.core.http import Client, Reply
from security_kit.core.models import Acceptance, CaseMeta, Category, Exchange, Outcome, SecClass, Severity, Status
from security_kit.core.redact import Redactor
from security_kit.core.registry import Registered
from security_kit.core.scope import BudgetExhausted, OutOfScope
from security_kit.core.settings import Settings
from security_kit.core.sinkhole import Sinkhole, new_token
from security_kit.projects.action_platform.fixtures.accounts import Accounts, Unavailable
from security_kit.projects.action_platform.fixtures.context import Context
from security_kit.projects.action_platform.fixtures.probe import Verdict, judge_all, judge_allowed, judge_denied
from security_kit.projects.action_platform.fixtures.setup import Provisioner
from security_kit.projects.action_platform.fixtures.world import app_ids
from security_kit.runner import cli
from security_kit.runner.engine import run_all, run_one
from tests.action_platform.conftest import Build, base_settings, provisioned
from tests.action_platform.fake import FakePlatform, static

META = CaseMeta(
    id="T-CASE",
    title="a runner test case",
    category=Category.authz,
    severity=Severity.high,
    sec=SecClass.authz,
    secure_when="it holds",
    references=("WSTG-ATHZ-02",),
)


def raising(error: Exception) -> Registered[Context]:
    def run(ctx: Context) -> Outcome:
        raise error

    return Registered(META, run, "security_kit.projects.action_platform.cases.t")


class TestEngine:
    @pytest.mark.parametrize(
        ("error", "status"),
        [
            (Unavailable("x"), Status.skipped),
            (OutOfScope("x"), Status.skipped),
            (BudgetExhausted("x"), Status.skipped),
            (RuntimeError("Bearer abcdefghijklmnopqrstuvwxyz"), Status.error),
        ],
    )
    def test_exceptions(self, error: Exception, status: Status, build: Build) -> None:
        ctx = build(FakePlatform())
        result = run_one(ctx, raising(error), Baseline())
        assert result.status is status
        assert "abcdefghijklmnop" not in result.detail

    def test_baseline_and_budget(self, build: Build) -> None:
        ctx = build(FakePlatform())

        def fail(c: Context) -> Outcome:
            return Outcome(status=Status.failed, detail="found")

        accepted = Acceptance(id="T-CASE", reason="known and scheduled", expires=date(2099, 1, 1))
        results = run_all(ctx, [Registered(META, fail, "m")], Baseline(entries={"T-CASE": accepted}))
        assert results[0].accepted == accepted
        ctx.client.policy.sent = ctx.client.policy.max_requests
        seen = []
        assert run_all(ctx, [Registered(META, fail, "m")], Baseline(), seen.append)[0].status is Status.skipped
        assert len(seen) == 1


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[FakePlatform]:
    fake = FakePlatform()
    settings = provisioned(fake, tmp_path)
    monkeypatch.setattr(cli, "_settings", lambda: settings)
    real = Client

    def client(settings: Settings, redactor: Redactor) -> Client:
        return real(settings, redactor, transport=httpx.MockTransport(fake), sleep=lambda _: None)

    monkeypatch.setattr(cli, "Client", client)
    return fake


class TestCli:
    def test_list(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert cli.main(["list", "--category", "token"]) == 0
        assert "TOKEN-TAMPER" in capsys.readouterr().out
        assert cli.main(["list", "--throwaway"]) == 0
        assert "[throwaway]" in capsys.readouterr().out
        assert cli.main(["run", "--list", "--severity", "critical"]) == 0

    def test_dry_run_sends_nothing(self, env: FakePlatform, capsys: pytest.CaptureFixture[str]) -> None:
        assert cli.main(["run", "--dry-run", "--category", "token"]) == 0
        out = capsys.readouterr().out
        assert "nothing will be sent" in out
        assert "maintainer_read" in out
        assert env.calls == []

    def test_run_writes_reports(self, env: FakePlatform, tmp_path: Path) -> None:
        code = cli.main(["run", "--category", "token", "--report-dir", str(tmp_path / "r"), "--fail-on", "critical"])
        assert code == 0
        [report] = list((tmp_path / "r").glob("*.json"))
        data = json.loads(report.read_text())
        assert data["totals"]["passed"] > 0
        assert "pw-" not in report.read_text()

    def test_check(self, env: FakePlatform) -> None:
        assert cli.main(["check"]) == 0

    def test_refusals(self, env: FakePlatform, monkeypatch: pytest.MonkeyPatch) -> None:
        assert cli.main(["setup"]) == cli.EXIT_REFUSED
        assert cli.main(["run", "--throwaway"]) == cli.EXIT_REFUSED
        monkeypatch.setattr(
            cli,
            "_settings",
            lambda: base_settings(
                api_url="https://platform.stackin.io", allowed_hosts=["platform.stackin.io"], web_url=None
            ),
        )
        assert cli.main(["check"]) == cli.EXIT_REFUSED

    def test_setup_and_teardown(self, env: FakePlatform) -> None:
        created: list[object] = []
        env.on("GET", r"^/api/v1/projects$", static(200, []))
        env.on("POST", r"^/api/v1/projects$", lambda c: created.append(c.body) or static(201, {"id": "new"})(c))
        assert cli.main(["setup", "--i-understand-this-writes"]) == 0
        assert created == [{"name": "pentest-sandbox", "team_id": "team-a"}]
        env.on("GET", r"^/api/v1/projects$", static(200, [{"id": "new", "name": "pentest-sandbox"}]))
        env.on("DELETE", r"^/api/v1/projects/new$", static(204))
        assert cli.main(["teardown", "--i-understand-this-writes"]) == 0


def test_sandbox_fixtures_stay_in_the_sandbox() -> None:
    fake = FakePlatform()
    sent: list[tuple[str, str, object]] = []

    def record(status: int, body: object = None):
        return lambda c: sent.append((c.method, c.path, c.body)) or static(status, body)(c)

    state = {"freezes": []}
    fake.on(
        "GET",
        r"^/api/v1/projects$",
        static(200, [{"id": "sbx", "name": "pentest-sandbox", "apps": [{"id": "app-1", "registry_id": "reg-1"}]}]),
    )
    fake.on("GET", r"^/api/v1/projects/sbx/apps$", static(200, [{"id": "reg-1"}]))
    fake.on("POST", r"^/api/v1/projects/sbx/apps$", record(201, {"id": "app-2"}))
    fake.on("GET", r"^/api/v1/projects/sbx/apps/app-1/scopes$", static(200, []))
    fake.on("POST", r"^/api/v1/projects/sbx/apps/app-1/scopes$", record(201, {}))
    fake.on("PUT", r"^/api/v1/approval-policies$", record(200, {}))
    fake.on("DELETE", r"^/api/v1/approval-policies$", record(204))
    fake.on("GET", r"^/api/v1/settings/timezone$", static(200, {"timezone": "UTC"}))
    fake.on("GET", r"^/api/v1/freezes$", lambda c: static(200, state["freezes"])(c))
    fake.on("POST", r"^/api/v1/freezes$", record(201, {"id": "frz"}))
    fake.on("DELETE", r"^/api/v1/freezes/frz$", record(204))
    fake.on("DELETE", r"^/api/v1/projects/sbx$", record(204))
    settings = provisioned(fake).model_copy(
        update={
            "org_scope": "org-a",
            "sandbox_fixtures": True,
            "fixture_repo_url": "https://example.test/a.git",
            "fixture_repo_url_2": "https://example.test/b.git",
        }
    )
    client = Client(settings, Redactor(), transport=httpx.MockTransport(fake), sleep=lambda _: None)
    provisioner = Provisioner(client, Accounts(client, settings), settings)
    done = provisioner.setup()
    assert not done.problems, done.problems
    methods = [(m, p) for m, p, _ in sent]
    assert ("POST", "/api/v1/projects/sbx/apps") in methods
    assert methods.count(("POST", "/api/v1/projects/sbx/apps/app-1/scopes")) == 2
    freeze = next(b for m, p, b in sent if p == "/api/v1/freezes")
    assert isinstance(freeze, dict)
    assert freeze["project_id"] == "sbx"
    assert freeze["app_ids"] == ["app-1"]
    state["freezes"] = [
        {"id": "frz", "project_id": "sbx", "name": "seckit-freeze"},
        {"id": "mine", "project_id": "sbx", "name": "a person's freeze"},
        {"id": "other", "project_id": "elsewhere", "name": "seckit-freeze"},
    ]
    sent.clear()
    assert not provisioner.teardown().problems
    assert [(m, p) for m, p, _ in sent] == [
        ("DELETE", "/api/v1/freezes/frz"),
        ("DELETE", "/api/v1/approval-policies"),
        ("DELETE", "/api/v1/projects/sbx"),
    ]


def test_provisioner_needs_an_organization(tmp_path: Path) -> None:
    fake = FakePlatform()
    settings = base_settings()
    client = Client(settings, Redactor(), transport=httpx.MockTransport(fake))
    with pytest.raises(Unavailable):
        Provisioner(client, Accounts(client, settings), settings)


class TestJudgement:
    def reply(self, status: int, body: object = None, text: str | None = None) -> Reply:
        exchange = Exchange(who="x", method="GET", url="/x", status=status)
        raw = text if text is not None else json.dumps(body if body is not None else {"detail": "x"})
        return Reply(status, httpx.Headers(), raw, exchange)

    def test_denied(self) -> None:
        assert judge_denied(self.reply(403)) is Verdict.refused
        assert judge_denied(self.reply(403), hidden=True) is Verdict.leaked
        assert judge_denied(self.reply(404)) is Verdict.refused
        assert judge_denied(self.reply(404), reaches=True) is Verdict.inconclusive
        assert judge_denied(self.reply(403, text="<html>waf</html>")) is Verdict.inconclusive
        assert judge_denied(self.reply(404, {"detail": "Not Found"})) is Verdict.missing
        assert judge_denied(self.reply(422, {"detail": []})) is Verdict.inconclusive
        assert judge_denied(self.reply(400)) is Verdict.reached
        assert judge_denied(self.reply(200)) is Verdict.reached

    def test_allowed(self) -> None:
        assert judge_allowed(self.reply(400))
        assert not judge_allowed(self.reply(502))
        assert not judge_allowed(self.reply(200, text="<html></html>"))
        assert judge_allowed(self.reply(204, text=""))
        assert judge_allowed(self.reply(200, [{"id": "x"}]))
        assert not judge_allowed(self.reply(200, text=""))

    def test_judge_all_never_passes_unclear_answers(self) -> None:
        assert judge_all([("a", self.reply(404), True)]).status is Status.passed
        assert judge_all([("a", self.reply(502), True)]).status is Status.skipped
        assert judge_all([("a", self.reply(200), True)]).status is Status.failed


def test_sinkhole_records_and_reports() -> None:
    token = new_token()
    with Sinkhole() as hole:
        base = f"http://127.0.0.1:{hole.port}"
        httpx.post(f"{base}/cb/{token}/x.git", headers={"authorization": "Bearer secret-value-123"}, content=b"abc")
        hits = httpx.get(f"{base}/_seckit/hits/{token}").json()
    assert hits[0]["method"] == "POST"
    assert hits[0]["headers"]["authorization"] == "[redacted]"
    assert hits[0]["body_bytes"] == 3


def test_app_ids_come_from_the_project_listing() -> None:
    assert app_ids({"apps": [{"id": "uuid-1", "registry_id": "reg-1"}, {"name": "no id"}]}) == ["uuid-1"]
    assert app_ids({}) == []
