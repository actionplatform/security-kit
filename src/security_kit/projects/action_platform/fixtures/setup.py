"""`seckit setup` creates the sandbox project (and its app, when given a repository) inside the scoped organization; `seckit teardown` deletes it. Neither creates accounts, invitations or tokens."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import JsonValue

from security_kit.core.http import Client
from security_kit.core.settings import Settings
from security_kit.projects.action_platform.fixtures.accounts import Accounts, Unavailable
from security_kit.projects.action_platform.fixtures.data import rows, text
from security_kit.projects.action_platform.fixtures.model import Role
from security_kit.projects.action_platform.fixtures.world import app_ids

SCOPES = (("seckit-test", "test"), ("seckit-prod", "high"))
FREEZE = "seckit-freeze"
FREEZE_HOURS = 6


@dataclass
class Provisioned:
    steps: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


class Provisioner:
    def __init__(self, client: Client, accounts: Accounts, settings: Settings) -> None:
        self.client = client
        self.accounts = accounts
        self.settings = settings
        self.done = Provisioned()
        self.org = settings.org_scope or settings.ids_a.organization
        if self.org is None:
            raise Unavailable("KIT_ORG_SCOPE (or KIT_IDS_A__ORGANIZATION) names the organization to provision in")

    def _headers(self) -> dict[str, str]:
        return {"x-organization": self.org} if self.org else {}

    def _call(self, method: str, path: str, body: JsonValue = None) -> JsonValue:
        reply = self.client.request(
            method, path, self.accounts.who(Role.owner), json_body=body, headers=self._headers()
        )
        line = f"{method} {path}: HTTP {reply.status}"
        (self.done.steps if reply.ok else self.done.problems).append(
            line if reply.ok else f"{line} {reply.detail()[:120]}"
        )
        return reply.json() if reply.ok else None

    def sandbox(self) -> str | None:
        found = rows(
            self.client.request(
                "GET", "/api/v1/projects", self.accounts.who(Role.owner), headers=self._headers()
            ).json()
        )
        return next((text(p, "id") for p in found if text(p, "name") == self.settings.sandbox_project), None)

    def setup(self) -> Provisioned:
        project = self.sandbox()
        if project is None:
            self.client.policy.provisioning = True
            try:
                created = self._call(
                    "POST",
                    "/api/v1/projects",
                    {"name": self.settings.sandbox_project, "team_id": self.settings.sandbox_team},
                )
            finally:
                self.client.policy.provisioning = False
            project = text(created, "id")
        else:
            self.done.steps.append(f"{self.settings.sandbox_project} already exists ({project})")
        if project is None:
            return self.done
        self.client.policy.sandbox_projects.add(project)
        wanted = [u for u in (self.settings.fixture_repo_url, self.settings.fixture_repo_url_2) if u]
        apps = self._apps(project) if wanted else []
        for url in wanted[len(apps) :]:
            self._call("POST", f"/api/v1/projects/{project}/apps", {"url": url})
        if self.settings.sandbox_fixtures:
            self._fixtures(project)
        return self.done

    def _apps(self, project: str) -> list[str]:
        listing = rows(
            self.client.request(
                "GET", "/api/v1/projects", self.accounts.who(Role.owner), headers=self._headers()
            ).json()
        )
        row = next((p for p in listing if text(p, "id") == project), {})
        if "apps" not in row:
            raise Unavailable("the project listing carries no apps: cannot tell which fixture apps exist")
        found = app_ids(row)
        self.client.policy.sandbox_apps.update(found)
        return found

    def _now(self) -> datetime:
        reply = self.client.request(
            "GET", "/api/v1/settings/timezone", self.accounts.who(Role.owner), headers=self._headers()
        )
        try:
            return datetime.now(ZoneInfo(text(reply.json(), "timezone") or "UTC"))
        except ZoneInfoNotFoundError:
            return datetime.now(UTC)

    def _fixtures(self, project: str) -> None:
        apps = self._apps(project)
        if not apps:
            self.done.problems.append("no app in the sandbox: set KIT_FIXTURE_REPO_URL")
            return
        base = f"/api/v1/projects/{project}/apps/{apps[0]}/scopes"
        existing = {
            text(s, "name") for s in rows(self.client.request("GET", base, self.accounts.who(Role.owner)).json())
        }
        for name, criticality in SCOPES:
            if name not in existing:
                self._call("POST", base, {"name": name, "criticality": criticality})
        self._call(
            "PUT",
            f"/api/v1/approval-policies?project={project}",
            {"actions": [{"action": "release", "enabled": True, "required": 1, "roles": ["maintainer"]}]},
        )
        if not self._sandbox_freezes(project):
            now = self._now().replace(tzinfo=None, microsecond=0)
            self._call(
                "POST",
                "/api/v1/freezes",
                {
                    "name": FREEZE,
                    "starts_at": (now - timedelta(hours=1)).isoformat(),
                    "ends_at": (now + timedelta(hours=FREEZE_HOURS)).isoformat(),
                    "criticalities": ["high", "critical"],
                    "app_ids": [apps[0]],
                    "project_id": project,
                    "enabled": True,
                },
            )

    def _sandbox_freezes(self, project: str) -> list[str]:
        listing = self.client.request(
            "GET", "/api/v1/freezes", self.accounts.who(Role.owner), headers=self._headers()
        ).json()
        found = [
            i
            for f in rows(listing)
            if text(f, "project_id") == project and text(f, "name") == FREEZE and (i := text(f, "id"))
        ]
        self.client.policy.sandbox_freezes.update(found)
        return found

    def teardown(self) -> Provisioned:
        project = self.sandbox()
        if project is None:
            self.done.steps.append(f"no {self.settings.sandbox_project} project to remove")
            return self.done
        self.client.policy.sandbox_projects.add(project)
        if self.settings.sandbox_fixtures:
            for freeze in self._sandbox_freezes(project):
                self._call("DELETE", f"/api/v1/freezes/{freeze}")
            self._call("DELETE", f"/api/v1/approval-policies?project={project}")
        self._call("DELETE", f"/api/v1/projects/{project}")
        return self.done
