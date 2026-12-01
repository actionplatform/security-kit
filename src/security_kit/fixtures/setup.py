"""`seckit setup` creates the sandbox project (and its app, when given a repository) inside the scoped organization; `seckit teardown` deletes it. Neither creates accounts, invitations or tokens."""

from __future__ import annotations

from dataclasses import dataclass, field

from pydantic import JsonValue

from security_kit.core.http import Client
from security_kit.core.settings import Settings
from security_kit.fixtures.accounts import Accounts, Unavailable
from security_kit.fixtures.data import rows, text
from security_kit.fixtures.model import Role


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
        if self.settings.fixture_repo_url:
            apps = rows(
                self.client.request(
                    "GET", f"/api/v1/projects/{project}/apps", self.accounts.who(Role.owner), headers=self._headers()
                ).json()
            )
            if not apps:
                self._call("POST", f"/api/v1/projects/{project}/apps", {"url": self.settings.fixture_repo_url})
        return self.done

    def teardown(self) -> Provisioned:
        project = self.sandbox()
        if project is None:
            self.done.steps.append(f"no {self.settings.sandbox_project} project to remove")
            return self.done
        self.client.policy.sandbox_projects.add(project)
        self._call("DELETE", f"/api/v1/projects/{project}")
        return self.done
