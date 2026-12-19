"""The ids cases aim at. Organization A's come from read-only discovery inside the sandbox project; organization B's are pinned and only ever read across tenants."""

from __future__ import annotations

from pydantic import BaseModel, Field

from security_kit.core.http import Client, Identity
from security_kit.core.settings import Settings
from security_kit.projects.action_platform.fixtures.accounts import Accounts, Unavailable
from security_kit.projects.action_platform.fixtures.data import Row, rows, text
from security_kit.projects.action_platform.fixtures.model import Role


class Org(BaseModel):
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


class World(BaseModel):
    a: Org = Field(default_factory=Org)
    b: Org = Field(default_factory=Org)
    notes: list[str] = Field(default_factory=list)


def _first(found: list[Row]) -> str | None:
    return text(found[0], "id") if found else None


def _named(found: list[Row], name: str) -> str | None:
    return next((text(r, "id") for r in found if text(r, "name") == name), None)


def app_ids(project: Row) -> list[str]:
    """The ids of a project's apps as the project listing gives them: native and nested app routes both take these."""
    return [a for r in rows(project.get("apps")) if (a := text(r, "id"))]


def discover_a(
    client: Client, who: Identity, settings: Settings, org: str | None, approval_viewers: tuple[Identity, ...] = ()
) -> Org:
    pinned = settings.ids_a
    found = Org(**{**pinned.model_dump(), "organization": org})
    headers = {"x-organization": org} if org else {}
    projects = rows(client.request("GET", "/api/v1/projects", who, headers=headers).json())
    sandbox = _named(projects, settings.sandbox_project)
    if found.project is not None and found.project != sandbox:
        raise Unavailable(f"the pinned project is not the one named {settings.sandbox_project}")
    found.project = sandbox
    if found.project is None:
        return found
    client.policy.sandbox_projects.add(found.project)

    apps = app_ids(next((p for p in projects if text(p, "id") == found.project), {}))
    if any(pinned_app and pinned_app not in apps for pinned_app in (found.app, found.other_app)):
        raise Unavailable(f"a pinned app is not in the {settings.sandbox_project} project")
    found.app = found.app or (apps[0] if apps else None)
    if found.other_app is None and len(apps) > 1:
        found.other_app, found.other_project = apps[1], found.project
    client.policy.sandbox_apps.update(a for a in (found.app, found.other_app) if a)

    found.team = found.team or settings.sandbox_team
    if found.app and found.job is None:
        found.job = _first(
            rows(client.request("GET", "/api/v1/jobs", who, headers=headers, params={"app": found.app}).json())
        )
    if found.approval is None:
        listing = [
            row
            for viewer in approval_viewers or (who,)
            for row in rows(
                client.request(
                    "GET", "/api/v1/approvals", viewer, headers=headers, params={"project": found.project}
                ).json()
            )
        ]
        client.policy.sandbox_approvals.update(
            i
            for r in listing
            if found.project in (text(r, "project", "id"), text(r, "project_id")) and (i := text(r, "id"))
        )
        found.approval = _first(listing)
    if found.app and found.deployment is None:
        found.deployment = _first(
            rows(
                client.request(
                    "GET", f"/api/v1/projects/{found.project}/apps/{found.app}/deployments", who, headers=headers
                ).json()
            )
        )
    return found


def discover(client: Client, accounts: Accounts, settings: Settings) -> World:
    world = World(b=Org(**settings.ids_b.model_dump()))
    client.policy.foreign.update(v for v in settings.ids_b.model_dump().values() if v)
    org = settings.org_scope or settings.ids_a.organization
    try:
        who = accounts.who(Role.owner)
        org = org or text(client.request("GET", "/api/v1/me", who).json(), "organization", "id")
        viewers = (who, *(accounts.who(r) for r in (Role.maintainer, Role.deployer) if accounts.has(r)))
        world.a = discover_a(client, who, settings, org, viewers)
    except Unavailable as e:
        world.notes.append(f"organization A: {e}")
        world.a = Org(**{**settings.ids_a.model_dump(), "organization": org})
    if world.a.project is None:
        world.notes.append(
            f"no project named {settings.sandbox_project}: run `seckit setup` first; app and project cases will skip"
        )
    return world
