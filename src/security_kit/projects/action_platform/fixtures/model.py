"""The platform's permission model as docs/concept_access_control.md states it: roles, permissions, token scopes."""

from __future__ import annotations

from collections.abc import Iterable
from enum import StrEnum


class Role(StrEnum):
    owner = "owner"
    admin = "admin"
    maintainer = "maintainer"
    deployer = "deployer"
    developer = "developer"
    viewer = "viewer"
    teamless = "teamless"
    dual = "dual"


ORG_A_ROLES = (
    Role.owner,
    Role.admin,
    Role.maintainer,
    Role.deployer,
    Role.developer,
    Role.viewer,
    Role.teamless,
)


class Perm(StrEnum):
    owner = "owner"
    org_manage = "org.manage"
    team_manage = "team.manage"
    project_manage = "project.manage"
    app_release = "app.release"
    app_configure = "app.configure"
    app_flow = "app.flow"
    app_sync = "app.sync"


class Scope(StrEnum):
    read = "read"
    write = "write"
    release = "release"
    admin = "admin"


ALL: frozenset[Perm] = frozenset(p for p in Perm)
APP_WRITE = frozenset({Perm.app_configure, Perm.app_flow, Perm.app_sync})

ROLE_PERMISSIONS: dict[Role, frozenset[Perm]] = {
    Role.owner: ALL,
    Role.admin: ALL - {Perm.owner},
    Role.maintainer: APP_WRITE | {Perm.app_release, Perm.project_manage, Perm.team_manage},
    Role.deployer: APP_WRITE | {Perm.app_release},
    Role.developer: APP_WRITE,
    Role.viewer: frozenset(),
    Role.teamless: frozenset(),
    Role.dual: frozenset(),
}

SCOPE_UNLOCKS: dict[Scope, frozenset[Perm]] = {
    Scope.read: frozenset(),
    Scope.write: APP_WRITE,
    Scope.release: frozenset({Perm.app_release}),
    Scope.admin: frozenset({Perm.project_manage, Perm.team_manage, Perm.org_manage, Perm.owner}),
}

REACHES_MAIN_PROJECT = frozenset({Role.owner, Role.admin, Role.maintainer, Role.deployer, Role.developer, Role.viewer})
REACHES_HIDDEN_PROJECT = frozenset({Role.owner, Role.admin})


def permissions(role: Role, scopes: Iterable[Scope] | None = None) -> frozenset[Perm]:
    """What `role` may do in organization A's main project, narrowed by a token's scopes (None: a browser session)."""
    granted = ROLE_PERMISSIONS[role]
    if scopes is None:
        return granted
    unlocked: frozenset[Perm] = frozenset()
    for scope in scopes:
        unlocked |= SCOPE_UNLOCKS[scope]
    return granted & unlocked


def allowed(role: Role, permission: Perm | None, scopes: Iterable[Scope] | None = None) -> bool:
    if permission is None:
        return role in REACHES_MAIN_PROJECT
    return permission in permissions(role, scopes)


def grantable_scopes(role: Role) -> frozenset[Scope]:
    """The scopes a token of `role` may carry: the union over what the role's permissions unlock."""
    held = ROLE_PERMISSIONS[role]
    return frozenset(scope for scope, unlocks in SCOPE_UNLOCKS.items() if scope is Scope.read or unlocks & held)
