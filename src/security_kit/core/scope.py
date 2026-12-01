"""What a single request may do: the request budget, no real deploy, release or merge, and on a shared instance only the sandbox project of the one allowed organization."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import parse_qsl

from pydantic import JsonValue

ABSENT = "seckit-absent-"
READS = frozenset({"GET", "HEAD", "OPTIONS"})
SHIPPING = re.compile(r"/(deploy|release|merge|sync-develop|rollback)$")
DECIDING = re.compile(r"/(approvals/([^/]+)/(approve|reject)|deployments/([^/]+)/(promote|resume|pause|abort))$")
PROJECT_PATH = re.compile(r"^/api/v1/projects/([^/]+)")
SANDBOX_APP = re.compile(r"^/api/v1/projects/[^/]+/apps/([^/]+)")
APP_PATH = re.compile(r"^/api/(?:v1/)?apps/([^/]+)")
UNSAFE_PATH = re.compile(r"(^|/)\.{1,2}(/|$)|%2e|%2f|%5c|\\", re.IGNORECASE)
ORG_WRITES: tuple[tuple[frozenset[str], re.Pattern[str]], ...] = (
    (frozenset({"PUT"}), re.compile(r"^/api/v1/settings/(timezone|git-author|protection|back-merge|change-flow)$")),
    (frozenset({"PUT"}), re.compile(r"^/api/v1/approval-policies$")),
    (
        frozenset({"POST"}),
        re.compile(
            r"^/api/v1/(freezes|ci-hosts|hosts|teams|import|identity/token|instance/test-email|oauth/github/start)$"
            r"|^/api/auth/(github|google)/start$"
        ),
    ),
    (frozenset({"POST"}), re.compile(r"^/api/auth/(sign-up|members)$")),
    (frozenset({"TRACE"}), re.compile(r"^/(api/health)?$")),
)
CREATING = re.compile(r"^/api/v1/(freezes|ci-hosts|teams|invitations)$")


def created_collection(path: str) -> str | None:
    """The restore collection a 201 to this POST path adds to, if any."""
    if path.rstrip("/") == "/api/auth/members":
        return "members"
    found = CREATING.match(path.rstrip("/"))
    return found.group(1) if found else None


RESTORE_DELETES = re.compile(r"^/api/v1/(freezes|ci-hosts|teams|invitations|members)/([^/]+)$")
SANDBOX_TEAM_ROLE = re.compile(r"^/api/v1/teams/([^/]+)/members/[^/]+$")
TEAM_MEMBERS = re.compile(r"^/api/v1/teams/([^/]+)/members$")
FREEZE_PATH = re.compile(r"^/api/v1/freezes/([^/]+)$")
SCOPED_WRITES = frozenset(
    {
        "/api/auth/sign-in",
        "/api/auth/sign-out",
        "/api/auth/password/forgot",
        "/api/v1/webhooks/github-app",
    }
)


class OutOfScope(RuntimeError):
    """The request would leave what the kit may touch; the case is skipped and nothing is sent."""


class BudgetExhausted(RuntimeError):
    """The run reached its request cap; nothing more is sent."""


def is_absent(segment: str) -> bool:
    return segment.startswith(ABSENT)


def body_of(json_body: JsonValue, content: bytes | None) -> JsonValue:
    if json_body is not None or content is None:
        return json_body
    try:
        parsed: JsonValue = json.loads(content)
    except ValueError:
        return None
    return parsed


@dataclass
class RequestPolicy:
    max_requests: int
    scoped: bool = False
    organization: str | None = None
    sandbox_name: str = ""
    throwaway: bool = False
    provisioning: bool = False
    sandbox_projects: set[str] = field(default_factory=set)
    sandbox_apps: set[str] = field(default_factory=set)
    sandbox_approvals: set[str] = field(default_factory=set)
    sandbox_team: str | None = None
    org_writes: bool = False
    invite_email: str | None = None
    restorable: set[str] = field(default_factory=set)
    sandbox_freezes: set[str] = field(default_factory=set)
    created: set[tuple[str, str]] = field(default_factory=set)
    foreign: set[str] = field(default_factory=set)
    sent: int = 0

    def charge(self) -> None:
        if self.sent >= self.max_requests:
            raise BudgetExhausted(f"request cap of {self.max_requests} reached")
        self.sent += 1

    def check(
        self,
        method: str,
        path: str,
        body: JsonValue,
        headers: Mapping[str, str],
        params: Mapping[str, str] | None,
        cross_tenant: bool,
    ) -> None:
        method = method.upper()
        path, _, query = path.partition("?")
        if UNSAFE_PATH.search(path):
            raise OutOfScope(f"{path}: dot segments and encoded separators are never sent in a path")
        path = path.rstrip("/") or "/"
        params = {**dict(parse_qsl(query)), **(params or {})}
        self._never_ships(method, path, body, params)
        if cross_tenant and method not in READS:
            raise OutOfScope("cross-tenant probes only read")
        if not self.scoped:
            return
        self._organization(headers, cross_tenant)
        self._foreign(path, params, cross_tenant)
        if method in READS:
            self._reads(path, cross_tenant)
        else:
            self._writes(method, path, body, params)

    def _never_ships(self, method: str, path: str, body: JsonValue, params: Mapping[str, str]) -> None:
        if method in READS:
            return
        if SHIPPING.search(path):
            dry = body.get("dry_run") if isinstance(body, dict) else None
            if dry is not True or params.get("dry_run") not in (None, "true"):
                raise OutOfScope(f"{path}: the kit only sends dry runs")
        decided = DECIDING.search(path)
        target = (decided.group(2) or decided.group(4) or "") if decided else ""
        if decided and not self.throwaway and not is_absent(target):
            raise OutOfScope(f"{path}: deciding or steering a real request is throwaway-only")
        sandboxed = target in self.sandbox_approvals or is_absent(target)
        if decided and self.scoped and decided.group(2) and not sandboxed:
            raise OutOfScope(f"{path}: only an approval request of the sandbox project may be decided")
        if decided and self.scoped and decided.group(4) and not is_absent(target):
            raise OutOfScope(f"{path}: steering a real deployment never happens on a shared instance")

    def _organization(self, headers: Mapping[str, str], cross_tenant: bool) -> None:
        wanted = {k.lower(): v for k, v in headers.items()}.get("x-organization")
        if wanted and wanted != self.organization and not cross_tenant:
            raise OutOfScope(f"organization {wanted} is outside the scope")

    def _foreign(self, path: str, params: Mapping[str, str] | None, cross_tenant: bool) -> None:
        values = [path, *(params or {}).values()]
        if not cross_tenant and any(f in v for f in self.foreign for v in values):
            raise OutOfScope("another organization's id outside a cross-tenant read")

    def _reads(self, path: str, cross_tenant: bool) -> None:
        if cross_tenant:
            return
        found = PROJECT_PATH.match(path)
        if found and found.group(1) not in self.sandbox_projects and not is_absent(found.group(1)):
            raise OutOfScope(f"project {found.group(1)} is not the sandbox")

    def _writes(self, method: str, path: str, body: JsonValue, params: Mapping[str, str]) -> None:
        if path in SCOPED_WRITES or path.startswith("/api/v1/webhooks/"):
            return
        if path == "/api/v1/approval-policies" and params.get("project") in self.sandbox_projects:
            return
        if path == "/api/v1/freezes" and isinstance(body, dict) and body.get("project_id") in self.sandbox_projects:
            return
        freeze = FREEZE_PATH.match(path)
        if method in ("PATCH", "DELETE") and freeze and freeze.group(1) in self.sandbox_freezes:
            return
        creating = self.provisioning and method == "POST" and path == "/api/v1/projects"
        if creating and isinstance(body, dict) and body.get("name") == self.sandbox_name:
            return
        if self._org_write(method, path, body):
            return
        project = PROJECT_PATH.match(path)
        if project:
            if project.group(1) in self.sandbox_projects:
                app = SANDBOX_APP.match(path)
                if app is None or app.group(1) in self.sandbox_apps or is_absent(app.group(1)):
                    return
            raise OutOfScope(f"{method} {path} is outside the sandbox project")
        app_path = APP_PATH.match(path)
        if app_path and app_path.group(1) in self.sandbox_apps:
            return
        if any(is_absent(segment) for segment in path.split("/")):
            return
        raise OutOfScope(f"{method} {path} is outside the sandbox project")

    def _org_write(self, method: str, path: str, body: JsonValue) -> bool:
        decided = DECIDING.search(path)
        if self.throwaway and decided and decided.group(2) in self.sandbox_approvals:
            return True
        team_role = SANDBOX_TEAM_ROLE.match(path)
        if method == "PUT" and team_role and self.sandbox_team and team_role.group(1) == self.sandbox_team:
            return self.throwaway
        if not self.org_writes:
            return False
        restoring = RESTORE_DELETES.match(path)
        if (
            method == "DELETE"
            and restoring
            and (restoring.group(2) in self.restorable or (restoring.group(1), restoring.group(2)) in self.created)
        ):
            return True
        if method == "PATCH" and path == "/api/v1/organization":
            if isinstance(body, dict) and set(body) <= {"name"}:
                return True
            raise OutOfScope("only the organization's name may be written")
        members = TEAM_MEMBERS.match(path)
        if method == "POST" and members:
            if members.group(1) == self.sandbox_team or is_absent(members.group(1)):
                return True
            raise OutOfScope("team members are added only to the sandbox team")
        if method == "POST" and path == "/api/v1/invitations":
            email = body.get("email") if isinstance(body, dict) else None
            if self.invite_email and email == self.invite_email:
                return True
            raise OutOfScope("an invitation goes only to KIT_INVITE_EMAIL")
        return any(method in methods and pattern.match(path) for methods, pattern in ORG_WRITES)
