"""Org-level state a run with `KIT_ORG_WRITES` may touch: read before the cases, written back and pruned after them."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from pydantic import JsonValue

from security_kit.core.http import Client, Identity
from security_kit.projects.action_platform.fixtures.data import Row, rows, text

SETTINGS = (
    "/api/v1/settings/timezone",
    "/api/v1/settings/git-author",
    "/api/v1/settings/protection",
    "/api/v1/settings/back-merge",
    "/api/v1/settings/change-flow",
    "/api/v1/approval-policies",
)


def _named_by_the_kit(row: Row) -> bool:
    return (text(row, "name") or "").startswith("seckit-")


def _probe_address(row: Row) -> bool:
    return (text(row, "email") or "").endswith(".invalid")


def _never(row: Row) -> bool:
    return False


@dataclass(frozen=True)
class Listing:
    path: str
    key: str
    removable: Callable[[Row], bool]


LISTINGS = (
    Listing("/api/v1/freezes", "id", _named_by_the_kit),
    Listing("/api/v1/ci-hosts", "id", _named_by_the_kit),
    Listing("/api/v1/invitations", "id", _probe_address),
    Listing("/api/v1/teams", "id", _named_by_the_kit),
    Listing("/api/v1/members", "user_id", _probe_address),
    Listing("/api/v1/hosts", "id", _never),
)


RESTORE_BUDGET = 200


class RestoreFailed(RuntimeError):
    """The organization could not be put back as it was before the run."""


@dataclass
class OrgSnapshot:
    settings: dict[str, JsonValue] = field(default_factory=dict)
    ids: dict[str, set[str]] = field(default_factory=dict)
    name: str | None = None


class OrgState:
    def __init__(self, client: Client, who: Identity, organization: str, invite_email: str | None = None) -> None:
        self.invite_email = invite_email
        self.client = client
        self.who = who
        self.organization = organization
        self.headers: Mapping[str, str] = {"x-organization": organization}

    def _get(self, path: str) -> JsonValue:
        reply = self.client.request("GET", path, self.who, headers=self.headers)
        if not reply.ok:
            raise RestoreFailed(f"GET {path} answered HTTP {reply.status}: cannot snapshot or verify it")
        return reply.json()

    def _name(self) -> str | None:
        found = rows(self._get("/api/v1/organizations"))
        return next((text(r, "name") for r in found if text(r, "id") == self.organization), None)

    def take(self) -> OrgSnapshot:
        snapshot = OrgSnapshot(name=self._name())
        for path in SETTINGS:
            snapshot.settings[path] = self._get(path)
        for listing in LISTINGS:
            snapshot.ids[listing.path] = {
                key for r in rows(self._get(listing.path)) if (key := text(r, listing.key)) is not None
            }
        return snapshot

    def restore(self, snapshot: OrgSnapshot) -> list[str]:
        self.client.policy.max_requests = max(self.client.policy.max_requests, self.client.policy.sent + RESTORE_BUDGET)
        done: list[str] = []
        problems: list[str] = []
        for path, before in snapshot.settings.items():
            if self._get(path) == before:
                continue
            self.client.request("PUT", path, self.who, json_body=before, headers=self.headers)
            (done if self._get(path) == before else problems).append(f"{path} written back")
        if snapshot.name is not None and self._name() != snapshot.name:
            self.client.request(
                "PATCH", "/api/v1/organization", self.who, json_body={"name": snapshot.name}, headers=self.headers
            )
            (done if self._name() == snapshot.name else problems).append("organization name written back")
        for listing in LISTINGS:
            before_ids = snapshot.ids.get(listing.path, set())
            now = {key: r for r in rows(self._get(listing.path)) if (key := text(r, listing.key)) is not None}
            for key in sorted(before_ids - set(now)):
                problems.append(f"{listing.path}: {key} disappeared during the run and must be recreated by hand")
            for key, row in sorted(now.items()):
                if key in before_ids:
                    continue
                invited = listing.path == "/api/v1/invitations" and text(row, "email") == self.invite_email
                if not (listing.removable(row) or invited):
                    problems.append(f"{listing.path}: {key} was created during the run; remove it by hand")
                    continue
                self.client.policy.restorable.add(key)
                reply = self.client.request("DELETE", f"{listing.path}/{key}", self.who, headers=self.headers)
                (done if reply.ok else problems).append(f"{listing.path}/{key} removed (HTTP {reply.status})")
        if problems:
            raise RestoreFailed("; ".join(problems))
        return done
