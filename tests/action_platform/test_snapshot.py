from __future__ import annotations

import httpx
import pytest

from security_kit.core.http import Client, Identity
from security_kit.core.redact import Redactor
from security_kit.projects.action_platform.fixtures.snapshot import LISTINGS, SETTINGS, OrgState, RestoreFailed
from tests.action_platform.conftest import base_settings
from tests.action_platform.fake import FakePlatform, respond, static

ORG = "org-a"
OWNER = Identity("owner", {"authorization": "Bearer x"})


def platform(state: dict[str, object]) -> FakePlatform:
    fake = FakePlatform()
    for path in SETTINGS:
        fake.on("GET", f"^{path}$", lambda call, p=path: respond(200, state[p]))
        fake.on("PUT", f"^{path}$", lambda call, p=path: (state.__setitem__(p, call.body), respond(200, call.body))[1])
    fake.on("GET", "^/api/v1/organizations$", lambda call: respond(200, [{"id": ORG, "name": state["name"]}]))
    for listing in LISTINGS:
        fake.on("GET", f"^{listing.path}$", lambda call, p=listing.path: respond(200, state[p]))
        fake.on(
            "DELETE",
            f"^{listing.path}/([^/]+)$",
            lambda call, p=listing.path, k=listing.key: (
                state.__setitem__(p, [r for r in state[p] if not call.path.endswith("/" + r[k])]),
                respond(204, text=""),
            )[1],
        )
    return fake


def start() -> dict[str, object]:
    state: dict[str, object] = {p: {"value": "before"} for p in SETTINGS}
    state |= {listing.path: [] for listing in LISTINGS}
    state["name"] = "playground"
    return state


def org_state(fake: FakePlatform) -> OrgState:
    client = Client(base_settings(), Redactor(), transport=httpx.MockTransport(fake), sleep=lambda _: None)
    client.policy.org_writes = True
    return OrgState(client, OWNER, ORG)


def test_restore_writes_settings_back_and_removes_probe_records() -> None:
    state = start()
    org = org_state(platform(state))
    snapshot = org.take()
    state["/api/v1/settings/timezone"] = {"value": "changed"}
    state["/api/v1/freezes"] = [{"id": "freeze-new", "name": "seckit-probe"}]
    state["/api/v1/teams"] = [{"id": "team-new", "name": "seckit-probe-1"}]
    done = org.restore(snapshot)
    assert state["/api/v1/settings/timezone"] == {"value": "before"}
    assert state["/api/v1/freezes"] == []
    assert state["/api/v1/teams"] == []
    assert len(done) == 3


def test_restore_fails_loudly_on_what_it_cannot_undo() -> None:
    state = start()
    state["/api/v1/members"] = [{"user_id": "fernando", "email": "owner@example.com"}]
    org = org_state(platform(state))
    snapshot = org.take()
    state["/api/v1/members"] = [{"user_id": "someone", "email": "someone@example.com"}]
    state["/api/v1/hosts"] = [{"id": "host-new"}]
    state["/api/v1/ci-hosts"] = [{"id": "someone-elses", "name": "jenkins"}]
    with pytest.raises(RestoreFailed, match="disappeared") as raised:
        org.restore(snapshot)
    assert "host-new" in str(raised.value)
    assert "someone" in str(raised.value)
    assert "someone-elses" in str(raised.value)
    assert state["/api/v1/ci-hosts"] == [{"id": "someone-elses", "name": "jenkins"}]


def test_snapshot_needs_every_read() -> None:
    fake = FakePlatform()
    fake.on("GET", "^/api/v1/organizations$", static(200, []))
    with pytest.raises(RestoreFailed, match="cannot snapshot"):
        org_state(fake).take()


def test_restore_runs_after_the_run_spent_its_budget() -> None:
    state = start()
    org = org_state(platform(state))
    snapshot = org.take()
    state["/api/v1/settings/timezone"] = {"value": "changed"}
    org.client.policy.max_requests = org.client.policy.sent
    org.restore(snapshot)
    assert state["/api/v1/settings/timezone"] == {"value": "before"}


def test_restore_cancels_the_invitation_sent_to_the_invite_address() -> None:
    state = start()
    org = org_state(platform(state))
    org.invite_email = "kit@example.test"
    snapshot = org.take()
    state["/api/v1/invitations"] = [{"id": "inv-new", "email": "kit@example.test"}]
    org.restore(snapshot)
    assert state["/api/v1/invitations"] == []


def test_client_records_ids_a_post_created() -> None:
    fake = FakePlatform()
    fake.on("POST", "^/api/v1/ci-hosts$", static(201, {"id": "host-9"}))
    fake.on("POST", "^/api/v1/teams$", static(200, {"id": "existing-team"}))
    fake.on("POST", "^/api/auth/sign-in$", static(201, {"id": "owner-user"}))
    fake.on("POST", "^/api/v1/teams/t/members$", static(201, {"id": "some-user"}))
    org = org_state(fake)
    for path in ("/api/v1/ci-hosts", "/api/v1/teams", "/api/auth/sign-in", "/api/v1/teams/t/members"):
        org.client.request("POST", path, OWNER, json_body={})
    assert org.client.policy.created == {("ci-hosts", "host-9")}


def test_only_probe_members_are_recorded() -> None:
    fake = FakePlatform()
    replies = iter([{"id": "probe", "email": "x@example.invalid"}, {"id": "real", "email": "real@example.com"}])
    fake.on("POST", "^/api/auth/members$", lambda call: respond(201, next(replies)))
    org = org_state(fake)
    org.client.request("POST", "/api/auth/members", OWNER, json_body={})
    org.client.request("POST", "/api/auth/members", OWNER, json_body={})
    assert org.client.policy.created == {("members", "probe")}
