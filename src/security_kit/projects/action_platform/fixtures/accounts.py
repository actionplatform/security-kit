"""The provisioned identities: each role's API token, the narrower tokens, and a browser session only where a case needs one. The kit never creates an account or mints a token."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from enum import StrEnum

import httpx

from security_kit.core.errors import Unavailable as Unavailable
from security_kit.core.guard import TargetRefused
from security_kit.core.http import Client, Identity
from security_kit.core.scope import OutOfScope
from security_kit.core.settings import Account, Settings
from security_kit.projects.action_platform.fixtures.data import text
from security_kit.projects.action_platform.fixtures.model import Role

COOKIE_NAMES = ("better-auth.session_token", "__Secure-better-auth.session_token")


class Limited(StrEnum):
    """The narrower tokens a run may be given, by `KIT_TOKENS__<NAME>`."""

    maintainer_read = "maintainer_read"
    maintainer_write = "maintainer_write"
    maintainer_release = "maintainer_release"
    maintainer_admin = "maintainer_admin"
    owner_read = "owner_read"
    owner_write = "owner_write"
    owner_release = "owner_release"
    owner_admin = "owner_admin"
    developer_all = "developer_all"
    viewer_all = "viewer_all"
    owner_project = "owner_project"
    owner_app = "owner_app"
    dual_org = "dual_org"
    revoked = "revoked"


@dataclass(frozen=True)
class Session:
    role: Role
    token: str
    cookie: str


class Accounts:
    def __init__(self, client: Client, settings: Settings) -> None:
        self.client = client
        self.settings = settings
        self._sessions: dict[Role, Session] = {}
        self._users: dict[Role, str] = {}
        for account in self._all():
            for secret in (account.token, account.password):
                if secret is not None:
                    client.redactor.register(secret.get_secret_value())
        for value in settings.tokens.model_dump().values():
            if value is not None:
                client.redactor.register(value.get_secret_value())

    def _all(self) -> list[Account]:
        found = [
            getattr(self.settings.org_a, r.value) for r in Role if r.value in type(self.settings.org_a).model_fields
        ]
        found += [self.settings.dual, self.settings.lockout_account]
        return [a for a in found if a is not None]

    def account(self, role: Role) -> Account | None:
        if role is Role.dual:
            return self.settings.dual
        found: Account | None = getattr(self.settings.org_a, role.value, None)
        return found

    def has(self, role: Role) -> bool:
        account = self.account(role)
        return account is not None and (account.token is not None or account.password is not None)

    def who(self, role: Role) -> Identity:
        account = self.account(role)
        if account is not None and account.token is not None:
            return Identity(f"{role.value}/token", {"authorization": f"Bearer {account.token.get_secret_value()}"})
        found = self._session(role)
        return Identity(f"{role.value}/session", {"x-session-token": found.token})

    def limited(self, name: Limited) -> Identity:
        value = getattr(self.settings.tokens, name.value)
        if value is None:
            raise Unavailable(f"KIT_TOKENS__{name.value.upper()} is not set")
        return Identity(f"token[{name.value}]", {"authorization": f"Bearer {value.get_secret_value()}"})

    def sign_in(self, role: Role, account: Account | None = None) -> Session:
        found = account or self.account(role)
        if found is None or found.email is None or found.password is None:
            raise Unavailable(f"no e-mail and password for {role.value}: this case needs a browser session")
        reply = self.client.request(
            "POST",
            "/api/auth/sign-in",
            json_body={"email": found.email, "password": found.password.get_secret_value()},
        )
        body = reply.json()
        token = text(body, "session", "token")
        if not reply.ok or token is None:
            raise Unavailable(f"{role.value} could not sign in (HTTP {reply.status})")
        cookie = text(body, "session", "cookie") or ""
        self.client.redactor.register(token)
        self.client.redactor.register(cookie)
        return Session(role, token, cookie)

    def _session(self, role: Role) -> Session:
        if role not in self._sessions:
            self._sessions[role] = self.sign_in(role)
        return self._sessions[role]

    def cookie(self, role: Role) -> Identity:
        found = self._session(role)
        return Identity(f"{role.value}/cookie", {"cookie": "; ".join(f"{n}={found.cookie}" for n in COOKIE_NAMES)})

    def user_id(self, role: Role) -> str:
        if role not in self._users:
            reply = self.client.request("GET", "/api/v1/me", self.who(role))
            found = text(reply.json(), "user", "id")
            if found is None:
                raise Unavailable(f"{role.value}'s user id is unreadable (HTTP {reply.status})")
            self._users[role] = found
        return self._users[role]

    def close(self) -> None:
        for role, found in list(self._sessions.items()):
            with contextlib.suppress(httpx.HTTPError, TargetRefused, OutOfScope):
                self.client.request(
                    "POST", "/api/auth/sign-out", Identity(role.value, {"x-session-token": found.token})
                )
        self._sessions.clear()
