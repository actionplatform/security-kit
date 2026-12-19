"""Signing in to the web UI: the kit reads the login form, posts the provisioned credentials and keeps the session cookies."""

from __future__ import annotations

from security_kit.core.errors import Unavailable
from security_kit.core.http import ANONYMOUS, Client, Identity
from security_kit.core.settings import Account, Settings
from security_kit.projects.action_ci_php.fixtures.web import (
    CSRF_FIELD,
    FORM_TYPE,
    REDIRECTS,
    cookie_header,
    csrf_of,
    form,
    location,
    set_cookies,
)

LOGIN = "/session/login"
ADMIN = "admin"
USER = "user"


class Accounts:
    def __init__(self, client: Client, settings: Settings) -> None:
        self.client = client
        self.settings = settings
        self._identities: dict[str, Identity] = {}
        for account in settings.accounts.values():
            if account.password is not None:
                client.redactor.register(account.password.get_secret_value())

    def account(self, role: str) -> Account:
        found = self.settings.accounts.get(role)
        if found is None or found.email is None or found.password is None:
            raise Unavailable(f"KIT_ACCOUNTS__{role.upper()}__EMAIL and __PASSWORD are not set")
        return found

    def has(self, role: str) -> bool:
        found = self.settings.accounts.get(role)
        return found is not None and found.email is not None and found.password is not None

    def who(self, role: str) -> Identity:
        if role not in self._identities:
            self._identities[role] = self._sign_in(role)
        return self._identities[role]

    def _sign_in(self, role: str) -> Identity:
        email, password = self.credentials(role)
        page = self.client.request("GET", LOGIN)
        token = csrf_of(page)
        jar = set_cookies(page)
        if token is None or not jar:
            raise Unavailable("the login page gave no session cookie or CSRF token")
        reply = self.client.request(
            "POST",
            LOGIN,
            ANONYMOUS,
            content=form(email=email, password=password, **{CSRF_FIELD: token}),
            headers={**FORM_TYPE, **cookie_header(jar)},
        )
        if reply.status not in REDIRECTS or "session/login" in location(reply):
            raise Unavailable(f"{role} could not sign in (HTTP {reply.status})")
        jar |= set_cookies(reply)
        for value in jar.values():
            self.client.redactor.register(value)
        return Identity(f"{role}/session", cookie_header(jar))

    def csrf(self, role: str) -> str:
        found = csrf_of(self.client.request("GET", "/", self.who(role)))
        if found is None:
            raise Unavailable(f"{role}'s pages carry no CSRF token")
        return found

    def credentials(self, role: str) -> tuple[str, str]:
        account = self.account(role)
        if account.email is None or account.password is None:
            raise Unavailable(f"{role} has no e-mail and password")
        return account.email, account.password.get_secret_value()
