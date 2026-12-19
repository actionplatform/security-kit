"""What a case receives, and the registry every case module registers into."""

from __future__ import annotations

from dataclasses import dataclass

from security_kit.core.http import Client, Identity
from security_kit.core.redact import Redactor
from security_kit.core.registry import Registry
from security_kit.core.settings import Settings
from security_kit.projects.action_platform.fixtures.accounts import Accounts, Limited, Unavailable
from security_kit.projects.action_platform.fixtures.model import Role
from security_kit.projects.action_platform.fixtures.world import Org, World


@dataclass
class Context:
    settings: Settings
    client: Client
    accounts: Accounts
    world: World
    redactor: Redactor

    @property
    def a(self) -> Org:
        return self.world.a

    @property
    def b(self) -> Org:
        return self.world.b

    def who(self, role: Role) -> Identity:
        return self.accounts.who(role)

    def limited(self, name: Limited) -> Identity:
        return self.accounts.limited(name)

    def org_headers(self, org: str | None = None) -> dict[str, str]:
        found = org or self.world.a.organization
        return {"x-organization": found} if found else {}

    def require_web(self) -> None:
        if self.settings.web_url is None:
            raise Unavailable("KIT_WEB_URL is not set")


registry: Registry[Context] = Registry()
case = registry.case
