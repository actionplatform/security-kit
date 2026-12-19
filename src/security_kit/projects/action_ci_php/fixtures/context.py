"""What an Action CI PHP case receives, and the registry its case modules register into."""

from __future__ import annotations

from dataclasses import dataclass

from security_kit.core.errors import Unavailable
from security_kit.core.http import Client
from security_kit.core.redact import Redactor
from security_kit.core.registry import Registry
from security_kit.core.settings import Settings
from security_kit.projects.action_ci_php.fixtures.accounts import Accounts


@dataclass
class Context:
    settings: Settings
    client: Client
    accounts: Accounts
    redactor: Redactor

    def named(self, key: str) -> str:
        found = self.settings.named_ids.get(key)
        if not found:
            raise Unavailable(f"KIT_NAMED_IDS__{key.upper()} is not set")
        return found


registry: Registry[Context] = Registry()
case = registry.case
