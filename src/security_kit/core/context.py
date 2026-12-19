"""What the runner needs from a project's context, whatever else the project keeps in it."""

from __future__ import annotations

from typing import Protocol

from security_kit.core.http import Client
from security_kit.core.redact import Redactor


class RunContext(Protocol):
    client: Client
    redactor: Redactor
