"""For every case: the flaw that makes the fake Action CI PHP vulnerable. The secure fake has none."""

from __future__ import annotations

FLAWS: dict[str, frozenset[str]] = {
    "CIPHP-AUTH-ANON": frozenset({"anon"}),
    "CIPHP-AUTH-UNIFORM": frozenset({"enumerate"}),
    "CIPHP-AUTH-COOKIE": frozenset({"cookie"}),
    "CIPHP-AUTH-FIXATION": frozenset({"fixation"}),
    "CIPHP-HTTP-HEADERS": frozenset({"headers"}),
    "CIPHP-INPUT-REFLECT": frozenset({"reflect"}),
    "CIPHP-SECRETS-FILES": frozenset({"files"}),
    "CIPHP-CSRF-POST": frozenset({"csrf"}),
    "CIPHP-AUTHZ-ADMIN": frozenset({"authz"}),
    "CIPHP-AUTH-LOGOUT": frozenset({"logout"}),
    "CIPHP-AUTH-THROTTLE": frozenset({"throttle"}),
    "CIPHP-HTTP-METHODS": frozenset({"methods"}),
    "CIPHP-HTTP-CORS": frozenset({"cors"}),
    "CIPHP-INPUT-ERRORS": frozenset({"sqlerr"}),
    "CIPHP-WEBHOOK-UNSIGNED": frozenset({"webhook"}),
}
