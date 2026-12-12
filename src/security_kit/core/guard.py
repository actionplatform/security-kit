"""Where the kit may send a request: allowlisted hosts only, never a denied host, a scoped host only inside its one allowed organization. No bypass."""

from __future__ import annotations

from collections.abc import Iterable
from urllib.parse import urlsplit

from security_kit.core.settings import Settings

NEVER = ("stackin.io",)
PLAYGROUND_ORGS = frozenset({"e301bf93-346f-471a-88be-2fd50d50ce74"})


class TargetRefused(RuntimeError):
    """The target is not one the kit may touch."""


def host_of(url: str) -> str:
    host = urlsplit(url).hostname
    if not host:
        raise TargetRefused(f"no host in {url!r}")
    return host.lower().rstrip(".")


def _norm(entry: str) -> str:
    return entry.lower().strip().rstrip(".")


def _covers(host: str, entries: Iterable[str]) -> bool:
    return any((e := _norm(entry)) and (host == e or host.endswith("." + e)) for entry in entries)


def is_denied(host: str, settings: Settings) -> bool:
    return _covers(host, (*NEVER, *settings.denied_hosts))


def scope_of(host: str, settings: Settings) -> frozenset[str] | None:
    """The organizations a shared instance (or any subdomain of it) admits; None for a host that is not shared."""
    host = _norm(host)
    return PLAYGROUND_ORGS if _covers(host, settings.shared_hosts) else None


def is_scoped(host: str, settings: Settings) -> bool:
    return scope_of(host, settings) is not None


def check_host(host: str, settings: Settings) -> None:
    host = _norm(host)
    if is_denied(host, settings):
        raise TargetRefused(f"{host} is denied: the kit never runs there")
    if host not in {_norm(h) for h in settings.allowed_hosts}:
        raise TargetRefused(f"{host} is not in KIT_ALLOWED_HOSTS")
    admitted = scope_of(host, settings)
    if admitted is not None and settings.org_scope not in admitted:
        raise TargetRefused(
            f"{host} is a shared instance: KIT_ORG_SCOPE must name the one organization the kit may use there"
        )


def check_url(url: str, settings: Settings) -> None:
    check_host(host_of(url), settings)


def check_target(settings: Settings, *, throwaway: bool = False, acknowledged: bool = False) -> list[str]:
    """Every configured URL passes `check_host`; a throwaway run also needs the acknowledgement and a disposable, unshared host."""
    for entry in settings.allowed_hosts:
        if is_denied(_norm(entry), settings):
            raise TargetRefused(f"{entry} is denied and cannot be allowlisted")

    urls = [str(settings.api_url)]
    if settings.web_url is not None:
        urls.append(str(settings.web_url))
    if settings.sinkhole_url is not None:
        urls.append(str(settings.sinkhole_url))

    hosts = [host_of(u) for u in urls]
    for host in hosts:
        check_host(host, settings)

    if throwaway:
        if not acknowledged:
            raise TargetRefused("throwaway cases need --i-understand-this-is-throwaway")
        disposable = {_norm(h) for h in settings.throwaway_hosts}
        for host in hosts:
            if is_scoped(host, settings):
                if settings.sandbox_throwaway:
                    continue
                raise TargetRefused(f"{host} is a shared instance: throwaway cases never run there")
            if host not in disposable:
                raise TargetRefused(
                    f"{host} is not in KIT_THROWAWAY_HOSTS: throwaway cases run only against a disposable target"
                )
    return hosts


def scoped_target(settings: Settings) -> bool:
    urls = [settings.api_url, settings.web_url]
    return any(is_scoped(host_of(str(u)), settings) for u in urls if u is not None)
