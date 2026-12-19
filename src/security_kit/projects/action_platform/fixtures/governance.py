"""Reads of an app's scopes, releases and the freezes holding them now, shared by governance and throwaway cases."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import JsonValue

from security_kit.core.http import Reply
from security_kit.projects.action_platform.fixtures.context import Context
from security_kit.projects.action_platform.fixtures.data import Row, rows, text
from security_kit.projects.action_platform.fixtures.model import Role


def scopes_of(ctx: Context) -> list[Row]:
    return rows(
        ctx.client.request(
            "GET", f"/api/v1/projects/{ctx.a.project}/apps/{ctx.a.app}/scopes", ctx.who(Role.owner)
        ).json()
    )


def latest_release(ctx: Context) -> str | None:
    found = rows(
        ctx.client.request(
            "GET", f"/api/v1/projects/{ctx.a.project}/apps/{ctx.a.app}/releases", ctx.who(Role.owner)
        ).json()
    )
    return (text(found[0], "version") or text(found[0], "tag")) if found else None


def deploy(ctx: Context, role: Role, body: JsonValue) -> Reply:
    return ctx.client.request(
        "POST", f"/api/v1/projects/{ctx.a.project}/apps/{ctx.a.app}/deploy", ctx.who(role), json_body=body
    )


def on_now(freeze: Row, now: datetime) -> bool:
    try:
        start = datetime.fromisoformat(text(freeze, "starts_at") or "")
        end = datetime.fromisoformat(text(freeze, "ends_at") or "")
    except ValueError:
        return False
    start, end = start.replace(tzinfo=None), end.replace(tzinfo=None)
    local = now.replace(tzinfo=None)
    if text(freeze, "repeat") == "weekly":
        if local < start:
            return False
        offset = (local - start) % timedelta(days=7)
        return offset < (end - start)
    return start <= local < end


def held_scopes(ctx: Context) -> list[str]:
    """The app's scopes an enabled freeze holds now, in the organization's time zone."""
    who = ctx.who(Role.owner)
    tz_name = (
        text(ctx.client.request("GET", "/api/v1/settings/timezone", who, headers=ctx.org_headers()).json(), "timezone")
        or "UTC"
    )
    try:
        now = datetime.now(ZoneInfo(tz_name))
    except ZoneInfoNotFoundError:
        now = datetime.now(UTC)
    freezes = rows(ctx.client.request("GET", "/api/v1/freezes", who, headers=ctx.org_headers()).json())
    held: set[str] = set()
    scopes = scopes_of(ctx)
    for freeze in freezes:
        if freeze.get("enabled") is not True or not on_now(freeze, now):
            continue
        project = text(freeze, "project_id")
        apps = freeze.get("app_ids")
        if project and project != ctx.a.project:
            continue
        if isinstance(apps, list) and apps and ctx.a.app not in apps:
            continue
        criticalities = freeze.get("criticalities")
        for scope in scopes:
            if isinstance(criticalities, list) and text(scope, "criticality") in criticalities:
                held.add(text(scope, "name") or "")
    return sorted(h for h in held if h)
