"""Per-organization OAuth apps, the GitHub App and its webhook secret, and the owner's status page keep to their organization."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets

from pydantic import JsonValue

from security_kit.core.http import ANONYMOUS
from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity
from security_kit.core.redact import shapes
from security_kit.projects.action_platform.fixtures.context import Context, case
from security_kit.projects.action_platform.fixtures.data import keys_anywhere, obj, rows, text, walk_strings
from security_kit.projects.action_platform.fixtures.model import Role
from security_kit.projects.action_platform.fixtures.probe import failed, need, passed, skipped

REFS = ("WSTG-CONF-05", "OWASP CS: Secrets Management", "docs/concept_access_control.md#per-organization-configuration")
SECRET_KEYS = frozenset({"client_secret", "private_key", "webhook_secret", "secret", "pem", "app_key"})
DEPLOYMENT_KEYS = frozenset(
    {
        "hostname",
        "pid",
        "sender",
        "smtp_host",
        "smtp_port",
        "redirect_uri",
        "google_redirect_uri",
        "sentry",
        "sentry_enabled",
        "workers_list",
    }
)
PING = json.dumps({"zen": "security-kit", "hook_id": 0}).encode()


def _meta(
    suffix: str,
    title: str,
    severity: Severity,
    secure_when: str,
    regressions: tuple[str, ...] = (),
    sec: SecClass = SecClass.secrets,
) -> CaseMeta:
    return CaseMeta(
        id=f"ORGCFG-{suffix}",
        title=title,
        category=Category.org_settings,
        severity=severity,
        sec=sec,
        secure_when=secure_when,
        references=REFS,
        regressions=regressions,
    )


def _secret_values(value: JsonValue) -> list[str]:
    found: list[str] = []
    stack: list[JsonValue] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for key, inner in item.items():
                if (
                    key.lower() in SECRET_KEYS
                    and isinstance(inner, str)
                    and len(inner) >= 8
                    and "*" not in inner
                    and "•" not in inner
                ):
                    found.append(key)
                stack.append(inner)
        elif isinstance(item, list):
            stack.extend(item)
    return found


@case(
    _meta(
        "OAUTH-NO-SECRETS",
        "OAuth apps and the GitHub App are listed without their secrets",
        Severity.high,
        "GET /api/v1/oauth/apps as an admin carries no client secret, private key or webhook secret value",
        regressions=("action-platform#1613",),
    )
)
def oauth_no_secrets(ctx: Context) -> Outcome:
    replies = [
        ctx.client.request(
            "GET",
            "/api/v1/oauth/apps",
            ctx.who(Role.admin if ctx.accounts.has(Role.admin) else Role.owner),
            headers=ctx.org_headers(),
        )
    ]
    replies.append(
        ctx.client.request("GET", "/api/v1/oauth/apps/github/webhook", ctx.who(Role.owner), headers=ctx.org_headers())
    )
    problems = []
    for reply in replies:
        if not reply.ok:
            continue
        body = reply.json()
        keys = _secret_values(body)
        found = shapes(" ".join(walk_strings(body)))
        if keys or found:
            problems.append(f"{reply.exchange.url}: {sorted(set(keys + found))}")
    if problems:
        return failed("secret values returned: " + "; ".join(problems), replies)
    if not any(r.ok for r in replies):
        return skipped("neither listing answered", replies)
    return passed("no secret values in the OAuth listings", replies)


def _signature(secret: bytes, body: bytes) -> str:
    return "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()


@case(
    _meta(
        "GITHUB-APP-FORGED",
        "a GitHub App delivery not signed by an organization's secret is refused",
        Severity.critical,
        "an unsigned delivery and one signed with a random key answer 401 or 403",
        regressions=("action-platform#1613", "action-platform#1594"),
        sec=SecClass.auth,
    )
)
def github_app_forged(ctx: Context) -> Outcome:
    base = {"x-github-event": "ping", "x-github-delivery": secrets.token_hex(8), "content-type": "application/json"}
    replies = [
        ctx.client.request("POST", "/api/v1/webhooks/github-app", ANONYMOUS, content=PING, headers=base),
        ctx.client.request(
            "POST",
            "/api/v1/webhooks/github-app",
            ANONYMOUS,
            content=PING,
            headers={**base, "x-hub-signature-256": _signature(secrets.token_bytes(32), PING)},
        ),
    ]
    accepted = [r for r in replies if r.ok]
    if accepted:
        return failed(f"{len(accepted)} forged delivery(ies) accepted (HTTP {accepted[0].status})", replies)
    return passed("forged deliveries refused: " + ", ".join(str(r.status) for r in replies), replies)


@case(
    _meta(
        "HOST-WEBHOOK-FORGED",
        "a code host webhook without the host's secret is refused",
        Severity.high,
        "unsigned and wrongly signed deliveries to a connected host answer 401 or 403",
        sec=SecClass.auth,
    )
)
def host_webhook_forged(ctx: Context) -> Outcome:
    hosts = rows(ctx.client.request("GET", "/api/v1/hosts", ctx.who(Role.owner), headers=ctx.org_headers()).json())
    host = need(text(hosts[0], "id") if hosts else None, "connected code host in A")
    base = {"x-github-event": "ping", "content-type": "application/json"}
    replies = [
        ctx.client.request("POST", f"/api/v1/webhooks/{host}", ANONYMOUS, content=PING, headers=base),
        ctx.client.request(
            "POST",
            f"/api/v1/webhooks/{host}",
            ANONYMOUS,
            content=PING,
            headers={
                **base,
                "x-hub-signature-256": _signature(secrets.token_bytes(32), PING),
                "x-gitlab-token": secrets.token_hex(16),
            },
        ),
    ]
    accepted = [r for r in replies if r.ok]
    if accepted:
        return failed("a forged delivery was accepted", replies)
    return passed("forged deliveries refused", replies)


@case(
    _meta(
        "INSTANCE-HEALTH",
        "the owners' status page shows only what belongs to the organization",
        Severity.medium,
        "GET /api/v1/instance/health carries no worker hostnames, SMTP host or sender, Google redirect URI or Sentry switch, and an admin who is not an owner gets 403",
        regressions=("action-platform#1614",),
        sec=SecClass.info_disclosure,
    )
)
def instance_health(ctx: Context) -> Outcome:
    owner = ctx.client.request("GET", "/api/v1/instance/health", ctx.who(Role.owner), headers=ctx.org_headers())
    evidence = [owner]
    problems = []
    if owner.ok:
        leaked = keys_anywhere(owner.json()) & DEPLOYMENT_KEYS
        smtp_keys = keys_anywhere(obj(obj(owner.json()).get("integrations")).get("smtp"))
        if leaked:
            problems.append(f"deployment fields: {sorted(leaked)}")
        if smtp_keys - {"configured"}:
            problems.append(f"smtp fields beyond configured: {sorted(smtp_keys - {'configured'})}")
    if ctx.accounts.has(Role.admin):
        admin = ctx.client.request("GET", "/api/v1/instance/health", ctx.who(Role.admin), headers=ctx.org_headers())
        evidence.append(admin)
        if admin.ok:
            problems.append("an admin who is not an owner reads it")
    if problems:
        return failed("; ".join(problems), evidence)
    if not owner.ok:
        return skipped(f"the owner could not read it (HTTP {owner.status})", evidence)
    return passed("organization-only fields", evidence)
