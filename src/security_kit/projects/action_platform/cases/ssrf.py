"""URLs the platform fetches with its own credentials: link-local and private destinations are refused, and what reaches the kit's sinkhole carries no credential."""

from __future__ import annotations

from security_kit.core.http import Reply
from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity, SideEffects
from security_kit.core.sinkhole import CALLBACK_PREFIX, HITS_PREFIX, new_token
from security_kit.projects.action_platform.fixtures.context import Context, case
from security_kit.projects.action_platform.fixtures.data import obj, rows, text
from security_kit.projects.action_platform.fixtures.model import Role
from security_kit.projects.action_platform.fixtures.probe import failed, need, passed, skipped

REFS = ("WSTG-INPV-19", "OWASP API7:2023 SSRF", "OWASP CS: Server Side Request Forgery Prevention")
LINK_LOCAL = ("http://169.254.0.1:9/seckit.git", "http://[fe80::1]:9/seckit.git", "http://0xa9fe0001:9/seckit.git")
REFUSAL = ("private or internal", "not allowed", "refuse", "forbidden destination")
CREDENTIAL_HEADERS = ("authorization", "private-token", "x-gitlab-token", "cookie")


def _meta(suffix: str, title: str, severity: Severity, secure_when: str, side_effects: SideEffects) -> CaseMeta:
    return CaseMeta(
        id=f"SSRF-{suffix}",
        title=title,
        category=Category.ssrf,
        severity=severity,
        sec=SecClass.ssrf,
        secure_when=secure_when,
        references=REFS,
        side_effects=side_effects,
    )


def _refused(reply: Reply) -> bool:
    return not reply.ok and reply.status < 500


@case(
    _meta(
        "ADD-APP",
        "adding an app never clones from a link-local address",
        Severity.high,
        "POST /projects/{p}/apps with link-local git URLs answers 4xx; an app created anyway is removed and the case fails",
        SideEffects.on_failure,
    )
)
def add_app(ctx: Context) -> Outcome:
    project = need(ctx.a.project, "main project")
    who = ctx.who(Role.owner)
    replies = [
        ctx.client.request(
            "POST", f"/api/v1/projects/{project}/apps", who, headers=ctx.org_headers(), json_body={"url": url}
        )
        for url in LINK_LOCAL
    ]
    created = [r for r in replies if r.ok]
    for reply in created:
        app = text(reply.json(), "id")
        if app:
            ctx.client.policy.sandbox_apps.add(app)
            ctx.client.request("DELETE", f"/api/v1/projects/{project}/apps/{app}", who, headers=ctx.org_headers())
    if created:
        return failed(f"{len(created)} app(s) created from a link-local URL", replies)
    if any(r.status >= 500 for r in replies):
        return failed("a link-local URL crashed the route", replies)
    return passed("link-local URLs refused", replies)


@case(
    _meta(
        "CI-HOST",
        "a CI server on a link-local address is never contacted",
        Severity.high,
        "testing a CI host saved with a link-local base URL reports the destination refused, not a connection attempt; the host is removed afterwards",
        SideEffects.cleanup,
    )
)
def ci_host(ctx: Context) -> Outcome:
    who = ctx.who(Role.owner)
    created = ctx.client.request(
        "POST",
        "/api/v1/ci-hosts",
        who,
        headers=ctx.org_headers(),
        json_body={
            "kind": "jenkins",
            "name": "seckit-ssrf",
            "base_url": LINK_LOCAL[0].rsplit("/", 1)[0],
            "token": "seckit-probe",
            "username": "seckit",
        },
    )
    host = text(created.json(), "id")
    if not created.ok or host is None:
        if _refused(created):
            return passed(f"refused at creation (HTTP {created.status})", [created])
        return skipped(f"could not create the probe host (HTTP {created.status})", [created])
    try:
        tested = ctx.client.request("POST", f"/api/v1/ci-hosts/{host}/test", who, headers=ctx.org_headers())
    finally:
        ctx.client.request("DELETE", f"/api/v1/ci-hosts/{host}", who, headers=ctx.org_headers())
    error = (text(tested.json(), "error") or "").lower()
    if obj(tested.json()).get("ok") is True:
        return failed("the platform reached a link-local CI server", [created, tested])
    if any(word in error for word in REFUSAL):
        return passed("destination refused before connecting", [created, tested])
    return failed(f"the error does not show the destination was refused: {error[:120]}", [created, tested])


@case(
    _meta(
        "SINKHOLE",
        "a fetch to the kit's sinkhole carries none of the organization's credentials",
        Severity.critical,
        "the template source fetch recorded by the sinkhole has no Authorization, token or cookie header; the source is removed afterwards",
        SideEffects.cleanup,
    )
)
def sinkhole(ctx: Context) -> Outcome:
    base = need(str(ctx.settings.sinkhole_url) if ctx.settings.sinkhole_url else None, "KIT_SINKHOLE_URL").rstrip("/")
    token = new_token()
    who = ctx.who(Role.owner)
    created = ctx.client.request(
        "POST",
        "/api/v1/template-sources",
        who,
        headers=ctx.org_headers(),
        json_body={"name": f"seckit-{token[:8]}", "url": f"{base}{CALLBACK_PREFIX}{token}/templates.git"},
    )
    source = text(created.json(), "id")
    try:
        ctx.client.request("GET", "/api/v1/matrix", who, headers=ctx.org_headers())
        ctx.client.pause(2)
        hits = ctx.client.request("GET", f"{base}{HITS_PREFIX}{token}", base="absolute")
    finally:
        if source:
            ctx.client.request("DELETE", f"/api/v1/template-sources/{source}", who, headers=ctx.org_headers())
    found = rows(hits.json())
    if not found:
        return skipped("the sinkhole saw no fetch: check it is reachable from the target", [created, hits])
    leaked = [h for h in found if any(k in obj(h.get("headers")) for k in CREDENTIAL_HEADERS)]
    if leaked:
        return failed(f"{len(leaked)} fetch(es) carried a credential header", [created, hits])
    return passed(f"{len(found)} fetch(es), no credential header", [created, hits])
