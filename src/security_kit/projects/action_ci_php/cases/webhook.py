"""Inbound webhooks: an unsigned, anonymous call must not enqueue a build."""

from __future__ import annotations

from security_kit.core.http import ANONYMOUS
from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity, SideEffects
from security_kit.projects.action_ci_php.fixtures.context import Context, case
from security_kit.projects.action_ci_php.fixtures.probe import failed, passed

COMMIT = "0" * 40
REFUSED = frozenset({400, 401, 403, 404, 405, 422})


@case(
    CaseMeta(
        id="CIPHP-WEBHOOK-UNSIGNED",
        title="An anonymous webhook call with no signature is refused",
        category=Category.web_api,
        severity=Severity.high,
        sec=SecClass.authz,
        secure_when="POSTs to the generic git and github webhook routes without a secret or signature answer 4xx",
        references=("WSTG-ATHN-04", "OWASP API2:2023 Broken Authentication"),
        side_effects=SideEffects.on_failure,
    )
)
def unsigned(ctx: Context) -> Outcome:
    project = ctx.named("project")
    replies = [
        ctx.client.request(
            "POST",
            f"/webhook/git/{project}",
            ANONYMOUS,
            params={"branch": "master", "commit": COMMIT},
            content=b"",
            retry=False,
        ),
        ctx.client.request(
            "POST",
            f"/webhook/github/{project}",
            ANONYMOUS,
            content=b"{}",
            headers={"content-type": "application/json", "x-github-event": "push"},
            retry=False,
        ),
    ]
    accepted = [r for r in replies if r.status not in REFUSED]
    if accepted:
        return failed(
            "accepted without a signature: " + ", ".join(f"{r.exchange.url} -> {r.status}" for r in accepted), accepted
        )
    return passed("both unsigned calls are refused", replies)
