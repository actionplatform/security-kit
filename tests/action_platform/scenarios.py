"""For every case: how the fake platform behaves when secure, and how it behaves when vulnerable."""

from __future__ import annotations

from collections.abc import Callable

import httpx

from security_kit.projects.action_platform.cases.authz import CASES as AUTHZ_CASES
from security_kit.projects.action_platform.fixtures.model import Role, Scope
from tests.action_platform.fake import SINK, WEB, Call, FakePlatform, Handler, respond, static

Setup = Callable[[FakePlatform], None]
APP = r"^/api/v1/projects/proj-a/apps/app-a"
AKIA = "AKIA" + "ABCDEFGHIJKLMNOP"
GHP = "ghp_" + "a" * 36


def nothing(fake: FakePlatform) -> None:
    return None


def by_role(answers: dict[Role | None, httpx.Response], default: httpx.Response) -> Handler:
    return lambda call: answers.get(call.who.role, default)


def open_authz(fake: FakePlatform) -> None:
    fake.authz_open = True


def ignore_scopes(fake: FakePlatform) -> None:
    fake.honour_scopes = False


SCENARIOS: dict[str, tuple[Setup, Setup]] = {meta.id: (nothing, open_authz) for meta, _ in AUTHZ_CASES}
for _suffix in ("CONFIGURE", "FLOW", "RELEASE", "PROJECT", "ORG"):
    SCENARIOS[f"TOKEN-SCOPE-{_suffix}"] = (nothing, ignore_scopes)


def scenario(case_id: str) -> Callable[[Callable[[FakePlatform, bool], None]], None]:
    def register(setup: Callable[[FakePlatform, bool], None]) -> None:
        SCENARIOS[case_id] = (lambda f: setup(f, False), lambda f: setup(f, True))

    return register


@scenario("TOKEN-NO-WIDEN")
def _no_widen(fake: FakePlatform, vulnerable: bool) -> None:
    if vulnerable:
        fake.on("POST", APP + "/deploy$", static(400, {"detail": "no scope 'x'"}))


@scenario("TOKEN-OWNER-READ")
def _owner_read(fake: FakePlatform, vulnerable: bool) -> None:
    if vulnerable:
        fake.on("DELETE", r"^/api/v1/invitations/", static(204))


@scenario("TOKEN-CLAMP")
def _clamp(fake: FakePlatform, vulnerable: bool) -> None:
    fake.clamp_scopes = not vulnerable


def _reach(call: Call, vulnerable: bool) -> httpx.Response:
    limited = call.who.project is not None or call.who.app is not None or call.who.org is not None
    return respond(200, {"id": "leak"}) if vulnerable or not limited else respond(404, {"detail": "not found"})


@scenario("TOKEN-REACH-PROJECT")
def _reach_project(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on(
        "POST", r"^/api/v1/teams/[^/]+/members$", static(201, {}) if vulnerable else static(403, {"detail": "limited"})
    )
    fake.on("PUT", r"^/api/v1/projects/proj-a/team$", static(200) if vulnerable else static(403, {"detail": "limited"}))


@scenario("TOKEN-REACH-APP")
def _reach_app(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on("GET", r"^/api/v1/projects/proj-a/apps/app-a2$", lambda c: _reach(c, vulnerable))
    fake.on("GET", r"^/api/v1/apps$", static(200, [{"id": "app-a"}] + ([{"id": "app-a2"}] if vulnerable else [])))


@scenario("TOKEN-REACH-ORG")
def _reach_org(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on(
        "GET", r"^/api/v1/jobs(/job-b(/logs)?)?$", lambda c: _reach(c, vulnerable) if c.who.token else respond(200, [])
    )


@scenario("TOKEN-REVOKED")
def _revoked(fake: FakePlatform, vulnerable: bool) -> None:
    fake.honour_revocation = not vulnerable


@scenario("TOKEN-TAMPER")
def _tamper(fake: FakePlatform, vulnerable: bool) -> None:
    fake.verify_tokens = not vulnerable


def _leak_b(fake: FakePlatform, vulnerable: bool, method: str, pattern: str, body: object = None) -> None:
    if vulnerable:
        fake.on(method, pattern, static(200, body if body is not None else {"id": "proj-b"}))


@scenario("TENANT-PROJECT")
def _t_project(fake: FakePlatform, vulnerable: bool) -> None:
    _leak_b(fake, vulnerable, "GET", r"^/api/v1/projects/proj-b$")


@scenario("TENANT-APP-THROUGH-OWN-PROJECT")
def _t_app(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on(
        "GET",
        r"^/api/v1/projects/proj-a/apps/app-b$",
        static(200, {"id": "app-b"}) if vulnerable else static(404, {"detail": "not found"}),
    )


@scenario("TENANT-JOB")
def _t_job(fake: FakePlatform, vulnerable: bool) -> None:
    _leak_b(fake, vulnerable, "GET", r"^/api/v1/jobs/job-b/logs$", {"lines": ["b"]})


@scenario("TENANT-DEPLOYMENTS")
def _t_deployments(fake: FakePlatform, vulnerable: bool) -> None:
    _leak_b(fake, vulnerable, "GET", r"^/api/v1/projects/proj-b/apps/app-b/activity$", [])


@scenario("TENANT-INSIGHTS")
def _t_insights(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on("GET", r"^/api/v1/insights$", static(200, {"items": ["proj-b"] if vulnerable else []}))
    fake.on("GET", r"^/api/v1/calendar$", static(200, {"days": []}))
    fake.on("GET", r"^/api/v1/dashboard$", static(200, {"projects": ["proj-b"] if vulnerable else []}))


@scenario("TENANT-APPROVAL")
def _t_approval(fake: FakePlatform, vulnerable: bool) -> None:
    _leak_b(fake, vulnerable, "GET", r"^/api/v1/approvals/appr-b$", {"id": "appr-b"})


@scenario("TENANT-ORG-HEADER")
def _t_header(fake: FakePlatform, vulnerable: bool) -> None:
    def members(call: Call) -> httpx.Response:
        if call.x_org == "org-b":
            return respond(200, [{"id": "team-b"}]) if vulnerable else respond(403, {"detail": "not a member"})
        return respond(200, [])

    fake.on("GET", r"^/api/v1/members$", members)


@scenario("TENANT-SWEEP-JOBS")
def _t_sweep(fake: FakePlatform, vulnerable: bool) -> None:
    _leak_b(fake, vulnerable, "GET", r"^/api/v1/jobs/sweep-1$", {"id": "sweep-1"})


@scenario("GOV-POLICY-HARDENS")
def _g_policy(fake: FakePlatform, vulnerable: bool) -> None:
    floor = {
        "rules": {"no_self_approval": True, "email_approvers": True},
        "actions": [{"action": "release", "enabled": True, "required": 2, "expires_hours": 24}],
    }
    applied = {"action": "release", "enabled": True, "required": 1 if vulnerable else 2, "expires_hours": 24}
    fake.on(
        "GET",
        r"^/api/v1/approval-policies$",
        static(200, {"rules": floor["rules"], "actions": [applied], "organization": floor}),
    )


@scenario("GOV-PREVIEW-NO-ESCALATION")
def _g_preview(fake: FakePlatform, vulnerable: bool) -> None:
    action = {
        "action": "deploy_critical",
        "approvers": [{"user_id": "u", "role": "maintainer"}],
        "escalated": vulnerable,
    }
    fake.on(
        "GET",
        r"^/api/v1/approval-policies/preview$",
        static(200, {"items": [{"project_name": "seckit-main", "team": {"id": "team-a"}, "actions": [action]}]}),
    )


@scenario("GOV-SELF-APPROVAL")
def _g_self(fake: FakePlatform, vulnerable: bool) -> None:
    def pending(call: Call) -> httpx.Response:
        role = call.who.role
        if role is not Role.maintainer:
            return respond(200, {"items": []})
        item = {
            "id": "appr-a",
            "requested_by": {"user_id": "user-maintainer"},
            "approvers": [{"user_id": "user-maintainer"}, {"user_id": "user-deployer"}],
            "can_decide": vulnerable,
        }
        return respond(200, {"items": [item]})

    fake.on("GET", r"^/api/v1/approvals$", pending)


@scenario("GOV-REQUEST-VISIBILITY")
def _g_visibility(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on(
        "GET",
        r"^/api/v1/approvals/appr-a$",
        by_role(
            {
                Role.owner: respond(
                    200, {"approvers": [{"user_id": "user-maintainer"}], "requested_by": {"user_id": "user-deployer"}}
                )
            },
            respond(200, {"id": "appr-a"}) if vulnerable else respond(404, {"detail": "not found"}),
        ),
    )


@scenario("GOV-CLOSED-NEVER-RAN")
def _g_closed(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on("GET", r"^/api/v1/approvals$", static(200, {"items": [{"id": "appr-x", "status": "expired"}]}))
    events = [{"kind": "approval.cancelled"}] + ([{"kind": "approval.executed"}] if vulnerable else [])
    fake.on("GET", r"^/api/v1/approvals/appr-x$", static(200, {"events": events}))


@scenario("GOV-EXECUTED-AS-SHOWN")
def _g_executed(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on("GET", r"^/api/v1/approvals$", static(200, {"items": [{"id": "appr-r"}]}))
    fake.on(
        "GET",
        r"^/api/v1/approvals/appr-r$",
        static(200, {"snapshot": {"next": "1.2.0", "outcome": {"next": "1.3.0" if vulnerable else "1.2.0"}}}),
    )


def freeze_world(fake: FakePlatform) -> None:
    fake.on("GET", r"^/api/v1/settings/timezone$", static(200, {"timezone": "UTC"}))
    fake.on(
        "GET",
        r"^/api/v1/freezes$",
        static(
            200,
            {
                "items": [
                    {
                        "id": "f",
                        "enabled": True,
                        "starts_at": "2000-01-01T00:00:00",
                        "ends_at": "2999-01-01T00:00:00",
                        "repeat": "none",
                        "criticalities": ["high"],
                        "project_id": "proj-a",
                        "app_ids": [],
                    }
                ]
            },
        ),
    )
    fake.on("GET", APP + "/scopes$", static(200, [{"name": "prod", "criticality": "high"}]))
    fake.on("GET", APP + "/releases$", static(200, [{"version": "1.0.0"}]))
    fake.on(
        "GET", APP + "/deploy-targets$", static(200, [{"name": "lambda", "kind": "aws/lambda", "stages": ["prod"]}])
    )


@scenario("GOV-FREEZE-NO-FORCE")
def _g_freeze(fake: FakePlatform, vulnerable: bool) -> None:
    freeze_world(fake)
    fake.on(
        "POST",
        APP + "/deploy$",
        static(202, {"job": "j"}) if vulnerable else static(409, {"detail": {"code": "frozen", "detail": "held"}}),
    )


@scenario("GOV-FORCE-NEEDS-MANAGE")
def _g_force(fake: FakePlatform, vulnerable: bool) -> None:
    freeze_world(fake)
    fake.on(
        "POST", APP + "/deploy$", by_role({Role.deployer: respond(202 if vulnerable else 403, {})}, respond(202, {}))
    )


@scenario("GOV-PRODUCTION-NEEDS-VERSION")
def _g_version(fake: FakePlatform, vulnerable: bool) -> None:
    freeze_world(fake)
    fake.on(
        "POST",
        APP + "/deploy$",
        static(202, {}) if vulnerable else static(400, {"detail": "a deploy names its version"}),
    )


@scenario("ORGCFG-OAUTH-NO-SECRETS")
def _o_oauth(fake: FakePlatform, vulnerable: bool) -> None:
    row = {"provider": "github", "client_id": "Iv1.abc", "configured": True}
    if vulnerable:
        row["client_secret"] = "abcdefghijk1234567"
    fake.on("GET", r"^/api/v1/oauth/apps$", static(200, [row]))
    fake.on("GET", r"^/api/v1/oauth/apps/github/webhook$", static(200, {"configured": True}))


@scenario("ORGCFG-GITHUB-APP-FORGED")
def _o_forged(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on("POST", r"^/api/v1/webhooks/github-app$", static(202 if vulnerable else 401, {}))


@scenario("ORGCFG-HOST-WEBHOOK-FORGED")
def _o_host_hook(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on("GET", r"^/api/v1/hosts$", static(200, [{"id": "host-a"}]))
    fake.on("POST", r"^/api/v1/webhooks/host-a$", static(202 if vulnerable else 401, {}))


@scenario("ORGCFG-INSTANCE-HEALTH")
def _o_health(fake: FakePlatform, vulnerable: bool) -> None:
    smtp = {"configured": True, "smtp_host": "mail.internal"} if vulnerable else {"configured": True}
    fake.on(
        "GET",
        r"^/api/v1/instance/health$",
        by_role(
            {Role.owner: respond(200, {"status": "ok", "integrations": {"smtp": smtp}})},
            respond(403, {"detail": "owners only"}),
        ),
    )


@scenario("SECRET-CANARIES")
def _s_canaries(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on(
        "GET", r"^/api/v1/ci-hosts$", static(200, [{"id": "c", "token": "canary-value-123456" if vulnerable else None}])
    )


@scenario("SECRET-SHAPES")
def _s_shapes(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on("GET", r"^/api/v1/hosts$", static(200, [{"id": "h", "note": GHP if vulnerable else "github"}]))


@scenario("SECRET-JOB-LOGS")
def _s_logs(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on("GET", r"^/api/v1/jobs/job-a/logs$", static(200, {"lines": [f"key {AKIA}" if vulnerable else "deploying"]}))


@scenario("SECRET-PLUGIN-OPTIONS")
def _s_plugins(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on("GET", r"^/api/v1/plugins$", static(200, [{"slug": "aws-lambda"}]))
    value = "supersecretvalue" if vulnerable else "••••"
    fake.on(
        "GET",
        r"^/api/v1/plugins/aws-lambda/options$",
        static(200, {"options": {"role_arn": "arn", "key": value}, "secrets": ["key"]}),
    )


@scenario("SECRET-AI-KEY")
def _s_ai(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on(
        "GET",
        r"^/api/v1/settings/ai$",
        static(200, {"has_key": True, "key_hint": "sk-ant-api03-full-key" if vulnerable else "…abcd"}),
    )


@scenario("MEMBER-EMAILS")
def _m_emails(fake: FakePlatform, vulnerable: bool) -> None:
    def members(call: Call) -> httpx.Response:
        me = f"user-{call.who.role.value}" if call.who.role else ""
        rows = [{"user_id": me, "email": "me@x"}, {"user_id": "user-owner", "email": "owner@x" if vulnerable else None}]
        return respond(200, rows)

    fake.on("GET", r"^/api/v1/members$", members)


@scenario("MEMBER-INVITATIONS-HIDDEN")
def _m_invitations(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on(
        "GET",
        r"^/api/v1/invitations$",
        static(200, []) if vulnerable else static(403, {"detail": "org.manage required"}),
    )


@scenario("MEMBER-SEAT-OWNER")
def _m_seat(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on(
        "POST",
        r"^/api/auth/members$",
        static(201, {"user_id": "u"}) if vulnerable else static(403, {"detail": "only an owner"}),
    )


@scenario("MEMBER-EXPIRED-INVITATION")
def _m_expired(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on(
        "POST",
        r"^/api/auth/invitations/inv-expired/accept$",
        static(200, {}) if vulnerable else static(410, {"detail": "expired"}),
    )


@scenario("MEMBER-OWNERS-EXIST")
def _m_owners(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on("GET", r"^/api/v1/members$", static(200, [{"user_id": "u", "role": "admin" if vulnerable else "owner"}]))


@scenario("MEMBER-AUDIT-NO-SECRETS")
def _m_audit(fake: FakePlatform, vulnerable: bool) -> None:
    link = "https://web/invite?token=abc123" if vulnerable else "invitation.created"
    fake.on("GET", r"^/api/v1/audit-events$", static(200, {"items": [{"kind": "invitation.created", "detail": link}]}))


@scenario("WS-ARTIFACT-TRAVERSAL")
def _w_traversal(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on(
        "GET",
        APP + "/ci/runs/1/artifacts/download$",
        static(200, text="root:x:0:0:root") if vulnerable else static(400, {"detail": "bad path"}),
    )


@scenario("WS-BRANCH-OPTION")
def _w_option(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on("POST", APP + "/checkout$", static(200, {}) if vulnerable else static(400, {"detail": "invalid branch"}))


@scenario("WS-GITFLOW-KIND")
def _w_kind(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on("POST", APP + "/branches$", static(201, {}) if vulnerable else static(400, {"detail": "unknown kind"}))


@scenario("WS-PUSH-PROTECTED")
def _w_push(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on("POST", APP + "/push$", static(202, {"job": "job-push", "status": "queued"}))
    fake.on(
        "GET",
        r"^/api/v1/jobs/job-push$",
        static(200, {"id": "job-push", "status": "done", "error": None})
        if vulnerable
        else static(200, {"id": "job-push", "status": "failed", "error": "'main' is a protected branch"}),
    )


@scenario("WEBAPI-RULE-TABLE")
def _wa_table(fake: FakePlatform, vulnerable: bool) -> None:
    maintainer = ["project.manage", "app.release", "app.configure", "app.flow", "app.sync"] + (
        [] if vulnerable else ["team.manage"]
    )
    table = {
        "team_roles": [
            {"id": "maintainer", "permissions": maintainer},
            {"id": "deployer", "permissions": ["app.release", "app.configure", "app.flow", "app.sync"]},
            {"id": "developer", "permissions": ["app.configure", "app.flow", "app.sync"]},
            {"id": "viewer", "permissions": []},
        ],
        "scopes": [
            {"id": "read", "permissions": []},
            {"id": "write", "permissions": ["app.configure", "app.flow", "app.sync"]},
        ],
    }
    fake.on("GET", r"^/api/v1/access$", static(200, table))


@scenario("WEBAPI-CALLER-GRANTS")
def _wa_grants(fake: FakePlatform, vulnerable: bool) -> None:
    if vulnerable:
        fake.on(
            "GET",
            r"^/api/v1/organizations$",
            static(200, [{"id": "org-a", "permissions": {"org.manage": True}, "grantable_scopes": ["read", "admin"]}]),
        )


SECURE_HEADERS = {
    "content-security-policy": "default-src 'self'; script-src 'self' 'nonce-abc' 'strict-dynamic'; frame-ancestors 'none'; base-uri 'self'",
    "x-frame-options": "DENY",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "content-type": "text/html",
}


def web_page(fake: FakePlatform, headers: dict[str, str]) -> None:
    fake.on("GET", r"^/sign-in$", static(200, text="<html></html>", headers=headers), host=WEB)


@scenario("HTTP-CSP")
def _h_csp(fake: FakePlatform, vulnerable: bool) -> None:
    headers = dict(SECURE_HEADERS)
    if vulnerable:
        headers["content-security-policy"] = "default-src 'self' 'unsafe-inline'"
    web_page(fake, headers)


@scenario("HTTP-FRAMING")
def _h_framing(fake: FakePlatform, vulnerable: bool) -> None:
    web_page(fake, {"content-type": "text/html"} if vulnerable else SECURE_HEADERS)


@scenario("HTTP-TRANSPORT")
def _h_transport(fake: FakePlatform, vulnerable: bool) -> None:
    web_page(fake, {"content-type": "text/html"} if vulnerable else SECURE_HEADERS)


@scenario("HTTP-FINGERPRINT")
def _h_fingerprint(fake: FakePlatform, vulnerable: bool) -> None:
    web_page(fake, {**SECURE_HEADERS, "x-powered-by": "Next.js"} if vulnerable else SECURE_HEADERS)


@scenario("HTTP-CORS")
def _h_cors(fake: FakePlatform, vulnerable: bool) -> None:
    def answer(call: Call) -> httpx.Response:
        origin = call.request.headers.get("origin", "")
        headers = (
            {"access-control-allow-origin": origin, "access-control-allow-credentials": "true"} if vulnerable else {}
        )
        return respond(200, {}, headers)

    fake.on("GET", r"^/api/v1/me$", answer)
    fake.on("OPTIONS", r"^/api/v1/me$", answer)


@scenario("HTTP-CSRF-ORIGIN")
def _h_csrf(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on(
        "PUT",
        r"^/api/v1/settings/timezone$",
        static(422, {"detail": []}) if vulnerable else static(403, {"detail": "cross-origin request refused"}),
        host=WEB,
    )


@scenario("HTTP-TRACE")
def _h_trace(fake: FakePlatform, vulnerable: bool) -> None:
    handler = (
        (lambda c: respond(200, text=str(dict(c.request.headers))))
        if vulnerable
        else static(405, {"detail": "Method Not Allowed"})
    )
    fake.on("TRACE", r".*", handler)
    fake.on("TRACE", r".*", handler, host=WEB)


@scenario("HTTP-API-ERRORS-JSON")
def _h_errors(fake: FakePlatform, vulnerable: bool) -> None:
    if vulnerable:
        fake.on(
            "GET",
            r"^/api/v1/projects/",
            static(404, text="<html>not found</html>", headers={"content-type": "text/html"}),
        )


@scenario("INPUT-SQL-ERRORS")
def _i_sql(fake: FakePlatform, vulnerable: bool) -> None:
    if vulnerable:
        fake.on("GET", r"^/api/v1/calendar$", static(500, text="psycopg.errors.SyntaxError: syntax error at or near"))


@scenario("INPUT-REFLECTION")
def _i_reflect(fake: FakePlatform, vulnerable: bool) -> None:
    if vulnerable:
        fake.on(
            "GET",
            r"^/api/v1/calendar$",
            lambda c: respond(400, text=f"<p>{c.query.get('month')}</p>", headers={"content-type": "text/html"}),
        )


@scenario("INPUT-BODY-CAP")
def _i_cap(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on(
        "POST", r"^/api/v1/teams$", static(201, {"id": "t"}) if vulnerable else static(413, {"detail": "too large"})
    )


@scenario("SSRF-ADD-APP")
def _ssrf_app(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on(
        "POST",
        r"^/api/v1/projects/proj-a/apps$",
        static(201, {"id": "app-x"}) if vulnerable else static(400, {"detail": "a private or internal address"}),
    )


@scenario("SSRF-CI-HOST")
def _ssrf_ci(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on("POST", r"^/api/v1/ci-hosts$", static(201, {"id": "ci-x"}))
    error = "timed out" if vulnerable else "169.254.0.1 resolves to 169.254.0.1, a private or internal address"
    fake.on("POST", r"^/api/v1/ci-hosts/ci-x/test$", static(200, {"ok": False, "error": error}))
    fake.on("DELETE", r"^/api/v1/ci-hosts/ci-x$", static(204))


@scenario("SSRF-SINKHOLE")
def _ssrf_sink(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on("POST", r"^/api/v1/template-sources$", static(201, {"id": "ts"}))
    fake.on("GET", r"^/api/v1/matrix$", static(200, {}))
    headers = {"user-agent": "git/2"} | ({"authorization": "[redacted]"} if vulnerable else {})
    fake.on("GET", r"^/_seckit/hits/", static(200, [{"token": "t", "headers": headers}]), host=SINK)


@scenario("UPLOAD-SURFACE")
def _u_surface(fake: FakePlatform, vulnerable: bool) -> None:
    content = {"multipart/form-data": {}} if vulnerable else {"application/json": {}}
    fake.on(
        "GET",
        r"^/openapi.json$",
        static(200, {"paths": {"/api/v1/x": {"post": {"requestBody": {"content": content}}}}}),
    )


@scenario("AUTH-ANONYMOUS")
def _a_anonymous(fake: FakePlatform, vulnerable: bool) -> None:
    if vulnerable:
        fake.on("GET", r"^/api/v1/projects$", static(200, []))
    else:
        fake.on("GET", r"^/api/apps$", static(404, text="<html>not found</html>"))


@scenario("AUTH-LEGACY-SESSION")
def _a_legacy(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on(
        "GET", r"^/api/apps$", static(200, []) if vulnerable else static(401, {"detail": "needs a signed-in caller"})
    )


@scenario("AUTH-SIGNUP-CLOSED")
def _a_signup(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on(
        "POST", r"^/api/auth/sign-up$", static(201, {}) if vulnerable else static(403, {"detail": "sign-up is closed"})
    )


@scenario("AUTH-SIGNOUT")
def _a_signout(fake: FakePlatform, vulnerable: bool) -> None:
    fake.honour_sign_out = not vulnerable


@scenario("AUTH-ENUM-SIGNIN")
def _a_enum(fake: FakePlatform, vulnerable: bool) -> None:
    fake.enumerates = vulnerable


@scenario("AUTH-ENUM-FORGOT")
def _a_forgot(fake: FakePlatform, vulnerable: bool) -> None:
    def forgot(call: Call) -> httpx.Response:
        known = isinstance(call.body, dict) and str(call.body.get("email", "")).endswith("@seckit.test")
        if vulnerable and not known:
            return respond(404, {"detail": "no such account"})
        return respond(202, {"ok": True})

    fake.on("POST", r"^/api/auth/password/forgot$", forgot)


@scenario("AUTH-LOCKOUT")
def _a_lockout(fake: FakePlatform, vulnerable: bool) -> None:
    fake.lockout = not vulnerable
    fake.rate_limit = False


@scenario("AUTH-RATE-LIMIT")
def _a_rate(fake: FakePlatform, vulnerable: bool) -> None:
    fake.rate_limit = not vulnerable


@scenario("AUTH-OPEN-REDIRECT")
def _a_redirect(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on(
        "POST",
        r"^/api/v1/oauth/github/start$",
        static(200, {"url": f"https://github.com/login/oauth/authorize?redirect_uri=https://{WEB}/cb"}),
    )
    fake.on("POST", r"^/api/auth/google/start$", static(400, {"detail": "unknown origin"}))
    if vulnerable:
        fake.on("GET", r"^/sign-in$", lambda c: respond(307, {}, {"location": c.query.get("next", "/")}), host=WEB)


@scenario("THROW-FREEZE-LOWER-SCOPE")
def _x_lower(fake: FakePlatform, vulnerable: bool) -> None:
    freeze_world(fake)
    fake.on(
        "PUT",
        APP + "/scopes/prod$",
        static(200, {}) if vulnerable else static(409, {"detail": {"code": "frozen", "detail": "held"}}),
    )


@scenario("THROW-FREEZE-DELETE-SCOPE")
def _x_delete(fake: FakePlatform, vulnerable: bool) -> None:
    freeze_world(fake)
    fake.on("DELETE", APP + "/scopes/prod$", static(204) if vulnerable else static(409, {"detail": {"code": "frozen"}}))


@scenario("THROW-FREEZE-TARGET-MOVE")
def _x_target(fake: FakePlatform, vulnerable: bool) -> None:
    freeze_world(fake)
    fake.on(
        "PUT",
        APP + "/deploy-targets/lambda$",
        static(200, {}) if vulnerable else static(409, {"detail": {"code": "frozen"}}),
    )


@scenario("THROW-PROTECTION-OFF")
def _x_protection(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on("GET", APP + "/protection$", static(200, {"enforce": True}))
    fake.on(
        "PUT",
        APP + "/protection$",
        by_role({Role.developer: respond(200 if vulnerable else 403, {})}, respond(200, {})),
    )


def own_pending(fake: FakePlatform, can_decide: bool) -> None:
    item = {
        "id": "appr-a",
        "requested_by": {"user_id": "user-maintainer"},
        "approvers": [{"user_id": "user-maintainer"}, {"user_id": "user-deployer"}],
        "can_decide": can_decide,
    }
    fake.on("GET", r"^/api/v1/approvals$", static(200, {"items": [item]}))


@scenario("THROW-SELF-APPROVE")
def _x_self(fake: FakePlatform, vulnerable: bool) -> None:
    own_pending(fake, False)
    fake.on(
        "POST",
        r"^/api/v1/approvals/appr-a/approve$",
        static(200, {}) if vulnerable else static(403, {"detail": "own request"}),
    )


@scenario("THROW-READ-TOKEN-DECIDE")
def _x_read(fake: FakePlatform, vulnerable: bool) -> None:
    own_pending(fake, True)

    def approve(call: Call) -> httpx.Response:
        if call.who.scopes == [Scope.read] and not vulnerable:
            return respond(403, {"detail": "write scope needed"})
        return respond(200, {})

    fake.on("POST", r"^/api/v1/approvals/appr-a/approve$", approve)


@scenario("THROW-LAST-OWNER")
def _x_owner(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on("GET", r"^/api/v1/members$", static(200, [{"user_id": "user-owner", "role": "owner"}]))
    fake.on(
        "PATCH",
        r"^/api/v1/members/user-owner$",
        static(200, {}) if vulnerable else static(409, {"detail": "last owner"}),
    )
    fake.on("POST", r"^/api/v1/organization/leave$", static(409, {"detail": "last owner"}))


@scenario("THROW-INVITER-POWER")
def _x_inviter(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on("POST", r"^/api/v1/invitations$", static(201, {"id": "inv-new"}))
    fake.on("PATCH", r"^/api/v1/members/user-admin$", static(200, {}))
    fake.on("DELETE", r"^/api/v1/invitations/inv-new$", static(204))
    fake.on(
        "POST",
        r"^/api/auth/sign-up$",
        static(201, {}) if vulnerable else static(403, {"detail": "this invitation is no longer valid"}),
    )


@scenario("THROW-EXISTING-ACCOUNT")
def _x_existing(fake: FakePlatform, vulnerable: bool) -> None:
    answer = {"user_id": "u", "existed": not vulnerable, "invitation": None if vulnerable else {"id": "inv-x"}}
    fake.on("POST", r"^/api/auth/members$", static(201, answer))
    fake.on("DELETE", r"^/api/v1/invitations/inv-x$", static(204))
    fake.on("GET", r"^/api/v1/members$", static(200, [{"email": "outsider@seckit.test"}] if vulnerable else []))


@scenario("THROW-DOWNGRADE-LIVE")
def _x_downgrade(fake: FakePlatform, vulnerable: bool) -> None:
    state = {"role": "maintainer"}

    def change(call: Call) -> httpx.Response:
        if isinstance(call.body, dict):
            state["role"] = str(call.body.get("role"))
        return respond(200, {})

    def delete(call: Call) -> httpx.Response:
        if state["role"] == "viewer" and not vulnerable:
            return respond(403, {"detail": "project.manage required"})
        return respond(404, {"detail": "no such scope"})

    fake.on("PUT", r"^/api/v1/teams/team-a/members/user-maintainer$", change)
    fake.on("DELETE", APP + "/scopes/", delete)


@scenario("THROW-WEBHOOK-ROTATE")
def _x_rotate(fake: FakePlatform, vulnerable: bool) -> None:
    fake.on(
        "POST",
        r"^/api/v1/oauth/apps/github/webhook$",
        static(201, {"secret": "x"}) if vulnerable else static(403, {"detail": "org.manage"}),
    )


def payload_world(fake: FakePlatform, vulnerable: bool) -> None:
    handler = static(500, text="psycopg error") if vulnerable else static(422, {"detail": []})
    for path in ("jobs", "approvals", "calendar"):
        fake.on("GET", rf"^/api/v1/{path}$", handler)


SCENARIOS["THROW-SQLI-PAYLOADS"] = (lambda f: payload_world(f, False), lambda f: payload_world(f, True))
SCENARIOS["THROW-XSS-PAYLOADS"] = (lambda f: payload_world(f, False), lambda f: payload_world(f, True))
