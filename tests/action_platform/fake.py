"""An in-memory Action Platform that enforces the documented model; scenarios override routes to make it vulnerable."""

from __future__ import annotations

import base64
import json
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit

import httpx
from pydantic import JsonValue

from security_kit.projects.action_platform.cases.authz import CASES as AUTHZ_CASES
from security_kit.projects.action_platform.fixtures.model import (
    ORG_A_ROLES,
    REACHES_MAIN_PROJECT,
    Perm,
    Role,
    Scope,
    allowed,
    grantable_scopes,
    permissions,
)
from security_kit.projects.action_platform.fixtures.probe import RouteProbe

API = "api.seckit.test"
WEB = "web.seckit.test"
SINK = "sink.seckit.test"
A_ORG, B_ORG = "org-a", "org-b"
SANDBOX = "pentest-sandbox"
PASSWORD = "pw-{role}-secret"
EMAIL = "{role}@seckit.test"
LOCK_EMAIL = "lockout@seckit.test"

Handler = Callable[["Call"], httpx.Response]


@dataclass
class Who:
    role: Role | None
    scopes: list[Scope] | None = None
    org: str | None = None
    project: str | None = None
    app: str | None = None
    token: str | None = None


@dataclass
class Call:
    request: httpx.Request
    host: str
    method: str
    path: str
    query: dict[str, str]
    body: JsonValue
    who: Who

    @property
    def x_org(self) -> str | None:
        return self.request.headers.get("x-organization")


def respond(
    status: int = 200, body: JsonValue = None, headers: dict[str, str] | None = None, text: str | None = None
) -> httpx.Response:
    if text is not None:
        return httpx.Response(status, text=text, headers=headers or {})
    return httpx.Response(status, json=body if body is not None else {}, headers=headers or {})


def static(
    status: int = 200, body: JsonValue = None, headers: dict[str, str] | None = None, text: str | None = None
) -> Handler:
    return lambda call: respond(status, body, headers, text)


def not_found(call: Call) -> httpx.Response:
    return respond(404, {"detail": "not found"})


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _pattern(template: str) -> re.Pattern[str]:
    path = template.split("?")[0]
    return re.compile("^" + re.sub(r"\\\{[a-z_]+\\\}", "[^/]+", re.escape(path)) + "$")


AUTHZ: list[tuple[str, re.Pattern[str], RouteProbe]] = [(p.method, _pattern(p.path), p) for _, p in AUTHZ_CASES]
PROJECT_ROUTE = re.compile(r"^/api/v1/projects/([^/]+)")


@dataclass
class FakePlatform:
    routes: list[tuple[str, re.Pattern[str], Handler]] = field(default_factory=list)
    calls: list[Call] = field(default_factory=list)
    issued: dict[str, str] = field(default_factory=dict)
    revoked: set[str] = field(default_factory=set)
    sessions: set[str] = field(default_factory=set)
    failures: dict[str, int] = field(default_factory=dict)
    sign_ins: int = 0
    authz_open: bool = False
    verify_tokens: bool = True
    clamp_scopes: bool = True
    honour_revocation: bool = True
    honour_sign_out: bool = True
    lockout: bool = True
    rate_limit: bool = True
    enumerates: bool = False
    honour_scopes: bool = True

    def on(self, method: str, pattern: str, handler: Handler, host: str = API) -> None:
        self.routes.insert(0, (f"{host} {method}", re.compile(pattern), handler))

    def issue(
        self,
        role: Role,
        scopes: list[Scope],
        org: str | None = A_ORG,
        project: str | None = None,
        app: str | None = None,
    ) -> str:
        if self.clamp_scopes:
            scopes = [s for s in scopes if s in grantable_scopes(role)]
        claims = {
            "role": role.value,
            "scopes": [s.value for s in scopes],
            "org": org,
            "project": project,
            "app": app,
            "jti": secrets.token_hex(4),
        }
        token = ".".join([_b64(b'{"alg":"HS256"}'), _b64(json.dumps(claims).encode()), _b64(secrets.token_bytes(16))])
        self.issued[token] = f"tid-{claims['jti']}"
        return token

    def revoke(self, token: str) -> None:
        self.revoked.add(self.issued[token])

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = urlsplit(str(request.url))
        try:
            body: JsonValue = json.loads(request.content) if request.content else None
        except ValueError:
            body = None
        call = Call(
            request,
            url.hostname or "",
            request.method,
            url.path,
            {k: v[0] for k, v in parse_qs(url.query).items()},
            body,
            self.identify(request),
        )
        self.calls.append(call)
        for key, pattern, handler in self.routes:
            if key == f"{call.host} {call.method}" and pattern.match(call.path):
                return handler(call)
        return self.default(call)

    def identify(self, request: httpx.Request) -> Who:
        session = request.headers.get("x-session-token", "")
        if session in self.sessions:
            return Who(Role(session.split("-", 1)[1].split(":")[0]))
        found = re.search(r"cookie-([a-z_]+)", request.headers.get("cookie", ""))
        if found:
            return Who(Role(found.group(1)))
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            return Who(None)
        token = auth[7:]
        if self.verify_tokens and token not in self.issued:
            return Who(None)
        if self.honour_revocation and self.issued.get(token) in self.revoked:
            return Who(None)
        try:
            claims = json.loads(_unb64(token.split(".")[1]))
        except (ValueError, IndexError):
            return Who(None)
        return Who(
            Role(claims["role"]),
            [Scope(s) for s in claims["scopes"]] if self.honour_scopes else None,
            claims.get("org"),
            claims.get("project"),
            claims.get("app"),
            token,
        )

    def default(self, call: Call) -> httpx.Response:
        if call.host == WEB:
            return respond(200, text="<html></html>", headers={"content-type": "text/html"})
        if call.host != API:
            return respond(404, {"detail": "Not Found"})
        fixed = self.fixtures(call)
        if fixed is not None:
            return fixed
        if call.who.role is None:
            return respond(401, {"detail": "unauthorized"})
        judged = self.authz(call)
        return judged if judged is not None else not_found(call)

    def fixtures(self, call: Call) -> httpx.Response | None:
        path, who = call.path, call.who
        if path == "/api/auth/sign-in" and call.method == "POST":
            return self.sign_in(call)
        if path == "/api/auth/sign-out":
            if self.honour_sign_out:
                self.sessions.discard(call.request.headers.get("x-session-token", ""))
            return respond(204)
        if path in ("/api/version", "/api/health"):
            return respond(200, {"version": "test"})
        if who.role is None:
            return None
        if path == "/api/v1/me":
            return respond(
                200,
                {
                    "user": {"id": f"user-{who.role.value}"},
                    "organization": {"id": A_ORG},
                    "scope": [s.value for s in who.scopes or []],
                },
            )
        if call.method != "GET" or (call.x_org and call.x_org != A_ORG):
            return None
        return self.listing(call)

    def sign_in(self, call: Call) -> httpx.Response:
        body = call.body if isinstance(call.body, dict) else {}
        email, password = str(body.get("email")), str(body.get("password"))
        self.sign_ins += 1
        if self.rate_limit and self.sign_ins > 10:
            return respond(429, {"detail": "too many attempts"}, {"retry-after": "1"})
        if self.lockout and self.failures.get(email, 0) >= 5:
            return respond(423, {"detail": "account locked"})
        role = self.role_of(email)
        expected = (
            PASSWORD.format(role="lockout") if email == LOCK_EMAIL else PASSWORD.format(role=role.value if role else "")
        )
        if role is None or password != expected:
            self.failures[email] = self.failures.get(email, 0) + 1
            detail = "wrong password" if self.enumerates and role is not None else "invalid email or password"
            return respond(401, {"detail": detail})
        token = f"sess-{role.value}:{secrets.token_hex(3)}"
        self.sessions.add(token)
        return respond(
            200,
            {
                "user": {"id": f"user-{role.value}"},
                "session": {"token": token, "cookie": f"cookie-{role.value}", "active_organization_id": A_ORG},
            },
        )

    @staticmethod
    def role_of(email: str) -> Role | None:
        if email == LOCK_EMAIL:
            return Role.viewer
        name = email.split("@")[0]
        return Role(name) if name in Role.__members__ else None

    def listing(self, call: Call) -> httpx.Response | None:
        path, role = call.path, call.who.role
        if path == "/api/v1/projects":
            return respond(
                200,
                [{"id": "proj-a", "name": SANDBOX, "apps": [{"id": "app-a"}, {"id": "app-a2"}]}]
                + ([{"id": "proj-other", "name": "playground"}] if role in (Role.owner, Role.admin) else []),
            )
        if path == "/api/v1/projects/proj-a/apps":
            return respond(200, [{"id": "app-a"}, {"id": "app-a2"}])
        if path == "/api/v1/jobs" and call.query.get("app") == "app-a":
            return respond(200, [{"id": "job-a"}])
        if path == "/api/v1/approvals" and set(call.query) == {"project"}:
            return respond(200, {"items": [{"id": "appr-a"}]})
        if path == "/api/v1/organizations":
            return respond(200, [self.org_row(role)] if role in ORG_A_ROLES else [])
        return None

    @staticmethod
    def org_row(role: Role | None) -> JsonValue:
        assert role is not None
        return {
            "id": A_ORG,
            "name": "Org A",
            "permissions": {Perm.org_manage.value: Perm.org_manage in permissions(role)},
            "grantable_scopes": [s.value for s in grantable_scopes(role)],
        }

    def probe_for(self, call: Call) -> RouteProbe | None:
        if call.path == "/api/v1/approval-policies" and "project" in call.query:
            return RouteProbe(call.method, call.path, Perm.project_manage)
        matches = [p for m, pattern, p in AUTHZ if m == call.method and pattern.match(call.path)]
        if len(matches) > 1:
            body = call.body if isinstance(call.body, dict) else {}
            if call.path.endswith("/commit"):
                wanted = Perm.app_release if body.get("direct") else Perm.app_configure
            else:
                wanted = Perm.project_manage if body.get("project_id") else Perm.org_manage
            matches = [p for p in matches if p.permission is wanted] or matches
        return matches[0] if matches else None

    def authz(self, call: Call) -> httpx.Response | None:
        probe = self.probe_for(call)
        if probe is None:
            return None
        if self.authz_open:
            return respond(200, {"id": "seckit-created"})
        role = call.who.role
        assert role is not None
        project = PROJECT_ROUTE.match(call.path)
        if project and (project.group(1) != "proj-a" or role not in REACHES_MAIN_PROJECT):
            return not_found(call)
        if call.who.org not in (None, A_ORG):
            return not_found(call)
        if not allowed(role, probe.permission, call.who.scopes):
            return respond(403, {"detail": f"{probe.permission.value} required"})
        return respond(400, {"detail": "the probe body is refused after authorization"})
