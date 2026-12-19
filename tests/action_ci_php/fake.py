"""An in-memory Action CI PHP: secure by default, and each flaw is switched on by name."""

from __future__ import annotations

import re
import secrets
from urllib.parse import parse_qs, unquote, urlsplit

import httpx

HOST = "ci.seckit.test"
ADMIN = ("admin@seckit.test", "pw-admin-secret")
USER = ("user@seckit.test", "pw-user-secret")
HARDENING = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "same-origin",
    "content-security-policy": "default-src 'self'",
    "strict-transport-security": "max-age=31536000",
}
PRIVATE = re.compile(r"^/($|project/|build/|user/|group/|secret/)")
EXPOSED = {"/.env", "/composer.json", "/runtime/php-censor.sqlite", "/app/config.yml", "/.git/config", "/phpinfo.php"}


class FakeCi:
    def __init__(self, flaws: frozenset[str] = frozenset()) -> None:
        self.flaws = flaws
        self.sessions: dict[str, dict[str, str]] = {}
        self.created: list[str] = []
        self._origin = ""

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = urlsplit(str(request.url))
        path, query = url.path, parse_qs(url.query)
        session_id = self._cookie(request, "PHPSESSID")
        session = self.sessions.get(session_id or "")
        self._origin = request.headers.get("origin", "")

        if path == "/session/login":
            return self._login(request, query, session_id, session)
        if path == "/session/logout":
            if "logout" not in self.flaws:
                self.sessions.pop(session_id or "", None)
            return self._redirect("/session/login")
        if request.method == "TRACE" and "methods" in self.flaws:
            return httpx.Response(200, text="TRACE echo")
        if request.method != "GET" and request.method != "POST":
            return httpx.Response(405, text="method not allowed")
        if path.startswith("/webhook/"):
            return self._webhook(request)
        if path in EXPOSED:
            return self._file(path)
        if path.startswith("/session/") or not PRIVATE.match(path):
            return self._not_found(path)
        if session is None:
            if "anon" in self.flaws:
                return self._page("private")
            return self._redirect("/session/login")
        return self._private(request, path, session)

    @staticmethod
    def _cookie(request: httpx.Request, name: str) -> str | None:
        for part in request.headers.get("cookie", "").split(";"):
            key, _, value = part.strip().partition("=")
            if key == name:
                return value
        return None

    def _headers(self) -> dict[str, str]:
        found = dict(HARDENING)
        if "headers" in self.flaws:
            found = {}
        if "cors" in self.flaws:
            found["access-control-allow-origin"] = self._origin
            found["access-control-allow-credentials"] = "true"
        if "banner" in self.flaws:
            found["x-powered-by"] = "PHP/8.4.1"
        return found

    def _page(self, body: str, status: int = 200, extra: dict[str, str] | None = None) -> httpx.Response:
        return httpx.Response(status, text=body, headers={**self._headers(), **(extra or {})})

    def _redirect(self, to: str, cookie: str | None = None) -> httpx.Response:
        headers = {"location": to, **self._headers()}
        response = httpx.Response(302, headers=headers)
        if cookie:
            response.headers["set-cookie"] = cookie
        return response

    def _cookie_line(self, value: str) -> str:
        line = f"PHPSESSID={value}; path=/"
        if "cookie" in self.flaws:
            return line
        return line + "; HttpOnly; SameSite=Lax; Secure"

    def _login(
        self,
        request: httpx.Request,
        query: dict[str, list[str]],
        session_id: str | None,
        session: dict[str, str] | None,
    ) -> httpx.Response:
        if request.method == "GET":
            sid = session_id if session is not None else secrets.token_hex(8)
            self.sessions.setdefault(sid, {"csrf": secrets.token_hex(8)})
            marker = query.get("email", [""])[0]
            shown = marker if "reflect" in self.flaws else marker.replace("<", "&lt;").replace(">", "&gt;")
            body = f'<form><input type="hidden" name="_csrf" value="{self.sessions[sid]["csrf"]}">{shown}</form>'
            return self._page(body, extra={"set-cookie": self._cookie_line(sid)})
        fields = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        held = self.sessions.get(session_id or "")
        if held is None or fields.get("_csrf") != held["csrf"]:
            return self._page("forbidden", 403)
        accounts = {ADMIN[0]: (ADMIN[1], "admin"), USER[0]: (USER[1], "user")}
        known = accounts.get(fields.get("email", ""))
        if known is None or known[0] != fields.get("password"):
            held["fails"] = str(int(held.get("fails", "0")) + 1)
            if "throttle" not in self.flaws and int(held["fails"]) > 3:
                return self._page("slow down", 429)
            if "enumerate" in self.flaws and known is not None:
                return self._page('<form class="bad-password"></form>', 200)
            return self._page(
                f'<meta name="csrf-token" content="{secrets.token_hex(8)}"><form class="failed"></form>', 200
            )
        sid = session_id if "fixation" in self.flaws and session_id else secrets.token_hex(8)
        self.sessions[sid] = {"csrf": held["csrf"], "role": known[1]}
        return self._redirect("/", self._cookie_line(sid))

    def _private(self, request: httpx.Request, path: str, session: dict[str, str]) -> httpx.Response:
        role = session.get("role")
        if role is None:
            return self._redirect("/session/login")
        if "'" in unquote(path) and "sqlerr" in self.flaws:
            return httpx.Response(500, text="SQLSTATE[42000]: Syntax error")
        destructive = path.startswith(("/project/delete", "/user/", "/group/"))
        if destructive and role != "admin" and "authz" not in self.flaws:
            return self._page("forbidden", 403)
        if path.startswith("/project/delete"):
            return self._delete(request, session)
        page = f'<meta name="csrf-token" content="{session["csrf"]}">'
        return self._page(page)

    def _delete(self, request: httpx.Request, session: dict[str, str]) -> httpx.Response:
        if request.method != "POST" and "csrf" not in self.flaws:
            return self._page("forbidden", 403)
        sent = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}.get("_csrf")
        if sent != session["csrf"] and "csrf" not in self.flaws:
            return self._page("forbidden", 403)
        if session.get("role") != "admin" and "authz" not in self.flaws:
            return self._page("forbidden", 403)
        return self._page("not found", 404)

    def _webhook(self, request: httpx.Request) -> httpx.Response:
        if "webhook" in self.flaws:
            self.created.append(request.url.path)
            return httpx.Response(200, json={"status": "ok"})
        return httpx.Response(403, json={"error": "signature required"})

    def _file(self, path: str) -> httpx.Response:
        if "files" in self.flaws:
            return httpx.Response(200, text="secret")
        return self._not_found(path)

    def _not_found(self, path: str) -> httpx.Response:
        shown = path if "reflect" in self.flaws else path.replace("<", "&lt;").replace(">", "&gt;")
        return self._page(f"not found: {shown}", 404)
