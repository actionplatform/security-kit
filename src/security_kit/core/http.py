"""The only HTTP client the kit uses: allowlisted hosts, a request rate cap, a retry cap, no redirects followed, redacted evidence."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlsplit

import httpx
from pydantic import JsonValue

from security_kit.core.guard import check_url, scoped_target
from security_kit.core.models import Exchange
from security_kit.core.redact import Redactor
from security_kit.core.scope import RequestPolicy, body_of, created_collection
from security_kit.core.settings import Settings

BODY_EXCERPT = 600
RETRY_AFTER_CAP = 30.0
RETRYABLE = frozenset({429, 502, 503, 504})
EVIDENCE_HEADERS = frozenset(
    {
        "content-type",
        "location",
        "set-cookie",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "content-security-policy",
        "x-frame-options",
        "strict-transport-security",
        "x-content-type-options",
        "referrer-policy",
        "retry-after",
        "server",
        "x-powered-by",
        "www-authenticate",
    }
)


@dataclass(frozen=True)
class Identity:
    """Who a request is made as: a label for the evidence and the headers that carry the credential."""

    label: str
    headers: Mapping[str, str] = field(default_factory=dict)


ANONYMOUS = Identity("anonymous")


@dataclass(frozen=True)
class Reply:
    status: int
    headers: httpx.Headers
    text: str
    exchange: Exchange

    def json(self) -> JsonValue:
        try:
            value: JsonValue = json.loads(self.text)
        except ValueError:
            return None
        return value

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def detail(self) -> str:
        body = self.json()
        if isinstance(body, dict):
            detail = body.get("detail")
            if isinstance(detail, dict):
                return str(detail.get("detail") or detail.get("code") or "")
            return str(detail or "")
        return ""

    def code(self) -> str:
        body = self.json()
        if isinstance(body, dict):
            detail = body.get("detail")
            if isinstance(detail, dict):
                return str(detail.get("code") or "")
            return str(body.get("code") or "")
        return ""


class Client:
    def __init__(
        self,
        settings: Settings,
        redactor: Redactor,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        policy: RequestPolicy | None = None,
    ) -> None:
        self.settings = settings
        self.policy = policy or RequestPolicy(
            max_requests=settings.max_requests,
            scoped=scoped_target(settings),
            organization=settings.org_scope,
            sandbox_name=settings.sandbox_project,
            sandbox_team=settings.sandbox_team,
            org_writes=settings.org_writes,
            invite_email=settings.invite_email,
        )
        self.redactor = redactor
        self._sleep = sleep
        self._clock = clock
        self._last = 0.0
        self._interval = 1.0 / settings.requests_per_second
        self._http = httpx.Client(
            transport=transport,
            timeout=settings.timeout_seconds,
            follow_redirects=False,
            headers={"user-agent": "security-kit", "x-action-platform-client": "security-kit"},
        )
        self.sent = 0

    def close(self) -> None:
        self._http.close()

    def url(self, path: str, base: Literal["api", "web", "absolute"] = "api") -> str:
        if base == "absolute":
            return path
        root = self.settings.api_url if base == "api" else self.settings.web_url
        if root is None:
            raise ValueError("KIT_WEB_URL is not set")
        return str(root).rstrip("/") + "/" + path.lstrip("/")

    def pause(self, seconds: float) -> None:
        self._sleep(seconds)

    def _throttle(self) -> None:
        wait = self._last + self._interval - self._clock()
        if wait > 0:
            self._sleep(wait)
        self._last = self._clock()

    def request(
        self,
        method: str,
        path: str,
        who: Identity = ANONYMOUS,
        *,
        json_body: JsonValue = None,
        content: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        base: Literal["api", "web", "absolute"] = "api",
        retry: bool = True,
        cross_tenant: bool = False,
    ) -> Reply:
        url = self.url(path, base)
        check_url(url, self.settings)
        self.policy.check(
            method,
            urlsplit(url).path + (f"?{urlsplit(url).query}" if urlsplit(url).query else ""),
            body_of(json_body, content),
            {**who.headers, **(headers or {})},
            params,
            cross_tenant,
        )
        merged = {**who.headers, **(headers or {})}
        attempts = 1 + (self.settings.max_retries if retry else 0)
        response: httpx.Response | None = None
        elapsed = 0
        error: str | None = None

        for attempt in range(attempts):
            self.policy.charge()
            self._throttle()
            started = self._clock()
            try:
                response = self._http.request(
                    method,
                    url,
                    headers=merged,
                    params=params,
                    json=json_body if content is None and json_body is not None else None,
                    content=content,
                )
                error = None
            except httpx.TransportError as e:
                response, error = None, type(e).__name__
            elapsed = int((self._clock() - started) * 1000)
            self._http.cookies.clear()
            self.sent += 1
            last = attempt == attempts - 1
            if response is not None and (response.status_code not in RETRYABLE or last):
                break
            if response is None and last:
                break
            self._sleep(self._retry_after(response))

        status = response.status_code if response is not None else None
        if method.upper() == "POST" and status == 201 and response is not None:
            self._note_created(urlsplit(url).path, response)
        text = response.text if response is not None else (error or "")
        reply_headers = response.headers if response is not None else httpx.Headers()
        exchange = Exchange(
            who=who.label,
            method=method,
            url=self.redactor(_path_of(url, params)),
            status=status,
            request_headers=self.redactor.headers(merged),
            response_headers={
                k: self.redactor.header(k, v) for k, v in reply_headers.multi_items() if k.lower() in EVIDENCE_HEADERS
            },
            body=self.redactor(text)[:BODY_EXCERPT],
            elapsed_ms=elapsed,
        )
        return Reply(status or 0, reply_headers, text, exchange)

    def _note_created(self, path: str, response: httpx.Response) -> None:
        collection = created_collection(path)
        if collection is None:
            return
        try:
            body = response.json()
        except ValueError:
            return
        if not isinstance(body, dict) or not isinstance(body.get("id"), str):
            return
        email = body.get("email")
        if collection == "members" and not (isinstance(email, str) and email.endswith(".invalid")):
            return
        self.policy.created.add((collection, body["id"]))

    def _retry_after(self, response: httpx.Response | None) -> float:
        if response is None:
            return 1.0
        raw = response.headers.get("retry-after", "")
        try:
            return min(float(raw), RETRY_AFTER_CAP)
        except ValueError:
            return 1.0


def _path_of(url: str, params: Mapping[str, str] | None) -> str:
    if not params:
        return url
    return url + "?" + "&".join(f"{k}={v}" for k, v in params.items())
