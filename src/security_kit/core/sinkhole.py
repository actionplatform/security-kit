"""A controlled callback target for SSRF cases: records what reaches it, answers nothing useful, never forwards."""

from __future__ import annotations

import json
import secrets
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from security_kit.core.redact import Redactor

HITS_PREFIX = "/_seckit/hits/"
CALLBACK_PREFIX = "/cb/"
MAX_HITS = 500


def new_token() -> str:
    return secrets.token_hex(12)


@dataclass
class Hit:
    token: str
    method: str
    path: str
    headers: dict[str, str]
    body_bytes: int


@dataclass
class Journal:
    redactor: Redactor = field(default_factory=Redactor)
    hits: list[Hit] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def record(self, hit: Hit) -> None:
        with self.lock:
            self.hits.append(hit)
            del self.hits[:-MAX_HITS]

    def of(self, token: str) -> list[Hit]:
        with self.lock:
            return [h for h in self.hits if h.token == token]


def handler_for(journal: Journal) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "seckit-sinkhole"
        sys_version = ""

        def log_message(self, format: str, *args: object) -> None:
            return

        def _answer(self, status: int, payload: bytes) -> None:
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _handle(self) -> None:
            if self.command == "GET" and self.path.startswith(HITS_PREFIX):
                token = self.path[len(HITS_PREFIX) :].split("?")[0]
                rows = [h.__dict__ for h in journal.of(token)]
                self._answer(200, json.dumps(rows).encode())
                return
            length = int(self.headers.get("content-length") or 0)
            if length:
                self.rfile.read(min(length, 1 << 20))
            token = ""
            if self.path.startswith(CALLBACK_PREFIX):
                token = self.path[len(CALLBACK_PREFIX) :].split("/")[0].split("?")[0]
            journal.record(
                Hit(
                    token=token,
                    method=self.command,
                    path=journal.redactor(self.path),
                    headers=journal.redactor.headers(dict(self.headers.items())),
                    body_bytes=length,
                )
            )
            self._answer(404, b"{}")

        do_GET = _handle
        do_POST = _handle
        do_PUT = _handle
        do_HEAD = _handle

    return Handler


class Sinkhole:
    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.journal = Journal()
        self.server = ThreadingHTTPServer((host, port), handler_for(self.journal))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return int(self.server.server_address[1])

    def __enter__(self) -> Sinkhole:
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()

    def serve(self) -> None:
        self.server.serve_forever()
