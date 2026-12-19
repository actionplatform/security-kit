"""The upload surface, read from the API's own schema: what takes files, and whether the schema itself is all that is open."""

from __future__ import annotations

from security_kit.core.http import ANONYMOUS
from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity
from security_kit.projects.action_platform.fixtures.context import Context, case
from security_kit.projects.action_platform.fixtures.data import obj
from security_kit.projects.action_platform.fixtures.probe import failed, passed, skipped

UPLOAD_TYPES = ("multipart/form-data", "application/octet-stream")
KNOWN_UPLOADS: frozenset[str] = frozenset()


@case(
    CaseMeta(
        id="UPLOAD-SURFACE",
        title="no route takes an uploaded file unless the kit knows it",
        category=Category.upload,
        severity=Severity.medium,
        sec=SecClass.injection,
        secure_when="the OpenAPI schema lists no multipart or octet-stream request body outside the reviewed list; a new one fails until it has its own cases",
        references=("WSTG-BUSL-08", "WSTG-BUSL-09", "OWASP CS: File Upload"),
    )
)
def upload_surface(ctx: Context) -> Outcome:
    reply = ctx.client.request("GET", "/openapi.json", ANONYMOUS)
    spec = reply.json()
    paths = obj(spec).get("paths")
    if not isinstance(paths, dict):
        return skipped(f"no OpenAPI schema (HTTP {reply.status})", [reply])
    uploads = []
    for path, ops in paths.items():
        if not isinstance(ops, dict):
            continue
        for method, op in ops.items():
            body = op.get("requestBody") if isinstance(op, dict) else None
            content = body.get("content") if isinstance(body, dict) else None
            if isinstance(content, dict) and any(t in content for t in UPLOAD_TYPES):
                uploads.append(f"{method.upper()} {path}")
    unknown = sorted(set(uploads) - KNOWN_UPLOADS)
    if unknown:
        return failed("routes taking files without cases: " + ", ".join(unknown), [reply])
    return passed("no file upload route", [reply])
