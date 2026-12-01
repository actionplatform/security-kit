"""Runs selected cases one by one: an unavailable fixture skips a case, an exception is an error, never a pass."""

from __future__ import annotations

import importlib
import pkgutil
import time
from collections.abc import Callable, Sequence
from types import ModuleType

from security_kit.core.baseline import Baseline
from security_kit.core.models import CaseResult, Outcome, Status
from security_kit.core.registry import Registered
from security_kit.core.scope import BudgetExhausted, OutOfScope
from security_kit.fixtures.accounts import Unavailable
from security_kit.fixtures.context import Context, registry

PACKAGES = ("security_kit.cases", "security_kit.throwaway")


def load_cases() -> None:
    for name in PACKAGES:
        package: ModuleType = importlib.import_module(name)
        for module in pkgutil.iter_modules(package.__path__):
            importlib.import_module(f"{name}.{module.name}")


def run_one(
    ctx: Context, registered: Registered[Context], baseline: Baseline, clock: Callable[[], float] = time.monotonic
) -> CaseResult:
    started = clock()
    try:
        result: Outcome = registered.run(ctx)
    except Unavailable as e:
        result = Outcome(status=Status.skipped, detail=f"fixture unavailable: {e}")
    except OutOfScope as e:
        result = Outcome(status=Status.skipped, detail=f"out of scope, not sent: {e}")
    except BudgetExhausted as e:
        result = Outcome(status=Status.skipped, detail=f"not run: {e}")
    except Exception as e:
        result = Outcome(status=Status.error, detail=ctx.redactor(f"{type(e).__name__}: {e}"))
    accepted = baseline.accepts(registered.meta.id) if result.status is Status.failed else None
    return CaseResult(
        meta=registered.meta,
        status=result.status,
        detail=ctx.redactor(result.detail),
        evidence=result.evidence,
        notes=[ctx.redactor(n) for n in result.notes],
        accepted=accepted,
        duration_ms=int((clock() - started) * 1000),
    )


def run_all(
    ctx: Context,
    selected: Sequence[Registered[Context]],
    baseline: Baseline,
    progress: Callable[[CaseResult], None] | None = None,
) -> list[CaseResult]:
    results = []
    for registered in selected:
        if ctx.client.policy.sent >= ctx.client.policy.max_requests:
            result = CaseResult(
                meta=registered.meta, status=Status.skipped, detail="not run: the request cap was reached"
            )
        else:
            result = run_one(ctx, registered, baseline)
        results.append(result)
        if progress is not None:
            progress(result)
    return results


__all__ = ["load_cases", "registry", "run_all", "run_one"]
