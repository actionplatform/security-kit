"""Cases register here through a decorator; the runner selects them by id, category, severity and safety."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Generic, TypeVar

from security_kit.core.models import CATEGORY_ORDER, CaseMeta, Category, Outcome, Severity

C = TypeVar("C")

THROWAWAY_PACKAGE = "security_kit.throwaway"


@dataclass(frozen=True)
class Registered(Generic[C]):
    meta: CaseMeta
    run: Callable[[C], Outcome]
    module: str


class Registry(Generic[C]):
    def __init__(self) -> None:
        self._cases: dict[str, Registered[C]] = {}

    def add(self, meta: CaseMeta, run: Callable[[C], Outcome], module: str) -> None:
        if meta.id in self._cases:
            raise ValueError(f"case {meta.id} is registered twice")
        throwaway = module.startswith(THROWAWAY_PACKAGE)
        if throwaway == meta.safe_by_default:
            raise ValueError(f"{meta.id}: cases in throwaway/ and only those set safe_by_default=False")
        self._cases[meta.id] = Registered(meta, run, module)

    def case(self, meta: CaseMeta) -> Callable[[Callable[[C], Outcome]], Callable[[C], Outcome]]:
        def register(run: Callable[[C], Outcome]) -> Callable[[C], Outcome]:
            self.add(meta, run, run.__module__)
            return run

        return register

    def all(self) -> list[Registered[C]]:
        return sorted(
            self._cases.values(),
            key=lambda r: (r.meta.run_last, CATEGORY_ORDER.index(r.meta.category), r.meta.id),
        )

    def get(self, case_id: str) -> Registered[C]:
        return self._cases[case_id]

    def select(
        self,
        *,
        ids: Iterable[str] = (),
        categories: Iterable[Category] = (),
        min_severity: Severity | None = None,
        throwaway: bool = False,
    ) -> list[Registered[C]]:
        wanted_ids = set(ids)
        unknown = wanted_ids - set(self._cases)
        if unknown:
            raise KeyError(f"unknown case ids: {', '.join(sorted(unknown))}")
        wanted_categories = set(categories)
        chosen = []
        for registered in self.all():
            meta = registered.meta
            if throwaway == meta.safe_by_default:
                continue
            if wanted_ids and meta.id not in wanted_ids:
                continue
            if wanted_categories and meta.category not in wanted_categories:
                continue
            if min_severity is not None and meta.severity.rank < min_severity.rank:
                continue
            chosen.append(registered)
        return chosen
