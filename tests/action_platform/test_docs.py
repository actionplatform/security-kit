from __future__ import annotations

from pathlib import Path

from security_kit.projects.action_platform.fixtures.context import registry

DOCS = Path(__file__).resolve().parent.parent.parent / "docs" / "cases" / "action-platform"


def test_every_case_is_documented_in_its_family() -> None:
    for registered in registry.all():
        meta = registered.meta
        family = "throwaway" if not meta.safe_by_default else meta.category.value
        assert f"`{meta.id}`" in (DOCS / f"{family}.md").read_text(encoding="utf-8"), meta.id
