"""Tolerant readers for the platform's JSON: lists come bare or paged."""

from __future__ import annotations

from pydantic import JsonValue

LIST_KEYS = ("items", "rows", "data", "results", "projects", "apps", "teams", "members", "jobs")

Row = dict[str, JsonValue]


def rows(value: JsonValue) -> list[Row]:
    if isinstance(value, list):
        return [v for v in value if isinstance(v, dict)]
    if isinstance(value, dict):
        for key in LIST_KEYS:
            inner = value.get(key)
            if isinstance(inner, list):
                return [v for v in inner if isinstance(v, dict)]
    return []


def obj(value: JsonValue) -> Row:
    return value if isinstance(value, dict) else {}


def text(row: JsonValue, *path: str) -> str | None:
    current = row
    for key in path:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    if current is None or isinstance(current, dict | list):
        return None
    return str(current)


def walk_strings(value: JsonValue) -> list[str]:
    """Every string in a JSON document, keys included."""
    found: list[str] = []
    stack: list[JsonValue] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            found.append(item)
        elif isinstance(item, dict):
            found.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return found


def keys_anywhere(value: JsonValue) -> set[str]:
    found: set[str] = set()
    stack: list[JsonValue] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            found.update(k.lower() for k in item)
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return found
