"""Errors every project's cases and runner share."""

from __future__ import annotations


class Unavailable(RuntimeError):
    """A fixture the case needs is not configured: the case is skipped."""
