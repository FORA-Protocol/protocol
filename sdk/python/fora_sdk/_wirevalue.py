"""Tolerant reads of a decoded JSON value: the value when it has the expected type, else
the type's empty answer. Nothing here is public API.

A caller that checks a wire message by its shape reads each member through these, so a
member of the wrong type reads as absent and the check reports the rule it breaks, rather
than raising from inside the check."""

from __future__ import annotations

from typing import Any


def as_obj(v: Any) -> dict[str, Any] | None:
    """``v`` when it is a JSON object, else None."""
    return v if isinstance(v, dict) else None


def as_list(v: Any) -> list[Any]:
    """``v`` when it is a JSON array, else an empty list."""
    return v if isinstance(v, list) else []


def as_str(v: Any) -> str:
    """``v`` when it is a JSON string, else the empty string."""
    return v if isinstance(v, str) else ""


def str_field(record: dict[str, Any] | None, key: str) -> str:
    """The string member ``key`` of ``record``, or the empty string when ``record`` is None,
    names no such member, or holds a value that is no string."""
    return as_str(record.get(key)) if record is not None else ""
