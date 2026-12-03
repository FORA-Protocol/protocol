"""Reading a field off a wire message the client holds as a mapping."""

from __future__ import annotations

from typing import Any


def _str_field(record: dict[str, Any] | None, key: str) -> str:
    if record is None:
        return ""
    value = record.get(key)
    return value if isinstance(value, str) else ""
