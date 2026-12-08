"""What the schema scripts in this directory share: the JSON value type, the numeric string
patterns, reading a JSON file, and a walk that reports where a schema node breaks a rule."""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

# A JSON value as json.load returns it: the schemas are walked and rebuilt as plain data.
Json = Any

# The string forms proto-JSON accepts for a numeric field, as protoschema emits them:
# integers (int32/int64/...) and floating point (double/float).
INT_STR_PATTERN = r"^-?[0-9]+$"
FLOAT_STR_PATTERN = r"^-?[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?$"
NUMERIC_TYPES = ("integer", "number")


def read_json(path: str | Path) -> Json:
    """The JSON document at `path`."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def find_paths(doc: Json, breaks: Callable[[dict[str, Json]], bool]) -> list[str]:
    """The path of every object in `doc` that `breaks` reports, in document order."""
    found: list[str] = []

    def walk(node: Json, path: str) -> None:
        if isinstance(node, dict):
            if breaks(node):
                found.append(path)
            for k, v in node.items():
                walk(v, f"{path}/{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}]")

    walk(doc, "")
    return found
