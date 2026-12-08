"""The registry of the readers of the tools' output.

A Format (format_model.py) reads one tool's output: its parser turns the tool's stdout
into the findings the tool reported, and it states which exit codes mean the tool ran or
found something and which values in its messages measure a size. The readers are in one
module per language, each with a table of its formats by name: golangci_formats.py
(golangci-lint), python_formats.py (ruff, mypy, ty), ts_formats.py (biome, tsc, the Astro
checker) and scan_formats.py (jscpd, checkmake and this repository's own scanners). READER_TABLES
lists them, and FORMATS merges their tables, refusing a name that two of them hold.
toolfiles.py reads READER_TABLES to find the readers' code; ratchet.py reads the formats
by the name a gate passes as --format, with the API gates' formats in api_formats.py.

Each tool's Format has a test in its own test_ratchet_<tool>.py that reads a real sample of
that tool's output, recorded by testdata/record.sh; test_ratchet.py covers the `lines`
format of this repository's own scanners. test_ratchet_checkmake.py runs the Make lint gate
with the real checkmake. test_api_compare*.py run the API gates' Formats
(api_formats.py) with each SDK's real tool. A parser refuses output it cannot read with a
ValueError, so a tool that wrote something else fails its gate instead of reading as a run
with no findings. It needs only the Python standard library.
"""

from __future__ import annotations

import importlib
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from format_model import Format

# The reader modules, by path from the repository root, each with the name of its table.
# The one list of them: toolfiles.READER_TABLES is built from it.
READER_TABLES = {
    "scripts/gates/golangci_formats.py": "GOLANGCI_FORMATS",
    "scripts/gates/python_formats.py": "PYTHON_FORMATS",
    "scripts/gates/ts_formats.py": "TS_FORMATS",
    "scripts/gates/scan_formats.py": "SCAN_FORMATS",
}


def merge(tables: dict[str, str]) -> dict[str, Format]:
    """Return the formats of every reader module of `tables`, by name; a name that two
    modules hold is refused."""
    merged: dict[str, Format] = {}
    owner: dict[str, str] = {}
    for path, table in tables.items():
        for name, fmt in getattr(importlib.import_module(Path(path).stem), table).items():
            if name in merged:
                raise ValueError(f"the format {name} is read in {owner[name]} and {path}")
            merged[name], owner[name] = fmt, path
    return merged


FORMATS = merge(READER_TABLES)
