"""Drift gate: docs/sdk-parity-matrix.md is generated, never hand-edited.

The parity matrix is rendered from two artifacts CI already enforces against the
code: sdk/parity/symbol-map.json (test_api_surface_parity.py) and the corpora the
registry sdk/parity/corpora.json lists (scripts/gates/gate-corpus-contract.sh). This
test asserts the committed matrix matches a fresh render, so an edit to the surface or
the corpora that isn't reflected in the doc fails CI here — the doc cannot silently
drift the way the three hand-maintained parity docs it replaced did.

Fix on failure: run `python3 scripts/gen-parity-matrix.py` and commit the result.
"""

from __future__ import annotations

import importlib.util
import sys
from typing import TYPE_CHECKING

from harness.corpus import REPO_ROOT

if TYPE_CHECKING:
    import pytest

_GENERATOR = REPO_ROOT / "scripts" / "gen-parity-matrix.py"


def test_parity_matrix_is_not_stale(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Runs the generator's own ``main`` with ``--check``, loaded from its file: the script's
    name has a hyphen, so it is not importable by name."""
    spec = importlib.util.spec_from_file_location("gen_parity_matrix", _GENERATOR)
    assert spec is not None
    assert spec.loader is not None
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    monkeypatch.setattr(sys, "argv", [str(_GENERATOR), "--check"])
    returncode = generator.main()
    assert returncode == 0, (
        "docs/sdk-parity-matrix.md is out of sync with sdk/parity/symbol-map.json "
        "and/or the committed corpora. Run 'python3 scripts/gen-parity-matrix.py' and "
        f"commit.\n{capsys.readouterr().err}"
    )
