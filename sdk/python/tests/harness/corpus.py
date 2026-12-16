"""The corpus locations and reader, and the replay helpers of ADR-002."""

from __future__ import annotations

import functools
import json
from typing import TYPE_CHECKING, Any, TypeVar

import pytest

from fora_sdk import refusal_reason

from .paths import REPO_ROOT

if TYPE_CHECKING:
    import pathlib
    from collections.abc import Callable, Iterable, Mapping, Sequence

GO_TESTDATA = REPO_ROOT / "sdk" / "go" / "helpers" / "testdata"
# The fetching resolvers (WBA / well-known / endpoint) and their SSRF + revocation
# corpora live in the sdk/go/resolvers L2 package (the I/O layer, extracted from
# helpers). GO_TESTDATA stays the L1 crypto-vector home; this is its L2 sibling.
GO_RESOLVERS_TESTDATA = REPO_ROOT / "sdk" / "go" / "resolvers" / "testdata"
# The transport tier's corpus home. A corpus lives with the tier that can produce it,
# and the Connect error envelope can only be captured from a real connect-go handler —
# which neither helpers nor resolvers may import, since both are Connect-free by
# contract. Third home, same rules: emitted by Go, replayed by all three.
GO_CONNECT_TESTDATA = REPO_ROOT / "sdk" / "go" / "connect" / "testdata"
# The signing transport's corpus home. The signing window is a core face (core.Window,
# core.NewSigningTransport), and helpers may not import core, so its corpus is emitted
# from sdk/go/core. Fourth home, same rules.
GO_CORE_TESTDATA = REPO_ROOT / "sdk" / "go" / "core" / "testdata"
CONFORMANCE_CORPUS = REPO_ROOT / "conformance" / "corpus"
PEER_NETWORK = REPO_ROOT / "sdk" / "parity" / "peer-network.json"

_T = TypeVar("_T")


def load_json(path: pathlib.Path) -> Any:
    """Read and parse the UTF-8 JSON file at ``path``."""
    return json.loads(path.read_text(encoding="utf-8"))


@functools.cache
def peer_network() -> dict[str, Any]:
    """The names of the peer network, written once in ``sdk/parity/peer-network.json``."""
    data = load_json(PEER_NETWORK)
    assert isinstance(data, dict)
    return data


def as_rows(data: object) -> list[dict[str, Any]]:
    """Return ``data`` as a list of JSON objects, or fail the test."""
    assert isinstance(data, list)
    assert all(isinstance(row, dict) for row in data)
    return list(data)


def load_rows(path: pathlib.Path) -> list[dict[str, Any]]:
    """Read a corpus file whose top level is a list of JSON objects."""
    return as_rows(load_json(path))


def load_vectors(path: pathlib.Path) -> list[dict[str, Any]]:
    """Read a corpus file's ``vectors`` rows, each a JSON object."""
    data = load_json(path)
    assert isinstance(data, dict)
    return as_rows(data["vectors"])


#: The outcome of a call that did not refuse.
ACCEPTED = "accepted"


@functools.cache
def _registry() -> dict[str, Any]:
    registry: dict[str, Any] = load_json(REPO_ROOT / "sdk" / "parity" / "corpora.json")
    return registry


@functools.cache
def _expected_failures() -> dict[str, str]:
    """This port's expected-failure entries, as row pointer -> the outcome it gives today."""
    entries = load_json(REPO_ROOT / _registry()["expected_failures"]["python"])["entries"]
    return {str(e["row"]): str(e["outcome"]) for e in entries}


def _row_name(corpus: str, row: Mapping[str, Any]) -> str:
    """The name of a row of ``corpus``: its value under the registry's row key. The one
    place the row key is read, so the registered rows and the pointers cannot disagree on
    it."""
    return str(row[_registry()["corpora"][corpus]["row_key"]])


def _registered_rows(corpus: str) -> dict[str, Any]:
    """The rows of ``corpus``, a registry id, read from the file and list the registry
    names, keyed by name."""
    entry = _registry()["corpora"][corpus]
    doc = load_json(REPO_ROOT / entry["file"])
    rows = doc[entry["list"]] if entry["list"] else doc
    return {_row_name(corpus, row): row for row in rows}


def corpus_params(metafunc: pytest.Metafunc, marker: pytest.Mark) -> None:
    """Parametrize a test marked ``@pytest.mark.corpus(id, where=None)`` over the rows of
    the registry's corpus ``id``, in the file's order, with each row's pointer as its test
    id. The test takes ``row`` and, if it wants the pointer, ``pointer``. ``where``
    keeps the rows it holds for."""
    corpus = str(marker.args[0])
    where = marker.kwargs.get("where")
    rows = [row for row in _registered_rows(corpus).values() if where is None or where(row)]
    row_key = _registry()["corpora"][corpus]["row_key"]
    pointers = [f"{corpus}#{row[row_key]}" for row in rows]
    wanted = [name for name in ("pointer", "row") if name in metafunc.fixturenames]
    columns = {"pointer": pointers, "row": rows}
    if len(wanted) == 1:
        metafunc.parametrize(wanted[0], columns[wanted[0]], ids=pointers)
        return
    metafunc.parametrize(wanted, list(zip(pointers, rows, strict=True)), ids=pointers)


def outcome_of(accepted: bool, reason: str | None) -> str:
    """Return the corpus outcome of a call that accepted, or refused for ``reason``, the
    token the SDK reported. A refusal without a token renders as ``refused:``, which
    matches no row."""
    return ACCEPTED if accepted else f"refused:{reason or ''}"


def refusal_outcome(exc: BaseException | None) -> str:
    """``exc`` as a row records it: ``accepted`` for ``None``, a call that returned, and
    otherwise a refusal with the token :func:`fora_sdk.refusal_reason` reads from its cause
    chain. Any failure is a refusal, so one with no token renders as ``refused:``, which
    matches no row."""
    return ACCEPTED if exc is None else outcome_of(False, refusal_reason(exc))


def call_outcome(call: Callable[[], _T]) -> tuple[str, _T | None, Exception | None]:
    """Run ``call`` and return its corpus outcome (:func:`refusal_outcome`), with what it
    returned, or ``None``, and the failure it raised, or ``None``."""
    try:
        value = call()
    except Exception as raised:  # the refusal is classified, not handled
        return refusal_outcome(raised), None, raised
    return ACCEPTED, value, None


def row_refusal(row: Mapping[str, Any]) -> str:
    """The refusal token a corpus row's ``outcome`` records: "" for ``accepted``, the
    token for ``refused:<token>``. ADR-002 holds the format."""
    outcome = str(row["outcome"])
    if outcome == ACCEPTED:
        return ""
    token = outcome.removeprefix("refused:")
    assert outcome.startswith("refused:") and token, outcome
    return token


def cases(corpus: str, rows: Sequence[Mapping[str, Any]]) -> list[Any]:
    """Return one ``pytest.param(pointer, row)`` per row of ``corpus``, a registry id,
    with the pointer as the test id, so the test id and the lookup key are one value.

    Each row must be a row of the corpus the registry names for ``corpus``, so rows
    loaded from another file fail here instead of being named under the wrong corpus."""
    registered = _registered_rows(corpus)
    params = []
    for row in rows:
        name = _row_name(corpus, row)
        pointer = f"{corpus}#{name}"
        if registered.get(name) != row:
            raise ValueError(f"{pointer} is not a row of the corpus the registry names")
        params.append(pytest.param(pointer, row, id=pointer))
    return params


def cases_with_outcome(
    corpus: str,
    rows: Sequence[Mapping[str, Any]],
    outcome: str,
    entries: Mapping[str, str] | None = None,
) -> list[Any]:
    """Return the :func:`cases` of ``rows`` whose ``outcome`` is ``outcome`` and for which
    :func:`own_result_applies` holds with ``entries``.

    A row this port lists as an expected failure is therefore left out of its sign
    parity too."""
    return [
        case
        for case in cases(corpus, rows)
        if case.values[1]["outcome"] == outcome and own_result_applies(case.values[0], entries)
    ]


def expected_outcome(pointer: str, outcome: str, entries: Mapping[str, str] | None = None) -> str:
    """Return the outcome a replay asserts for the row at ``pointer``: the outcome the
    expected-failure ``entries`` record for it, or else the row's own ``outcome``. So a
    listed row fails when it starts passing and when it fails differently. ``entries``
    defaults to this port's expected-failure file."""
    listed = _expected_failures() if entries is None else entries
    return listed.get(pointer, outcome)


def own_result_applies(pointer: str, entries: Mapping[str, str] | None = None) -> bool:
    """Return whether the row's own result columns apply: they do unless the
    expected-failure ``entries`` list the row, whose entry records only an outcome.
    ``entries`` defaults to this port's expected-failure file."""
    listed = _expected_failures() if entries is None else entries
    return pointer not in listed


def applying(corpus: str, outcome: Callable[[str], bool]) -> Callable[[Mapping[str, Any]], bool]:
    """Return a ``where`` for ``@pytest.mark.corpus(corpus, where=...)``: it holds for the
    rows whose ``outcome`` satisfies ``outcome`` and for which :func:`own_result_applies`
    holds, as :func:`cases_with_outcome` selects them."""
    row_key = _registry()["corpora"][corpus]["row_key"]

    def holds(row: Mapping[str, Any]) -> bool:
        return outcome(str(row["outcome"])) and own_result_applies(f"{corpus}#{row[row_key]}")

    return holds


def row_named(rows: Sequence[Mapping[str, Any]], name: str) -> Any:
    """Return the row whose ``name`` is ``name``; fail the test unless exactly one row
    has it."""
    found = [row for row in rows if row["name"] == name]
    assert len(found) == 1, f"{len(found)} vectors named {name}"
    return found[0]


def missing_labels(rows: Sequence[Mapping[str, Any]], required: Iterable[str]) -> list[str]:
    """Return the labels in ``required`` that no row carries, in ``required``'s order."""
    labels = {row["label"] for row in rows}
    return [label for label in required if label not in labels]


def assert_labels_covered(rows: Sequence[Mapping[str, Any]], required: Iterable[str]) -> None:
    """Fail the test unless every label in ``required`` is carried by some row."""
    missing = missing_labels(rows, sorted(required))
    assert not missing, f"corpus is missing required vectors: {missing}"


def labelled_params(rows: Sequence[Mapping[str, Any]]) -> list[Any]:
    """Return one ``pytest.param(row, id=label)`` per row, so a test id is the row's label."""
    return [pytest.param(row, id=row["label"]) for row in rows]


_ADDRESS_ROWS = load_json(GO_RESOLVERS_TESTDATA / "ssrf-address-vectors.json")["vectors"]

#: Every refused row of the shared address corpus, ``ssrf-address-vectors.json``, which the
#: Go oracle emits: ``name``, ``addr`` and ``outcome``. They are replayed through the
#: guarded clients.
RESERVED_ROWS = [v for v in _ADDRESS_ROWS if v["outcome"] != ACCEPTED]

#: Every accepted row of the shared address corpus, in the same form: a public address a
#: guarded client would dial, so it is replayed at the classifier.
ACCEPTED_ROWS = [v for v in _ADDRESS_ROWS if v["outcome"] == ACCEPTED]


#: Every row of the shared redirect-depth corpus, ``ssrf-redirect-vectors.json``, which the
#: Go oracle emits: a chain of ``hops`` redirects, and the guarded client's outcome for it.
REDIRECT_CHAINS = load_json(GO_RESOLVERS_TESTDATA / "ssrf-redirect-vectors.json")["vectors"]

#: The longest chain the redirect-depth corpus follows: the redirect cap.
REDIRECT_CAP = max(v["hops"] for v in REDIRECT_CHAINS if v["outcome"] == ACCEPTED)

#: Every row of the shared scheme-allowlist corpus, ``ssrf-scheme-vectors.json``, which the
#: Go oracle emits: a ``scheme``, whether a URL of it names a port (a file URL has none),
#: and the outcome of a request to a URL of that scheme on a client that dials http and
#: https. Replayed at the request URL of the well-known key resolver's plain client.
SCHEME_ROWS = load_json(GO_RESOLVERS_TESTDATA / "ssrf-scheme-vectors.json")["vectors"]

#: Every row of the shared redirect-scheme corpus, ``ssrf-redirect-scheme-vectors.json``,
#: which the Go oracle emits: one redirect hop from a URL of scheme ``from`` to a target of
#: scheme ``to``, and the outcome of following it on a client that dials http and https.
#: Replayed as a live redirect on the well-known key resolver's plain client.
REDIRECT_SCHEME_ROWS = load_json(GO_RESOLVERS_TESTDATA / "ssrf-redirect-scheme-vectors.json")[
    "vectors"
]


def url_host(addr: str) -> str:
    """``addr`` as the host of a URL: an IPv6 literal is bracketed, and a zone in it is
    written the RFC 6874 way, its "%" escaped as "%25"."""
    return f"[{addr.replace('%', '%25')}]" if ":" in addr else addr
