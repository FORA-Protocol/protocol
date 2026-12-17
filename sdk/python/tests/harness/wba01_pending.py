"""The Web Bot Auth -01 rows the Python SDK does not meet yet: one list, read by every replay.

The Go oracle reads and writes draft-ietf-webbotauth-httpsig-protocol-01 (WG-01)
Signature-Agent values. Every signer writes the well-known key directory URL, a bare
origin completed to it, and the verifier ignores a member that carries parameters and
refuses any URL but the well-known one. The Python SDK does the same, and the list
holds no entry.

Each entry names a corpus row and the face a test exercises on it,
``"<corpus>#<row>:<face>"``: ``sign`` signs the row's inputs and compares the bytes,
``verify`` verifies the row. It records the WG-01 rule the row needs and the outcome the
Python SDK produces on that face today.

A test over a listed row is a STRICT expected failure, and it fails for one reason only.
The test reports the SDK's outcome through the ``wba01`` fixture before it asserts the
oracle row: an outcome other than the recorded one raises PendingOutcomeChangedError, which is
not an AssertionError, so ``xfail(strict=True, raises=AssertionError)`` reports a failure;
a listed test that never reports its outcome fails at teardown; and a listed test that
passes fails as a strict XPASS. An entry therefore fails when its row starts to pass and
when the SDK starts to fail it differently. The port deletes each entry in the change
that makes its row pass, so this list shrinks to nothing.

Every key a test registers is recorded, and test_wba_signature_agent_parity holds the
list to them: an entry no test registers marks nothing and could never be deleted.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, TypeVar

import pytest

from .corpus import cases

_F = TypeVar("_F", bound=Callable[..., Any])


@dataclass(frozen=True)
class Pending:
    """One pending row: the WG-01 rule it needs, and the SDK's outcome on it today.

    ``today`` is one outcome when every test over the row reaches the same one. Where
    the tests over a row exercise different faces (the server face and the primitive
    verify, which report different reasons), it maps each test's name to its outcome.
    """

    rule: str
    today: str | Mapping[str, str]

    def today_for(self, test: str) -> str | None:
        """The outcome the list records for ``test``, None when it records none."""
        if isinstance(self.today, str):
            return self.today
        return self.today.get(test)


class PendingOutcomeChangedError(Exception):
    """A pending row's outcome is not the one the list records. Deliberately not an
    AssertionError, so a strict expected failure reports it as a failure."""


def verify_outcome(
    valid: bool, reason: str | None = None, accept_signature: str | None = None
) -> str:
    """A verify face's outcome: ``valid``, or the refusal reason and its Accept-Signature."""
    if valid:
        return "valid"
    if accept_signature:
        return f"refused {reason}; Accept-Signature: {accept_signature}"
    return f"refused {reason}"


def sign_outcome(signature_agent: str) -> str:
    """A sign face's outcome: the Signature-Agent the SDK writes."""
    return f"writes Signature-Agent: {signature_agent}"


def raised_outcome(exc: BaseException) -> str:
    """The outcome of a face that raised instead of answering."""
    return f"raises {type(exc).__name__}"


PENDING_WBA_01: dict[str, Pending] = {}

#: Every key a test registered, pending or not: wba01_marks records it.
REGISTERED: set[str] = set()

_MARK = "wba01"


def wba01_marks(corpus: str, row: str, face: str) -> list[pytest.MarkDecorator]:
    """The marks for a test over one row: none, or, when the row is pending, the strict
    expected failure and the ``wba01`` mark the fixture reads the entry from."""
    key = f"{corpus}#{row}:{face}"
    REGISTERED.add(key)
    entry = PENDING_WBA_01.get(key)
    if entry is None:
        return []
    return [
        pytest.mark.xfail(strict=True, raises=AssertionError, reason=entry.rule),
        pytest.mark.wba01(key=key),
    ]


def wba01_param(value: object, corpus: str, row: str, face: str) -> Any:
    """A pytest.param for ``value``, identified by ``row`` and marked when it is pending."""
    return pytest.param(value, id=row, marks=wba01_marks(corpus, row, face))


def wba01_rows(
    rows: Sequence[Mapping[str, Any]], corpus: str, face: str, *, section: str = ""
) -> list[Any]:
    """:func:`wba01_param` of each of ``rows``, named by its ``name`` under ``section/`` when
    the corpus keeps its rows in sections."""
    prefix = f"{section}/" if section else ""
    return [wba01_param(row, corpus, f"{prefix}{row['name']}", face) for row in rows]


def wba01_cases(
    registered: str, rows: Sequence[Mapping[str, Any]], corpus: str, face: str
) -> list[Any]:
    """The ``harness.corpus.cases`` of ``rows``, rows of the registry corpus
    ``registered``: each a ``pytest.param(pointer, row)`` named by its pointer, and marked
    when this list holds the row of ``corpus`` on ``face``."""
    return [
        pytest.param(
            *case.values,
            id=case.id,
            marks=wba01_marks(corpus, str(case.id).partition("#")[2], face),
        )
        for case in cases(registered, rows)
    ]


def wba01_pending(corpus: str, row: str, face: str) -> Callable[[_F], _F]:
    """Mark a test pinned to one row when that row is pending."""

    def apply(fn: _F) -> _F:
        for mark in wba01_marks(corpus, row, face):
            fn = mark(fn)
        return fn

    return apply


class Wba01Observer:
    """What the ``wba01`` fixture hands a test: ``observe`` takes the SDK's outcome."""

    def __init__(self, key: str | None, test: str) -> None:
        self.key = key
        self.test = test
        self.entry = PENDING_WBA_01.get(key) if key is not None else None
        self.observed = False

    @classmethod
    def for_node(cls, node: pytest.Item) -> Wba01Observer:
        marker = node.get_closest_marker(_MARK)
        test = getattr(node, "originalname", node.name)
        return cls(marker.kwargs["key"] if marker is not None else None, test)

    def observe(self, outcome: str) -> None:
        """Report the SDK's outcome on the row. For a pending row, any outcome but the
        recorded one raises PendingOutcomeChangedError."""
        self.observed = True
        if self.entry is None:
            return
        recorded = self.entry.today_for(self.test)
        if outcome != recorded:
            msg = (
                f"{self.key} [{self.test}]: the SDK's outcome is now {outcome!r}, the "
                f"pending list records {recorded!r}. Delete the entry if the row "
                "passes, or record the new outcome."
            )
            raise PendingOutcomeChangedError(msg)

    def check_observed(self) -> None:
        """A pending test must report its outcome, or its entry could not fail."""
        if self.entry is not None and not self.observed:
            msg = f"{self.key}: a test over a pending row never reported its outcome"
            raise PendingOutcomeChangedError(msg)


def check_marked_items_request_the_fixture(items: Iterable[pytest.Item]) -> None:
    """Refuse a pending test that does not take the ``wba01`` fixture: its outcome
    would never be compared, so the entry could not fail for the right reason."""
    for item in items:
        if item.get_closest_marker(_MARK) is not None and _MARK not in getattr(
            item, "fixturenames", ()
        ):
            msg = (
                f"{item.nodeid} is over a pending Web Bot Auth -01 row but does not take "
                "the wba01 fixture"
            )
            raise pytest.UsageError(msg)
