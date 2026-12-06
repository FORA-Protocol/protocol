"""What a peer sends back (``Answer``) and what it records of a request it received
(``Request``): the two types of ADR-005 section 4 that a test builds or reads."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from collections.abc import Callable

    from fora_sdk.httpsig import VerifiedRequest

#: Header fields as a test writes them: a mapping, or (name, value) pairs in which a name
#: may repeat.
Fields = Mapping[str, str] | Sequence[tuple[str, str]]

JSON_TYPE = "application/json"

#: ``bytes``, under a name that the ``Answer.bytes`` constructor does not shadow in annotations.
Raw = bytes


def field_pairs(fields: Fields) -> tuple[tuple[str, str], ...]:
    """``fields`` as (name, value) pairs, in the order given."""
    if isinstance(fields, Mapping):
        return tuple((str(name), str(value)) for name, value in fields.items())
    return tuple(fields)


@dataclass(frozen=True)
class Answer:
    """A status, header fields (a name may repeat; compared case-blind) and a body that is
    always bytes. The named constructors decide the encoding and the behavior, so nothing
    infers either."""

    status: int = 200
    headers: tuple[tuple[str, str], ...] = ()
    body: Raw = b""
    #: ``send`` writes the response; ``stall`` writes ``body`` and then holds the
    #: connection open; ``trickle`` writes one space a second after the headers, so no
    #: single read times out; ``reset`` closes the connection with no response.
    behavior: Literal["send", "stall", "trickle", "reset"] = "send"

    @classmethod
    def json(cls, value: Any, status: int = 200, headers: Fields = ()) -> Answer:
        """``value`` as compact JSON, with a ``content-type`` of ``application/json``
        unless ``headers`` names one."""
        pairs = field_pairs(headers)
        if not any(name.lower() == "content-type" for name, _ in pairs):
            pairs = (("content-type", JSON_TYPE), *pairs)
        body = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()
        return cls(status=status, headers=pairs, body=body)

    @classmethod
    def bytes(cls, body: Raw = b"", status: int = 200, headers: Fields = ()) -> Answer:
        """Exactly ``body`` and ``headers``: no header is added."""
        return cls(status=status, headers=field_pairs(headers), body=body)

    @classmethod
    def redirect(cls, location: str, status: int = 302) -> Answer:
        """A redirect to ``location``."""
        return cls(status=status, headers=(("location", location),))

    @classmethod
    def stall(cls, after: Raw = b"", headers: Fields = ()) -> Answer:
        """Send ``headers`` and ``after``, then hold the connection open."""
        return cls(body=after, headers=field_pairs(headers), behavior="stall")

    @classmethod
    def trickle(cls, headers: Fields = ()) -> Answer:
        """Send ``headers``, then one space a second until the peer stops or 40 seconds pass."""
        return cls(headers=field_pairs(headers), behavior="trickle")

    @classmethod
    def reset(cls) -> Answer:
        """Close the connection with no response."""
        return cls(behavior="reset")

    def with_headers(self, *headers: tuple[str, str]) -> Answer:
        """This answer with ``headers`` added after its own."""
        return Answer(self.status, (*self.headers, *headers), self.body, self.behavior)


def redirect_countdown(final: Answer) -> Callable[[Request], Answer]:
    """A peer handler that reads the path ``/n`` as the hops left: ``/n`` redirects to
    ``/(n-1)``, relatively, and ``/0`` answers ``final``."""

    def handler(request: Request) -> Answer:
        hops = int(request.path.removeprefix("/"))
        return final if hops <= 0 else Answer.redirect(f"/{hops - 1}")

    return handler


@dataclass
class Request:
    """One request a peer received: its method, path (the query apart), query, header
    fields as (lowercased name, value) pairs, body bytes, and the full URL the client
    addressed. ``verdict`` is the server-side verifier's result, set only on a peer that
    ``verify_with`` a resolver."""

    method: str
    path: str
    query: str
    headers: list[tuple[str, str]]
    body: Raw
    url: str
    verdict: VerifiedRequest | None = field(default=None, compare=False)

    def header(self, name: str) -> str | None:
        """The value of the first field named ``name`` (case-blind), or ``None``."""
        lowered = name.lower()
        return next((value for key, value in self.headers if key == lowered), None)

    def header_all(self, name: str) -> list[str]:
        """Every value of the fields named ``name`` (case-blind), in order."""
        lowered = name.lower()
        return [value for key, value in self.headers if key == lowered]

    def json(self) -> Any:
        """The body decoded as JSON."""
        return json.loads(self.body)
