"""The trust parameter replaces the TLS roots and can never turn verification off.

``verify=`` is an ``ssl.SSLContext`` whose roots replace certifi's. httpx reads ``False``
as "verify nothing", and a context with ``CERT_NONE`` or no hostname check verifies
nothing either, so every leg the SDK builds refuses them when it builds its client: a
value that is not a context with ``TypeError``, a context that is not ``CERT_REQUIRED``
with ``check_hostname`` on with ``ValueError``. The refusal comes before any dial. Go's
``RootCAs`` pool and TypeScript's ``ca`` can only name roots, so neither has this case. A
context is never judged by the certificates it has loaded: one whose roots are a
``capath`` directory loads them only when one is used, so it holds none when the client
is built, and every leg accepts it.

These cases drive every leg in ``trust_legs.LEGS``, the inventory the peer suite drives
too, at a plaintext origin on 127.0.0.1 that counts the connections it accepts. A leg
that accepts its context goes on to its request: a guarded leg is refused by the guard
before any connection, and an unguarded leg (``Leg.unguarded``) dials the origin. The
peer suite (``test_peer_trust.py``) proves that an accepted context is the one each leg
trusts.
"""

from __future__ import annotations

import ssl
from dataclasses import dataclass
from typing import TYPE_CHECKING, cast

import peernet
import pytest
from resolvers_harness import Origin, caused_by
from trust_legs import LEGS

from fora_sdk.resolvers import SsrfError

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from pathlib import Path

# A guarded leg refuses the loopback origin only while the SSRF environment is clear.
pytestmark = pytest.mark.usefixtures("ssrf_env")

IDS = [leg.name for leg in LEGS]


@pytest.fixture(scope="module")
def origin() -> Iterator[Origin]:
    """The loopback origin of this module's cases. Each case reads how many connections it
    accepted while the case drove its leg."""
    served = Origin()
    try:
        yield served
    finally:
        served.close()


@dataclass(frozen=True)
class _Loopback:
    """The origin as a leg's target: the legs take https URLs, which the plaintext origin
    never answers, so only its connection count is read."""

    host: str
    url: str


@dataclass(frozen=True)
class _Driven:
    """What driving a leg at the origin came to, and how many connections the origin
    accepted meanwhile."""

    outcome: peernet.Outcome
    dialled: int


def _drive(leg: peernet.Leg, origin: Origin, verify: object) -> _Driven:
    """Drive ``leg`` at ``origin`` with ``verify``. A refusal case passes a value the type
    does not allow, to show that the SDK refuses it at run time, so the value is cast."""
    before = origin.connections()
    target = _Loopback(origin.host, f"https://{origin.host}")
    outcome = peernet.drive(leg, target, cast("peernet.Verify", verify))
    return _Driven(outcome, origin.connections() - before)


def _context_without_checks() -> ssl.SSLContext:
    """What httpx builds for ``verify=False``: no certificate check, no hostname check."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _context_without_hostname_check() -> ssl.SSLContext:
    """A context that checks the chain but accepts a certificate for any name."""
    context = ssl.create_default_context()
    context.check_hostname = False
    return context


def _context_with_optional_certificate() -> ssl.SSLContext:
    """A context whose certificate mode is not ``CERT_REQUIRED``, with the hostname check."""
    context = ssl.create_default_context()
    context.verify_mode = ssl.CERT_OPTIONAL
    return context


NOT_A_CONTEXT = {"False": False, "True": True, "a CA file path": "/etc/ssl/cert.pem"}
UNCHECKED_CONTEXTS = {
    "CERT_NONE": _context_without_checks,
    "no hostname check": _context_without_hostname_check,
    "CERT_OPTIONAL": _context_with_optional_certificate,
}


def _goes_on_to_its_request(leg: peernet.Leg, origin: Origin, verify: peernet.Verify) -> None:
    """Drive ``leg`` with ``verify`` and assert that it accepted the context: a guarded leg
    is refused by the guard before any connection, an unguarded leg dials the origin."""
    driven = _drive(leg, origin, verify)
    if leg.unguarded:
        assert driven.dialled >= 1, f"the leg never dialled the origin: {driven!r}"
        return
    assert driven.dialled == 0, f"the leg dialled a loopback target: {driven!r}"
    if leg.soft:
        assert driven.outcome == peernet.Outcome(), repr(driven)
    else:
        assert caused_by(driven.outcome.raised, SsrfError) is not None, repr(driven)


@pytest.mark.parametrize("value", NOT_A_CONTEXT.values(), ids=NOT_A_CONTEXT.keys())
@pytest.mark.parametrize("leg", LEGS, ids=IDS)
def test_a_value_that_is_not_a_context_is_refused(
    leg: peernet.Leg, value: object, origin: Origin
) -> None:
    driven = _drive(leg, origin, value)
    assert isinstance(driven.outcome.raised, TypeError), repr(driven)
    assert str(driven.outcome.raised).startswith("verify must be an ssl.SSLContext or None")
    assert driven.dialled == 0


@pytest.mark.parametrize("make", UNCHECKED_CONTEXTS.values(), ids=UNCHECKED_CONTEXTS.keys())
@pytest.mark.parametrize("leg", LEGS, ids=IDS)
def test_a_context_that_does_not_check_the_peer_is_refused(
    leg: peernet.Leg,
    make: Callable[[], ssl.SSLContext],
    origin: Origin,
) -> None:
    driven = _drive(leg, origin, make())
    assert isinstance(driven.outcome.raised, ValueError), repr(driven)
    assert str(driven.outcome.raised).startswith("verify must check the peer")
    assert driven.dialled == 0


@pytest.mark.parametrize("leg", LEGS, ids=IDS)
def test_a_context_whose_roots_are_a_capath_directory_is_accepted(
    leg: peernet.Leg, origin: Origin, tmp_path: Path
) -> None:
    # The layout a distribution's default context reads its roots from: a directory that
    # OpenSSL loads lazily, so the context holds no certificate when the client is built.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(capath=str(tmp_path))
    assert context.cert_store_stats()["x509"] == 0
    _goes_on_to_its_request(leg, origin, context)


ACCEPTED = {"a default context": ssl.create_default_context, "None": lambda: None}


@pytest.mark.parametrize("make", ACCEPTED.values(), ids=ACCEPTED.keys())
@pytest.mark.parametrize("leg", LEGS, ids=IDS)
def test_a_context_that_checks_the_peer_is_accepted(
    leg: peernet.Leg,
    make: Callable[[], peernet.Verify],
    origin: Origin,
) -> None:
    _goes_on_to_its_request(leg, origin, make())
