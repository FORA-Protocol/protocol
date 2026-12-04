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
too, at a peer that counts the connections it accepts. A leg that accepts its context goes
on to its request: it dials the peer, and the TLS check refuses the test CA the context does
not hold. The peer suite (``test_peer_trust.py``) proves that an accepted context is the one
each leg trusts.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, cast

import pytest
from harness.peers import trust_roots
from harness.trust_legs import (
    ACCEPTED,
    LEGS,
    NOT_A_CONTEXT,
    UNCHECKED_CONTEXTS,
    Leg,
    Outcome,
    Verify,
    certificate_refused,
    drive,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from harness.peers import Peer

IDS = [leg.name for leg in LEGS]


def _goes_on_to_its_request(leg: Leg, peer: Peer, verify: Verify) -> None:
    """Drive ``leg`` with ``verify`` and assert that it accepted the context: it dialled
    the peer, and the TLS check then refused the test CA the context does not hold."""
    outcome = drive(leg, peer, verify)
    assert peer.connections >= 1, f"the leg never dialled the peer: {outcome!r}"
    if leg.soft:
        assert outcome == Outcome(), repr(outcome)
    else:
        assert certificate_refused(outcome.raised), repr(outcome.raised)


@pytest.mark.parametrize("value", NOT_A_CONTEXT.values(), ids=NOT_A_CONTEXT.keys())
@pytest.mark.parametrize("leg", LEGS, ids=IDS)
def test_a_value_that_is_not_a_context_is_refused(leg: Leg, value: object, peer: Peer) -> None:
    outcome = drive(leg, peer, cast("Verify", value))
    assert isinstance(outcome.raised, TypeError), repr(outcome)
    assert str(outcome.raised).startswith("verify must be an ssl.SSLContext or None")
    assert peer.connections == 0


@pytest.mark.parametrize("make", UNCHECKED_CONTEXTS.values(), ids=UNCHECKED_CONTEXTS.keys())
@pytest.mark.parametrize("leg", LEGS, ids=IDS)
def test_a_context_that_does_not_check_the_peer_is_refused(
    leg: Leg, make: Callable[[], Verify], peer: Peer
) -> None:
    outcome = drive(leg, peer, make())
    assert isinstance(outcome.raised, ValueError), repr(outcome)
    assert str(outcome.raised).startswith("verify must check the peer")
    assert peer.connections == 0


@pytest.mark.parametrize("leg", LEGS, ids=IDS)
def test_a_context_whose_roots_are_a_capath_directory_is_accepted(
    leg: Leg, peer: Peer, tmp_path: Path
) -> None:
    # The layout a distribution's default context reads its roots from: a directory that
    # OpenSSL loads lazily, so the context holds no certificate when the client is built.
    _goes_on_to_its_request(leg, peer, trust_roots(str(tmp_path)))


@pytest.mark.parametrize("make", ACCEPTED.values(), ids=ACCEPTED.keys())
@pytest.mark.parametrize("leg", LEGS, ids=IDS)
def test_a_context_that_checks_the_peer_is_accepted(
    leg: Leg, make: Callable[[], Verify], peer: Peer
) -> None:
    _goes_on_to_its_request(leg, peer, make())
