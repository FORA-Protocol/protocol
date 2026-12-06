"""A key whose directory names a revocation channel that cannot be read is refused, always.

Port of the Go oracle's revocation tests: a directory that sets a ``revocation_url`` on its
own host promises a list, and a resolver that cannot read it has not evaluated revocation,
so it hands out no key: ``RevocationUnevaluatedError``, carrying the token
``revocation_unevaluated`` and DISTINCT from ``KeyRevokedError`` ("evaluated and revoked").
A ``revocation_url`` on another host, or one that names plaintext, is no channel (a list
named anywhere else revokes nothing), so the key resolves. Nothing turns the check off.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from harness.answers import Answer
from harness.clocks import ANCHOR, HOUR
from harness.origin import revocations, wba_directory, wba_jwk

from fora_sdk import WBAKeyResolverOptions, refusal_reason
from fora_sdk.resolvers import (
    KeyRevokedError,
    RevocationUnevaluatedError,
    WBAKeyResolver,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import Any

    from harness.clocks import Clock
    from harness.keys import Keys
    from harness.origin import Origin


def _resolver(origin: Origin, own_client: Callable[..., Any], clock: Clock) -> WBAKeyResolver:
    return WBAKeyResolver(WBAKeyResolverOptions(http=own_client(origin), now=clock.now))


def test_an_anchored_list_that_cannot_be_read_fails_closed(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    key = keys("unevaluated")
    origin.directory(
        wba_directory(
            [wba_jwk(key.x, ANCHOR - HOUR, ANCHOR + HOUR)], revocation_url=origin.revocation_url()
        )
    )
    origin.revocations(Answer.bytes(status=503))

    with pytest.raises(RevocationUnevaluatedError) as caught:
        _resolver(origin, own_client, clock).resolve(key.thumbprint, origin.url)

    assert refusal_reason(caught.value) == "revocation_unevaluated"
    # Unevaluated must be DISTINCT from revoked.
    assert not isinstance(caught.value, KeyRevokedError)


def test_a_list_that_becomes_readable_lifts_the_refusal(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    """The refusal is about the list never having been read, not a verdict on the key."""
    key = keys("unevaluated-then-read")
    origin.directory(
        wba_directory(
            [wba_jwk(key.x, ANCHOR - HOUR, ANCHOR + 10 * HOUR)],
            revocation_url=origin.revocation_url(),
        )
    )
    origin.revocations(Answer.bytes(status=503))
    resolver = _resolver(origin, own_client, clock)
    with pytest.raises(RevocationUnevaluatedError):
        resolver.resolve(key.thumbprint, origin.url)

    origin.revocations(revocations(ANCHOR, []))
    clock.advance(2 * HOUR)  # past the directory's own cache: the directory is read again
    assert resolver.resolve(key.thumbprint, origin.url) == key.public


def test_a_list_on_another_host_names_no_channel(
    origin: Origin,
    origins: Callable[..., Origin],
    own_client: Callable[..., Any],
    keys: Keys,
    clock: Clock,
) -> None:
    key = keys("unanchored")
    # A revocation host the resolver must NOT follow: it declares the key as revoked, but
    # sits on a different host than the directory, so no poll is made and nothing waits.
    elsewhere = origins()
    elsewhere.revocations(revocations(ANCHOR, [key.thumbprint]))
    origin.directory(
        wba_directory(
            [wba_jwk(key.x, ANCHOR - HOUR, ANCHOR + HOUR)],
            revocation_url=elsewhere.revocation_url(),
        )
    )

    assert _resolver(origin, own_client, clock).resolve(key.thumbprint, origin.url) == key.public
    assert elsewhere.requests == [], "the list on another host was polled"


def test_a_plaintext_list_on_the_directorys_own_host_names_no_channel(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    """The directory chooses its own ``revocation_url``, so one that downgrades the scheme
    is not a channel the directory may name: it is anchored to the host AND the scheme the
    directory was fetched over, and a plaintext list on the same host is neither polled nor
    waited for."""
    key = keys("plaintext-list")
    origin.directory(
        wba_directory(
            [wba_jwk(key.x, ANCHOR - HOUR, ANCHOR + HOUR)],
            revocation_url=f"http://{origin.host}/revocations",
        )
    )

    assert _resolver(origin, own_client, clock).resolve(key.thumbprint, origin.url) == key.public
    assert origin.hits("/revocations") == 0, "the plaintext list was polled"
