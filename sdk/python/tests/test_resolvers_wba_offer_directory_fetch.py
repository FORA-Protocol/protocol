"""The default offer-directory fetch, at parity with the Go oracle's
``NewWBADirectoryFetcher(client, scheme, port)``.

Two properties matter and they pull in opposite directions, which is why they are
tested together. The fetch must RESOLVE a reachable directory into a ``WBAFile``,
and it must CONTAIN every failure as ``None`` rather than raise.

"Every failure" is meant literally, and the domain is the reason. It arrives off an
UNVERIFIED offer, so a hostile or relayed offer chooses it, and ``Offer.exchange``
puts no per-label length limit on it and allows any ``xn--`` spelling. Two such
domains used to escape as raw codec errors rather than as ``None``, and
``CachedOfferKeyResolver.prefetch`` gathers these calls, so one of them emptied the
map for every other exchange in the batch.

Driven against the ``origin`` fixture, a real TLS peer on the peer network, through the
SDK's guarded client, never a mocked HTTP callable: the face under test is IO-bound and the
doctrine is that its transport is the thing most likely to be wrong.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.clocks import ANCHOR, HOUR
from harness.faces import run_async
from harness.origin import wba_directory, wba_jwk

from fora_sdk.resolvers import (
    WBA_DIRECTORY_MEDIA_TYPE,
    WBA_DIRECTORY_PATH,
    CachedOfferKeyResolver,
    create_wba_offer_directory_fetch,
)

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from harness.blocked import Blocked
    from harness.clocks import Clock
    from harness.keys import KeyPair, Keys
    from harness.origin import Origin
    from harness.peers import Peer
    from wire.models import WBAFile


def _serve_directory(o: Origin, keys: Keys, **options: Any) -> str:
    """Publish one window-active key and return its base64url ``x``."""
    key = keys("offer-directory-fetch")
    o.directory(wba_directory([wba_jwk(key.x, ANCHOR - HOUR, ANCHOR + HOUR)]), **options)
    return key.x


def _run_fetch(fetch: Callable[[str], Awaitable[WBAFile | None]], host: str) -> WBAFile | None:
    """Run one directory fetch to completion on its own event loop."""

    async def _one() -> WBAFile | None:
        return await fetch(host)

    return run_async(_one())


def _run(o: Origin, own_client: Callable[..., Any], **kwargs: Any) -> Any:
    """Fetch ``o``'s directory through the factory, injecting the guarded client that
    trusts the peer's test CA.

    ``test_default_client_is_guarded`` below is what pins the default client, so every
    other case here injects the SDK's guarded client, the way a user supplies one.
    """
    kwargs.setdefault("http", own_client(o))
    fetch = create_wba_offer_directory_fetch(**kwargs)
    return _run_fetch(fetch, o.host)


def test_resolves_a_served_directory(
    origin: Origin, own_client: Callable[..., Any], keys: Keys
) -> None:
    """A 200 carrying a directory decodes to the WBAFile the origin published."""
    x = _serve_directory(origin, keys)
    wba = _run(origin, own_client)
    assert wba is not None
    assert _keys(wba) == [x]


@pytest.mark.parametrize(
    ("name", "arrange"),
    [
        ("absent", lambda _o, _k: None),
        ("server_error", lambda o, _k: o.directory(Answer.bytes(status=500))),
        ("forbidden", lambda o, _k: o.directory(Answer.bytes(status=403))),
        (
            "not_json",
            lambda o, _k: o.directory(
                Answer.bytes(
                    b"this is not json", headers={"content-type": WBA_DIRECTORY_MEDIA_TYPE}
                )
            ),
        ),
        ("json_but_not_a_directory", lambda o, _k: o.directory({"keys": "not a list"})),
        # The Web Bot Auth profile's own refusals: a directory served under another
        # media type, one reached through a redirect, and one nobody signed.
        (
            "jwk_set_media_type",
            lambda o, k: _serve_directory(o, k, content_type="application/jwk-set+json"),
        ),
        (
            "redirected",
            lambda o, _k: o.route(WBA_DIRECTORY_PATH, Answer.redirect(o.url + "/elsewhere")),
        ),
        (
            "unsigned",
            lambda o, k: o.directory(
                wba_directory(
                    [wba_jwk(k.unsigned("offer-directory-unsigned").x, ANCHOR, ANCHOR + HOUR)]
                )
            ),
        ),
    ],
)
def test_every_failure_is_contained_as_none(
    origin: Origin,
    own_client: Callable[..., Any],
    keys: Keys,
    name: str,
    arrange: Callable[[Origin, Keys], None],
) -> None:
    """Transport, status and decode failures all return None and none raises.

    ``absent`` is the origin's 404. The two statuses cover the fail-closed halt
    fetch_strict makes of any non-200. The next two are the decode arm: a body that
    is not JSON, and a body that is JSON and not a directory. The last three are the
    profile: the wrong media type, a redirect, and a response no listed key signed.
    """
    arrange(origin, keys)
    assert _run(origin, own_client) is None, f"{name} should be contained as None"


def test_unreachable_origin_is_contained_as_none(
    origin: Origin, own_client: Callable[..., Any]
) -> None:
    """A closed port is a transport failure, and it is contained like the rest."""
    fetch = create_wba_offer_directory_fetch(http=own_client(origin))
    origin.close()
    assert _run_fetch(fetch, origin.host) is None


def test_default_client_is_guarded(blocked: Blocked) -> None:
    """With no injected client the fetch refuses a loopback target on ADDRESS alone.

    This is the assertion that the SSRF-guarded default was not quietly swapped for a
    plain one: the exchange domain arrives inside an offer, so the party choosing this
    address is not the party running the process.

    Two independent gates can refuse this fetch: the scheme gate, which rejects plaintext
    http, and the address guard, which rejects 127.0.0.1. The fetch asks for ``https``, so
    the scheme gate passes and the address guard is the only thing that can refuse it;
    ``blocked`` fails the test if the guard let a connection through.
    """
    fetch = create_wba_offer_directory_fetch(scheme="https")
    assert _run_fetch(fetch, blocked.host) is None


def test_the_guarded_default_reaches_a_permitted_address(origin: Origin, keys: Keys) -> None:
    """The same wiring, with the trust of the peer's CA, resolves the directory.

    Without this, ``test_default_client_is_guarded`` could pass because the fetch is
    broken for some unrelated reason rather than because the guard refused. The same
    default client, pointed at an address the guard permits, getting the directory back
    is what shows the refusal above came from the address check and from nothing else.
    """
    x = _serve_directory(origin, keys)

    fetch = create_wba_offer_directory_fetch(scheme="https", verify=origin.trust)
    wba = _run_fetch(fetch, origin.host)

    assert wba is not None
    assert _keys(wba) == [x]


def test_an_injected_port_is_joined_onto_a_bare_domain(
    origin: Origin, own_client: Callable[..., Any], keys: Keys
) -> None:
    """A domain with no port plus an injected ``port`` reaches the same origin.

    The origin's host already carries its port, so this splits the two apart and
    hands them in separately. Resolving the directory is what proves the join
    happened: the wrong join dials a different address and returns None.
    """
    x = _serve_directory(origin, keys)
    address, port = origin.host.rsplit(":", 1)

    fetch = create_wba_offer_directory_fetch(http=own_client(origin), scheme="https", port=port)
    wba = _run_fetch(fetch, address)

    assert wba is not None
    assert _keys(wba) == [x]


@pytest.mark.parametrize(
    ("name", "domain"),
    [
        ("over_long_label", "a" * 64 + ".example"),
        ("malformed_a_label", "xn--zz.example"),
    ],
)
def test_a_wire_valid_domain_httpx_cannot_encode_is_contained_as_none(
    name: str, domain: str
) -> None:
    """A domain the proto accepts but the IDNA codec refuses returns None.

    Both of these satisfy the ``Offer.exchange`` pattern in proto/fora/v1/fora.proto:
    the pattern bounds the whole value at 260 characters and constrains the character
    set, but it sets no per-label limit and it cannot tell a valid ``xn--`` A-label
    from an invalid one. So both can arrive inside an offer that a Broker relayed and
    nothing has verified yet.

    What each one does to httpx is different, and that is why both are here. The
    over-long label fails inside ``socket.getaddrinfo``, which IDNA-encodes the name
    before resolving, so it surfaces from the SSRF guard's backend. The malformed
    A-label fails earlier, in ``URL.host`` while the request is still being built.
    Neither raise is an ``OSError`` or an ``httpx.HTTPError``; both are ``ValueError``
    subclasses, which is what let them past a fold that listed only the first two.

    No origin and no injected client: these never reach a transport, so the guarded
    default is the honest thing to run them against.
    """
    fetch = create_wba_offer_directory_fetch(scheme="https")
    assert _run_fetch(fetch, domain) is None, f"{name} should be contained as None"


def test_an_injected_client_that_raises_is_contained_as_none(
    peer: Peer, own_client: Callable[..., Any]
) -> None:
    """The contract holds for an injected transport too, not only the default.

    The factory promises None and never raises, and ``prefetch`` batches on that
    promise. An application that hands in a client it has already closed gets a
    ``RuntimeError`` out of httpx, which is neither a transport error nor a value
    error, so the fold at ``fetch_strict`` does not see it. Containing it is the
    factory's own job.
    """
    closed = own_client(peer)
    closed.close()

    fetch = create_wba_offer_directory_fetch(http=closed, scheme="https")
    assert _run_fetch(fetch, "127.0.0.1:1") is None


# A response-signature window long before the wall clock, and an instant inside it.
_CREATED = 1_000_000_000
_EXPIRES = _CREATED + 60
_IN_WINDOW = datetime.fromtimestamp(_CREATED + 30, tz=UTC)


def _serve_directory_signed_for_a_window(o: Origin, keys: Keys) -> KeyPair:
    """Publish one key, valid around ``_IN_WINDOW``, whose response signature is good
    only inside ``[_CREATED, _EXPIRES]``."""
    key = keys("offer-directory-window")
    o.directory(
        wba_directory([wba_jwk(key.x, _IN_WINDOW - HOUR, _IN_WINDOW + HOUR)]),
        window=(_CREATED, _EXPIRES),
    )
    return key


def _keys(wba: Any) -> list[str]:
    return [k.x for k in wba.keys or []]


def test_judges_response_signatures_at_its_clock_on_every_fetch(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    """The fetch judges the directory's response signatures at ``now``, read on every
    fetch; the default, the wall clock, is long past the window."""
    key = _serve_directory_signed_for_a_window(origin, keys)
    assert _keys(_run(origin, own_client)) == []
    clock.set(_IN_WINDOW)
    fetch = create_wba_offer_directory_fetch(http=own_client(origin), now=clock.now)
    assert _keys(_run_fetch(fetch, origin.host)) == [key.x]
    clock.set(datetime.fromtimestamp(_EXPIRES + 1, tz=UTC))
    assert _keys(_run_fetch(fetch, origin.host)) == []


def test_one_clock_serves_the_cache_and_its_fetch(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    """The cache that selects keys and the fetch that checks the directory agree when
    they share a clock; a fetch on the wall clock leaves the cache nothing to select."""
    key = _serve_directory_signed_for_a_window(origin, keys)
    clock.set(_IN_WINDOW)
    shared = CachedOfferKeyResolver(
        fetch=create_wba_offer_directory_fetch(http=own_client(origin), now=clock.now),
        now=clock.now,
    )
    assert run_async(shared.prefetch([origin.host])) == {origin.host: key.public}
    split = CachedOfferKeyResolver(
        fetch=create_wba_offer_directory_fetch(http=own_client(origin)),
        now=clock.now,
    )
    assert run_async(split.prefetch([origin.host])) == {}


def test_a_clock_that_raises_is_contained_as_none(
    origin: Origin, own_client: Callable[..., Any], keys: Keys
) -> None:
    """The seam contains every failure as None, the clock's own included."""
    _serve_directory(origin, keys)

    def broken() -> datetime:
        raise RuntimeError("no clock")

    assert _run(origin, own_client, now=broken) is None
