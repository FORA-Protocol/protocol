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

Driven against the real in-process origin from ``harness.origin``, never a mocked
HTTP callable: the face under test is IO-bound and the doctrine is that its transport
is the thing most likely to be wrong.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from harness.loopback import loopback_client
from harness.origin import (
    ANCHOR,
    HOUR,
    MutableClock,
    Origin,
    make_key,
    wba_file_json,
    wba_jwk,
)

from fora_sdk.b64 import b64url_nopad
from fora_sdk.resolvers import (
    WBA_DIRECTORY_PATH,
    CachedOfferKeyResolver,
    create_wba_offer_directory_fetch,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from harness.origin import TestKey


@pytest.fixture
def origin() -> Iterator[Origin]:
    o = Origin()
    yield o
    o.close()


def _serve_directory(o: Origin) -> str:
    """Publish one window-active key and return its base64url ``x``."""
    key = make_key()
    o.set_wba(wba_file_json([wba_jwk(key.x, ANCHOR - HOUR, ANCHOR + HOUR)]))
    return key.x


def _unregistered_x() -> str:
    """A key no test registered with the harness signer, so nothing signs for it."""
    return b64url_nopad(Ed25519PrivateKey.generate().public_key().public_bytes_raw())


def _run(o: Origin, **kwargs: Any) -> Any:
    """Fetch ``o``'s directory through the factory, injecting the loopback client.

    The origin listens on 127.0.0.1, which the guarded default refuses by design;
    ``test_default_client_is_guarded`` below is what pins that default, so every
    other case here injects past it exactly as the Go oracle's httptest suites do.
    """
    kwargs.setdefault("http", loopback_client())
    kwargs.setdefault("scheme", "http")
    fetch = create_wba_offer_directory_fetch(**kwargs)
    return asyncio.run(fetch(o.host))


def test_resolves_a_served_directory(origin: Origin) -> None:
    """A 200 carrying a directory decodes to the WBAFile the origin published."""
    x = _serve_directory(origin)
    wba = _run(origin)
    assert wba is not None
    assert [k.x for k in wba.keys] == [x]


@pytest.mark.parametrize(
    ("name", "arrange"),
    [
        ("absent", lambda _o: None),
        ("server_error", lambda o: o.set_wba_status(500)),
        ("forbidden", lambda o: o.set_wba_status(403)),
        ("not_json", lambda o: o.set_wba("this is not json")),
        ("json_but_not_a_directory", lambda o: o.set_wba('{"keys": "not a list"}')),
        # The Web Bot Auth profile's own refusals: a directory served under another
        # media type, one reached through a redirect, and one nobody signed.
        (
            "jwk_set_media_type",
            lambda o: (
                _serve_directory(o),
                o.set_content_type(WBA_DIRECTORY_PATH, "application/jwk-set+json"),
            ),
        ),
        ("redirected", lambda o: o.set_redirect(WBA_DIRECTORY_PATH, o.url + "/elsewhere")),
        (
            "unsigned",
            lambda o: o.set_wba(wba_file_json([wba_jwk(_unregistered_x(), ANCHOR, ANCHOR + HOUR)])),
        ),
    ],
)
def test_every_failure_is_contained_as_none(
    origin: Origin, name: str, arrange: Callable[[Origin], None]
) -> None:
    """Transport, status and decode failures all return None and none raises.

    ``absent`` is the origin's 404. The two statuses cover the fail-closed halt
    fetch_strict makes of any non-200. The next two are the decode arm: a body that
    is not JSON, and a body that is JSON and not a directory. The last three are the
    profile: the wrong media type, a redirect, and a response no listed key signed.
    """
    arrange(origin)
    assert _run(origin) is None, f"{name} should be contained as None"


def test_unreachable_origin_is_contained_as_none(origin: Origin) -> None:
    """A closed port is a transport failure, and it is contained like the rest."""
    origin.close()
    assert _run(origin) is None


def test_default_client_is_guarded(origin: Origin, monkeypatch: pytest.MonkeyPatch) -> None:
    """With no injected client the fetch refuses a loopback target on ADDRESS alone.

    This is the assertion that the SSRF-guarded default was not quietly swapped for a
    plain one: the exchange domain arrives inside an offer, so the party choosing this
    address is not the party running the process.

    Two independent gates can refuse this fetch. The scheme gate rejects plaintext
    http, and the address guard rejects 127.0.0.1. An earlier version of this test
    asked for ``scheme="http"`` and asserted None, which the scheme gate alone
    satisfied — so the address guard, the half this test exists to pin, could have
    been removed with the test still passing. Two things fix that. ALLOW_INSECURE is
    SET, which opens the scheme gate and leaves the address guard as the only thing
    that can refuse. And SKIP_SSRF is cleared rather than inherited, so a developer
    with it exported does not see a pass that means nothing.
    """
    for name in ("SKIP_SSRF", "HTTP_PROXY", "HTTPS_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ALLOW_INSECURE", "true")

    _serve_directory(origin)
    fetch = create_wba_offer_directory_fetch(scheme="http")
    assert asyncio.run(fetch(origin.host)) is None


def test_the_guarded_default_reaches_a_permitted_address(
    origin: Origin, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same wiring with the address guard OFF resolves the directory.

    Without this, ``test_default_client_is_guarded`` could pass because the fetch is
    broken for some unrelated reason rather than because the guard refused. Turning
    the one guard under test off and getting the directory back is what shows the
    refusal above came from the address check and from nothing else.
    """
    x = _serve_directory(origin)
    for name in ("HTTP_PROXY", "HTTPS_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ALLOW_INSECURE", "true")
    monkeypatch.setenv("SKIP_SSRF", "true")

    fetch = create_wba_offer_directory_fetch(scheme="http")
    wba = asyncio.run(fetch(origin.host))

    assert wba is not None
    assert [k.x for k in wba.keys] == [x]


def test_an_injected_port_is_joined_onto_a_bare_domain(origin: Origin) -> None:
    """A domain with no port plus an injected ``port`` reaches the same origin.

    The origin's host already carries its port, so this splits the two apart and
    hands them in separately. Resolving the directory is what proves the join
    happened: the wrong join dials a different address and returns None.
    """
    x = _serve_directory(origin)
    address, port = origin.host.rsplit(":", 1)

    fetch = create_wba_offer_directory_fetch(http=loopback_client(), scheme="http", port=port)
    wba = asyncio.run(fetch(address))

    assert wba is not None
    assert [k.x for k in wba.keys] == [x]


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
    assert asyncio.run(fetch(domain)) is None, f"{name} should be contained as None"


def test_an_injected_client_that_raises_is_contained_as_none() -> None:
    """The contract holds for an injected transport too, not only the default.

    The factory promises None and never raises, and ``prefetch`` batches on that
    promise. An application that hands in a client it has already closed gets a
    ``RuntimeError`` out of httpx, which is neither a transport error nor a value
    error, so the fold at ``fetch_strict`` does not see it. Containing it is the
    factory's own job.
    """
    closed = loopback_client()
    closed.close()

    fetch = create_wba_offer_directory_fetch(http=closed, scheme="http")
    assert asyncio.run(fetch("127.0.0.1:1")) is None


# A response-signature window long before the wall clock, and an instant inside it.
_CREATED = 1_000_000_000
_EXPIRES = _CREATED + 60
_IN_WINDOW = datetime.fromtimestamp(_CREATED + 30, tz=UTC)


def _serve_directory_signed_for_a_window(o: Origin) -> TestKey:
    """Publish one key, valid around ``_IN_WINDOW``, whose response signature is good
    only inside ``[_CREATED, _EXPIRES]``."""
    key = make_key()
    o.set_wba(wba_file_json([wba_jwk(key.x, _IN_WINDOW - HOUR, _IN_WINDOW + HOUR)]))
    o.set_wba_signature_window(_CREATED, _EXPIRES)
    return key


def _keys(wba: Any) -> list[str]:
    return [k.x for k in wba.keys or []]


def test_judges_response_signatures_at_its_clock_on_every_fetch(origin: Origin) -> None:
    """The fetch judges the directory's response signatures at ``now``, read on every
    fetch; the default, the wall clock, is long past the window."""
    key = _serve_directory_signed_for_a_window(origin)
    assert _keys(_run(origin)) == []
    clock = MutableClock(_IN_WINDOW)
    fetch = create_wba_offer_directory_fetch(http=loopback_client(), scheme="http", now=clock)
    assert _keys(asyncio.run(fetch(origin.host))) == [key.x]
    clock.t = datetime.fromtimestamp(_EXPIRES + 1, tz=UTC)
    assert _keys(asyncio.run(fetch(origin.host))) == []


def test_one_clock_serves_the_cache_and_its_fetch(origin: Origin) -> None:
    """The cache that selects keys and the fetch that checks the directory agree when
    they share a clock; a fetch on the wall clock leaves the cache nothing to select."""
    key = _serve_directory_signed_for_a_window(origin)
    clock = MutableClock(_IN_WINDOW)
    shared = CachedOfferKeyResolver(
        fetch=create_wba_offer_directory_fetch(http=loopback_client(), scheme="http", now=clock),
        now=clock,
    )
    assert asyncio.run(shared.prefetch([origin.host])) == {origin.host: key.raw_pub}
    split = CachedOfferKeyResolver(
        fetch=create_wba_offer_directory_fetch(http=loopback_client(), scheme="http"),
        now=clock,
    )
    assert asyncio.run(split.prefetch([origin.host])) == {}


def test_a_clock_that_raises_is_contained_as_none(origin: Origin) -> None:
    """The seam contains every failure as None, the clock's own included."""
    _serve_directory(origin)

    def broken() -> datetime:
        raise RuntimeError("no clock")

    assert _run(origin, now=broken) is None
