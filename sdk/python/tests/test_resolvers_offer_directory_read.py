"""How :class:`CachedOfferKeyResolver` reads an exchange's key directory and revocation list,
at parity with the Go oracle's ``CachedOfferKeyResolver``.

Two properties pull in opposite directions, which is why they are tested together.
``resolve`` reads a reachable directory into the exchange's key, and refuses every failure
with a typed error: a directory that cannot be read is a
:class:`~fora_sdk.resolvers.DirectoryUnavailableError`, and a revocation list the directory
names on its own host that was never read a
:class:`~fora_sdk.resolvers.RevocationUnevaluatedError`, each carrying the refusal token the
corpora record. ``prefetch`` contains every one of them as an absent exchange.

"Every failure" is meant literally, and the domain is the reason. It arrives off an
UNVERIFIED offer, so a hostile or relayed offer chooses it, and ``Offer.exchange`` puts no
per-label length limit on it and allows any ``xn--`` spelling. Two such domains used to
escape as raw codec errors, and ``prefetch`` gathers these reads, so one of them emptied the
map for every other exchange in the batch.

Driven against the ``origin`` fixture, a real TLS peer on the peer network, through the
SDK's guarded client, never a mocked HTTP callable: the face under test is IO-bound and the
doctrine is that its transport is the thing most likely to be wrong. There is no way to hand
the resolver a directory or a revocation answer, so there is no test of one.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.clocks import ANCHOR, HOUR
from harness.faces import run_async
from harness.origin import active_jwk, revocations, wba_directory, wba_jwk

from fora_sdk import refusal_reason
from fora_sdk.resolvers import (
    WBA_DIRECTORY_MEDIA_TYPE,
    WBA_DIRECTORY_PATH,
    CachedOfferKeyResolver,
    DirectoryUnavailableError,
    RevocationUnevaluatedError,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.blocked import Blocked
    from harness.clocks import Clock
    from harness.keys import KeyPair, Keys
    from harness.origin import Origin
    from harness.peers import Peer


def _serve_directory(o: Origin, keys: Keys, **options: Any) -> KeyPair:
    """Publish one window-active key and return it."""
    key = keys("offer-directory-read")
    o.directory(wba_directory([active_jwk(key.x)]), **options)
    return key


def _resolver(o: Origin, own_client: Callable[..., Any], clock: Clock) -> CachedOfferKeyResolver:
    """A resolver that reads through the SDK's guarded client, trusting the peer's CA."""
    return CachedOfferKeyResolver(http=own_client(o), now=clock.now)


def test_resolves_a_served_directory(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    key = _serve_directory(origin, keys)
    assert _resolver(origin, own_client, clock).resolve(origin.host) == key.public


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
def test_a_directory_that_cannot_be_read_is_refused_and_absent_from_a_prefetch(
    origin: Origin,
    own_client: Callable[..., Any],
    keys: Keys,
    clock: Clock,
    name: str,
    arrange: Callable[[Origin, Keys], None],
) -> None:
    """Transport, status and decode failures raise ``DirectoryUnavailableError`` and leave
    the exchange absent from a prefetch.

    ``absent`` is the origin's 404. The two statuses cover the fail-closed halt
    fetch_strict makes of any non-200. The next two are the decode arm: a body that is not
    JSON, and a body that is JSON and not a directory. The last three are the profile: the
    wrong media type, a redirect, and a response no listed key signed.
    """
    arrange(origin, keys)
    resolver = _resolver(origin, own_client, clock)
    with pytest.raises(DirectoryUnavailableError):
        resolver.resolve(origin.host)
    assert run_async(resolver.prefetch([origin.host])) == {}, f"{name} should be absent"


def test_an_unreachable_origin_is_refused(origin: Origin, own_client: Callable[..., Any]) -> None:
    """A closed port is a transport failure, and it is refused like the rest."""
    resolver = CachedOfferKeyResolver(http=own_client(origin))
    origin.close()
    with pytest.raises(DirectoryUnavailableError):
        resolver.resolve(origin.host)


def test_the_default_client_is_guarded(blocked: Blocked) -> None:
    """With no injected client the read refuses a loopback target before it dials.

    This is the assertion that the SSRF-guarded default was not quietly swapped for a plain
    one: the exchange domain arrives inside an offer, so the party choosing this address is
    not the party running the process.

    The directory URL is https, so the scheme check cannot be what refuses it, and the
    address guard is the only thing that can; ``blocked`` fails the test if the guard let a
    connection through. The client takes no proxy from the environment, so a developer's
    proxy cannot be what it dials instead.
    """
    with pytest.raises(DirectoryUnavailableError) as caught:
        CachedOfferKeyResolver().resolve(blocked.host)
    assert refusal_reason(caught.value) == "address_refused"


def test_the_guarded_default_reaches_a_permitted_address(
    origin: Origin, keys: Keys, clock: Clock
) -> None:
    """The same wiring, with the trust of the peer's CA, resolves the directory.

    Without this, ``test_the_default_client_is_guarded`` could pass because the read is
    broken for some unrelated reason rather than because the guard refused. The same
    default client, pointed at an address the guard permits, getting the key back is what
    shows the refusal above came from the address check and from nothing else.
    """
    key = _serve_directory(origin, keys)

    resolver = CachedOfferKeyResolver(verify=origin.trust, now=clock.now)

    assert resolver.resolve(origin.host) == key.public


@pytest.mark.parametrize(
    ("domain", "token"),
    [
        ("a" * 64 + ".example", "address_refused"),
        ("xn--zz.example", "malformed_url"),
    ],
    ids=["over_long_label", "malformed_a_label"],
)
def test_a_wire_valid_domain_httpx_cannot_encode_is_refused(domain: str, token: str) -> None:
    """A domain the proto accepts but the IDNA codec refuses is refused with its token.

    Both of these satisfy the ``Offer.exchange`` pattern in proto/fora/v1/fora.proto: the
    pattern bounds the whole value at 260 characters and constrains the character set, but
    it sets no per-label limit and it cannot tell a valid ``xn--`` A-label from an invalid
    one. So both can arrive inside an offer that a Broker relayed and nothing has verified
    yet.

    They fail in different places, and that is why both are here. The malformed A-label
    fails in ``URL.host`` while the request is still being built, so it does not form a
    request: ``malformed_url``. The over-long label builds, and fails inside
    ``socket.getaddrinfo``, which IDNA-encodes the name before resolving, so the guard
    refuses it as a name it cannot resolve: ``address_refused``.

    No origin and no injected client: these never reach a transport, so the guarded default
    is the honest thing to run them against.
    """
    resolver = CachedOfferKeyResolver()
    with pytest.raises(DirectoryUnavailableError) as caught:
        resolver.resolve(domain)
    assert refusal_reason(caught.value) == token
    assert run_async(resolver.prefetch([domain])) == {}


@pytest.mark.parametrize(
    ("domain", "token"),
    [
        ("http://exchange.example", "scheme_refused"),
        ("ftp://exchange.example", "scheme_refused"),
        ("::1", "malformed_url"),
    ],
)
def test_a_reference_that_is_not_a_host_or_an_https_origin_is_refused_undialled(
    domain: str, token: str, peer: Peer, own_client: Callable[..., Any]
) -> None:
    resolver = CachedOfferKeyResolver(http=own_client(peer))
    with pytest.raises(DirectoryUnavailableError) as caught:
        resolver.resolve(domain)
    assert refusal_reason(caught.value) == token
    assert peer.requests == []


def test_a_client_that_raises_leaves_the_exchange_absent_from_a_prefetch(
    peer: Peer, own_client: Callable[..., Any]
) -> None:
    """The contract holds for an injected client that fails in a way no read maps: an
    application that hands in a client it has already closed gets a ``RuntimeError`` out of
    httpx, which is neither a transport error nor a value error. ``resolve`` raises it, for
    the Verifier to turn into a rejection reason, and ``prefetch``, which batches, contains
    it."""
    closed = own_client(peer)
    closed.close()
    resolver = CachedOfferKeyResolver(http=closed)

    with pytest.raises(RuntimeError):
        resolver.resolve("127.0.0.1:1")
    assert run_async(resolver.prefetch(["127.0.0.1:1"])) == {}


# A response-signature window long before the wall clock, and an instant inside it.
_CREATED = 1_000_000_000
_EXPIRES = _CREATED + 60
_IN_WINDOW = datetime.fromtimestamp(_CREATED + 30, tz=UTC)


def test_judges_response_signatures_at_its_clock(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    """The read judges the directory's response signatures at ``now``, the clock the cache
    selects keys with: a key is handed out inside the window the response was signed for,
    and not before or after it."""
    key = keys("offer-directory-window")
    origin.directory(
        wba_directory([wba_jwk(key.x, _IN_WINDOW - HOUR, _IN_WINDOW + HOUR)]),
        window=(_CREATED, _EXPIRES),
    )
    # The wall clock is long past the window, and the clock starts before it.
    assert CachedOfferKeyResolver(http=own_client(origin)).resolve(origin.host) is None
    clock.set(_IN_WINDOW)
    resolver = _resolver(origin, own_client, clock)
    assert resolver.resolve(origin.host) == key.public
    clock.set(datetime.fromtimestamp(_EXPIRES + 1, tz=UTC))
    assert (
        CachedOfferKeyResolver(http=own_client(origin), now=clock.now).resolve(origin.host) is None
    )


def test_a_clock_that_raises_leaves_the_exchange_absent_from_a_prefetch(
    origin: Origin, own_client: Callable[..., Any], keys: Keys
) -> None:
    """The batch contains every failure, the clock's own included."""
    _serve_directory(origin, keys)

    def broken() -> datetime:
        raise RuntimeError("no clock")

    resolver = CachedOfferKeyResolver(http=own_client(origin), now=broken)
    with pytest.raises(RuntimeError):
        resolver.resolve(origin.host)
    assert run_async(resolver.prefetch([origin.host])) == {}


@pytest.mark.parametrize("list_served", [True, False], ids=["served", "unreadable"])
def test_a_revocation_list_on_the_directorys_own_host_is_read_or_the_key_is_refused(
    list_served: bool,
    origin: Origin,
    own_client: Callable[..., Any],
    keys: Keys,
    clock: Clock,
) -> None:
    """An anchored ``revocation_url`` is a channel: its list read, the key is handed out;
    unread, the resolver fails closed with ``revocation_unevaluated`` and a prefetch
    leaves the exchange absent."""
    key = keys("offer-directory-revocation")
    origin.directory(wba_directory([active_jwk(key.x)], revocation_url=origin.revocation_url()))
    if list_served:
        origin.revocations(revocations(ANCHOR, []))
    resolver = _resolver(origin, own_client, clock)

    if list_served:
        assert resolver.resolve(origin.host) == key.public
        return
    with pytest.raises(RevocationUnevaluatedError) as caught:
        resolver.resolve(origin.host)
    assert refusal_reason(caught.value) == "revocation_unevaluated"
    assert run_async(resolver.prefetch([origin.host])) == {}


def test_a_revocation_url_on_another_host_names_no_channel(
    origin: Origin,
    origins: Callable[..., Origin],
    own_client: Callable[..., Any],
    keys: Keys,
    clock: Clock,
) -> None:
    """A list named anywhere else revokes nothing, so it is neither waited for nor polled."""
    elsewhere = origins()
    key = keys("offer-directory-unanchored")
    origin.directory(wba_directory([active_jwk(key.x)], revocation_url=elsewhere.revocation_url()))

    assert _resolver(origin, own_client, clock).resolve(origin.host) == key.public
    assert elsewhere.requests == [], "the list on another host was polled"
