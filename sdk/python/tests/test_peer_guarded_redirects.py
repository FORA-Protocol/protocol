"""Both guarded factories, and the well-known key resolver's plain default client, re-check
every redirect hop, driven at a live peer.

The peer (the ``peer`` fixture) is the first hop, on an address the guard passes, reached
through the SDK's normal path: ``guarded_client`` and ``guarded_async_client``, the guard
on, the peer trusted through ``verify=`` alone. Its answer redirects, so each refusal
comes from the next hop, which httpx sends through the same guarded transport as the
first. A redirect into each reserved address of the shared corpus is refused at that
hop's dial, and a redirect to plaintext http is refused by its scheme before any dial.
A redirect whose Location carries credentials or does not parse is refused before
httpx follows it, also by a client whose event hooks were assigned after it was built.
Each time only the redirecting request reaches the peer. Each chain of
the shared redirect-depth corpus is followed or refused, by the token, as the corpus
records, and a refused chain never dials past the cap. A 302 with no Location is the
answer.

The well-known key resolver's default client dials its configured origin with no address
guard, over https alone. The shared scheme corpus is replayed at its request URL. The shared
redirect-scheme corpus is replayed as a live redirect from a peer of the row's ``from``
scheme (a plaintext peer for http) to a second peer named with the row's ``to`` scheme: the
hops it follows reach the second peer, and the hops it refuses, by the token, never connect
to it; a ``from`` that is plaintext is refused at the first URL, and its peer sees nothing.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import httpx
import pytest
from harness.answers import Answer, Request, redirect_countdown
from harness.corpus import (
    ACCEPTED,
    REDIRECT_CAP,
    REDIRECT_CHAINS,
    REDIRECT_SCHEME_ROWS,
    RESERVED_ROWS,
    SCHEME_ROWS,
    cases,
    expected_outcome,
    refusal_outcome,
    row_refusal,
    url_host,
)
from harness.origin import PlainOrigin
from harness.trust_legs import FACTORIES, GETS, TIMEOUT_S, closing

from fora_sdk import refusal_reason
from fora_sdk.resolvers import DirectoryUnavailableError, SsrfError, WellKnownKeyResolver

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.blocked import Blocked
    from harness.peers import Peer
    from harness.trust_legs import Get

# Every reserved row of the shared corpus, by name, as the host of a URL.
_RESERVED = {v["name"]: url_host(v["addr"]) for v in RESERVED_ROWS}
_OUTCOMES = {v["name"]: v["outcome"] for v in RESERVED_ROWS}

#: An empty 200 to every request.
_OK = Answer.bytes()


def _paths(peer: Peer) -> list[str]:
    """The path of each request ``peer`` received, in order."""
    return [request.path for request in peer.requests]


def _to_reserved(request: Request) -> Answer:
    """/to/<row> redirects to the reserved address of that corpus row."""
    name = request.path.removeprefix("/to/")
    return Answer.redirect(f"https://{_RESERVED[name]}/latest/")


@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_a_redirect_into_each_reserved_address_is_refused_at_the_dial(get: Get, peer: Peer) -> None:
    assert _RESERVED, "the address corpus has no reserved row"
    peer.answer(_to_reserved)
    for name in _RESERVED:
        with pytest.raises(SsrfError) as caught:
            get(f"{peer.url}/to/{name}", peer.trust)
        assert refusal_outcome(caught.value) == _OUTCOMES[name], name

    assert _paths(peer) == [f"/to/{name}" for name in _RESERVED]


def _serving(origins: Callable[..., Peer], *, plaintext: bool) -> Peer:
    """A started peer that answers over TLS, or in plaintext when ``plaintext`` is true."""
    return origins(PlainOrigin) if plaintext else origins()


def _redirecting(start: Peer, location: str) -> Peer:
    """``start``, on which /start redirects to ``location``, its ``{host}`` the peer's own,
    and any other path answers 200, so a redirect that is followed succeeds."""
    return start.answer(_OK).route(
        "/start", lambda _request: Answer.redirect(location.format(host=start.host))
    )


@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_a_redirect_to_plaintext_http_is_refused_before_a_dial(get: Get, peer: Peer) -> None:
    # The Location names the peer's own host and port over http, so a dial of it would be
    # a second connection the peer accepts.
    _redirecting(peer, "http://{host}/0")
    with pytest.raises(SsrfError) as caught:
        get(f"{peer.url}/start", peer.trust)
    assert refusal_reason(caught.value) == "scheme_refused"

    assert _paths(peer) == ["/start"]
    assert peer.connections == 1, "the plaintext target was dialled"


@pytest.mark.parametrize(
    ("location", "outcome"),
    [
        ("https://user:secret@{host}/0", "refused:redirect_refused"),
        ("https://[::1/", "refused:malformed_url"),
        ("https:{host}/0", "refused:malformed_url"),
    ],
    ids=["credentials", "unparseable", "hostless"],
)
@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_a_redirect_hop_the_client_does_not_take_is_refused_before_a_dial(
    get: Get, location: str, outcome: str, peer: Peer
) -> None:
    """A Location that carries credentials is refused with redirect_refused, and one that
    does not parse, or names no host httpx can build a request for, with malformed_url;
    none is dialled."""
    _redirecting(peer, location)
    with pytest.raises(httpx.RequestError) as caught:
        get(f"{peer.url}/start", peer.trust)
    assert refusal_outcome(caught.value) == outcome, repr(caught.value)

    assert _paths(peer) == ["/start"]


@pytest.mark.parametrize("name", FACTORIES)
def test_a_client_whose_event_hooks_are_assigned_still_refuses_a_credentialed_hop(
    name: str, peer: Peer
) -> None:
    """A guarded client whose ``event_hooks`` is assigned a mapping with no response hook
    still refuses a Location that carries credentials with redirect_refused, and does not
    dial it."""
    face_name, factory = FACTORIES[name]
    _redirecting(peer, "https://user:secret@{host}/0")
    client = factory(verify=peer.trust, timeout=TIMEOUT_S)
    client.event_hooks = {"response": []}
    with pytest.raises(httpx.RequestError) as caught:
        closing(face_name, client, lambda c: c.get(f"{peer.url}/start"))
    assert refusal_outcome(caught.value) == "refused:redirect_refused", repr(caught.value)

    assert _paths(peer) == ["/start"]


@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_a_credentialed_redirect_is_the_answer_of_a_send_that_does_not_follow(
    get: Get, peer: Peer
) -> None:
    """With redirects off the 3xx is the answer, whatever its Location carries, as in Go
    and TypeScript: the credentials refusal is a rule of following."""
    _redirecting(peer, "https://user:secret@{host}/0")
    resp = get(f"{peer.url}/start", peer.trust, follow_redirects=False)
    assert resp.status_code == 302

    assert _paths(peer) == ["/start"]


@pytest.mark.parametrize("headers", [{}, {"Location": ""}], ids=["absent", "empty"])
@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_a_redirect_with_no_location_is_the_answer(
    get: Get, headers: dict[str, str], peer: Peer
) -> None:
    """A 302 with no Location, or an empty one, names no target, so it is the answer, as in
    Go and TypeScript."""
    peer.answer(Answer.bytes(status=302, headers=headers))

    assert get(f"{peer.url}/start", peer.trust).status_code == 302

    assert _paths(peer) == ["/start"]


# The scheme corpus at the request URL: each row a scheme, and the outcome of a request to
# a URL of it. The redirect hook applies the same allowlist to a redirect target; the
# redirect-scheme corpus below replays it there.
def _read_refusal(want: str) -> str:
    """The token of a well-known key read that ends as ``want`` says: a URL the corpus
    accepts is dialled, and its empty 200 is not a key set (``document_unavailable``); a
    refused one carries the row's token."""
    return "document_unavailable" if want == ACCEPTED else row_refusal({"outcome": want})


@pytest.mark.parametrize(("pointer", "row"), cases("ssrf-scheme", SCHEME_ROWS))
def test_the_well_known_key_resolver_reads_each_scheme_as_the_corpus_records(
    pointer: str, row: dict[str, Any], origins: Callable[..., Peer]
) -> None:
    """The well-known key resolver's default client dials a URL of https and refuses any
    other scheme, plaintext http included, with scheme_refused before a dial, as Go's
    well-known key resolver and the TypeScript reads do. An https URL reaches the peer's
    /0."""
    assert SCHEME_ROWS, "the scheme corpus has no row"
    want = expected_outcome(pointer, row["outcome"])
    peer = origins().answer(_OK)
    authority = peer.host if row["port"] else peer.name
    resolver = WellKnownKeyResolver(f"{row['scheme']}://{authority}/0", verify=peer.trust)
    with pytest.raises(DirectoryUnavailableError) as caught:
        resolver.resolve("any-key")
    # The read always fails: an accepted URL is dialled, and its empty 200 is not a key set,
    # refused as document_unavailable. So a refused row's token is compared with the
    # failure's, and the dial is shown by the peer's paths.
    assert refusal_reason(caught.value) == _read_refusal(want), repr(caught.value)
    if want != ACCEPTED:
        assert peer.connections == 0, "the refused URL was dialled"
    else:
        assert _paths(peer) == ["/0"]


@pytest.mark.parametrize(("pointer", "row"), cases("ssrf-redirect-scheme", REDIRECT_SCHEME_ROWS))
def test_the_plain_client_follows_each_redirect_hop_as_the_corpus_records(
    pointer: str, row: dict[str, Any], origins: Callable[..., Peer]
) -> None:
    """The first peer, over https or in plaintext as the row's ``from`` says, redirects
    /start to /0 on a second peer, named with the row's ``to`` scheme. The second peer
    serves TLS when ``to`` is https and plaintext otherwise, so a target httpx would dial as
    http (ws) reaches it if followed. The well-known key resolver's default client follows
    the hop or refuses it, by the token, as the corpus records: a hop it follows reaches the
    second peer's /0, whose empty 200 is then refused as document_unavailable, and a hop it
    refuses never connects to the second peer. The first peer received /start when it is
    served over https, so the redirect was answered; a plaintext first URL is refused
    before a dial."""
    assert REDIRECT_SCHEME_ROWS, "the redirect-scheme corpus has no row"
    want = expected_outcome(pointer, row["outcome"])
    target = _serving(origins, plaintext=row["to"] != "https").answer(_OK)
    start = _serving(origins, plaintext=row["from"] != "https")
    _redirecting(start, f"{row['to']}://{target.host}/0")
    assert start.url.startswith(f"{row['from']}://"), start.url
    resolver = WellKnownKeyResolver(f"{start.url}/start", verify=start.trust)
    with pytest.raises(DirectoryUnavailableError) as caught:
        resolver.resolve("any-key")

    assert _paths(start) == (["/start"] if row["from"] == "https" else [])
    # A hop that is followed ends in an empty 200 that is not a key set, so a refused row's
    # token is compared with the failure's.
    assert refusal_reason(caught.value) == _read_refusal(want), repr(caught.value)
    if want == ACCEPTED:
        assert _paths(target) == ["/0"]
    else:
        assert target.connections == 0, "the refused target was dialled"


def test_the_key_resolver_dials_a_redirect_off_its_origin_through_the_guard(
    origins: Callable[..., Peer], blocked: Blocked
) -> None:
    """The key resolver dials its configured origin with no address guard, and the host the
    server redirects to is the server's choice, not the operator's: a redirect to a reserved
    address is refused at the dial with ``address_refused``, and nothing connects to it."""
    start = origins().answer(_OK)
    _redirecting(start, f"{blocked.https_url}/0")
    resolver = WellKnownKeyResolver(f"{start.url}/start", verify=start.trust)

    with pytest.raises(DirectoryUnavailableError) as caught:
        resolver.resolve("any-key")

    assert _paths(start) == ["/start"]
    assert refusal_outcome(caught.value) == "refused:address_refused", repr(caught.value)
    assert blocked.connections == 0


def test_the_key_resolver_follows_a_redirect_to_another_port_through_the_guard(
    origins: Callable[..., Peer],
) -> None:
    """A redirect to another port of the same host is no longer the configured origin, so
    it is dialled through the guard too, which a public address passes."""
    target = origins().answer(_OK)
    start = origins().answer(_OK)
    _redirecting(start, f"https://{target.host}/0")
    resolver = WellKnownKeyResolver(f"{start.url}/start", verify=start.trust)

    with pytest.raises(DirectoryUnavailableError) as caught:
        resolver.resolve("any-key")

    assert _paths(target) == ["/0"]
    assert refusal_reason(caught.value) == "document_unavailable", "the empty 200 is not a key set"


@pytest.mark.parametrize("row", REDIRECT_CHAINS, ids=lambda v: v["name"])
@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_each_redirect_chain_of_the_shared_corpus_is_followed_or_refused(
    get: Get, row: dict[str, Any], peer: Peer
) -> None:
    """A chain the corpus accepts is followed to its 200, each hop its own request through
    the guarded transport. A chain it refuses is refused with the row's token, after the
    cap's hops, and the hop past the cap is never dialled. That refusal is httpx's own
    ``TooManyRedirects``, caused by the ``redirect_refused`` refusal."""
    assert REDIRECT_CHAINS, "the redirect corpus has no row"
    refused = row["outcome"] != "accepted"
    peer.answer(redirect_countdown(_OK))
    url = f"{peer.url}/{row['hops']}"
    if refused:
        with pytest.raises(httpx.TooManyRedirects) as caught:
            get(url, peer.trust)
        assert refusal_outcome(caught.value) == row["outcome"]
    else:
        assert get(url, peer.trust).status_code == 200
    sent = REDIRECT_CAP + 1 if refused else row["hops"] + 1
    assert _paths(peer) == [f"/{row['hops'] - n}" for n in range(sent)]
