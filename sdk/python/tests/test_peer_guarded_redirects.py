"""Both guarded factories, and the well-known key resolver's plain default client, re-check
every redirect hop, driven at a live peer.

The peer (``peernet.serve``) is the first hop, on an address the guard passes, reached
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

The plain client the well-known key resolver builds by default dials http and https. The
shared scheme corpus is replayed at its request URL. The shared redirect-scheme corpus is
replayed as a live redirect from a peer of the row's ``from`` scheme (a plaintext peer for
http) to a second peer named with the row's ``to`` scheme: the hops it follows reach the
second peer, and the hops it refuses, by the token, never connect to it.
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from harness import peernet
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
    url_host,
)
from harness.trust_legs import FACTORIES, GETS, TIMEOUT_S

from fora_sdk import refusal_reason
from fora_sdk.resolvers import DirectoryUnavailableError, SsrfError, WellKnownKeyResolver

if TYPE_CHECKING:
    from collections.abc import Iterator

    from harness.trust_legs import Get

pytestmark = pytest.mark.peer

# Every reserved row of the shared corpus, by name, as the host of a URL.
_RESERVED = {v["name"]: url_host(v["addr"]) for v in RESERVED_ROWS}
_OUTCOMES = {v["name"]: v["outcome"] for v in RESERVED_ROWS}

#: An empty 200 to every request.
_OK = peernet.by_path(lambda _path, _peer: (200, {}))


def _to_reserved(path: str, _peer: peernet.Peer) -> peernet.Answer:
    """/to/<row> redirects to the reserved address of that corpus row."""
    return 302, {"Location": f"https://{_RESERVED[path.removeprefix('/to/')]}/latest/"}


@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_a_redirect_into_each_reserved_address_is_refused_at_the_dial(get: Get) -> None:
    assert _RESERVED, "the address corpus has no reserved row"
    with peernet.serve(peernet.by_path(_to_reserved)) as peer:
        for name in _RESERVED:
            with pytest.raises(SsrfError) as caught:
                get(f"{peer.url}/to/{name}", peer.trust())
            assert refusal_outcome(caught.value) == _OUTCOMES[name], name

        assert peer.paths() == [f"/to/{name}" for name in _RESERVED]


@contextmanager
def _redirecting(location: str, *, plaintext: bool = False) -> Iterator[peernet.Peer]:
    """A peer, over TLS unless ``plaintext`` is True, on which /start redirects to ``location``,
    its ``{host}`` the peer's own, and any other path answers 200, so a redirect that is
    followed succeeds."""

    def answer(path: str, peer: peernet.Peer) -> peernet.Answer:
        if path != "/start":
            return 200, {}
        return 302, {"Location": location.format(host=peer.host)}

    with peernet.serve(peernet.by_path(answer), plaintext=plaintext) as peer:
        yield peer


@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_a_redirect_to_plaintext_http_is_refused_before_a_dial(get: Get) -> None:
    # The Location names the peer's own host and port over http, so a dial of it would be
    # a second connection the peer accepts.
    with _redirecting("http://{host}/0") as peer:
        with pytest.raises(SsrfError) as caught:
            get(f"{peer.url}/start", peer.trust())
        assert refusal_reason(caught.value) == "scheme_refused"

        assert peer.paths() == ["/start"]
        assert peer.connections() == 1, "the plaintext target was dialled"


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
    get: Get, location: str, outcome: str
) -> None:
    """A Location that carries credentials is refused with redirect_refused, and one that
    does not parse, or names no host httpx can build a request for, with malformed_url;
    none is dialled."""
    with _redirecting(location) as peer:
        with pytest.raises(httpx.RequestError) as caught:
            get(f"{peer.url}/start", peer.trust())
        assert refusal_outcome(caught.value) == outcome, repr(caught.value)

        assert peer.paths() == ["/start"]


@pytest.mark.parametrize("name", FACTORIES)
def test_a_client_whose_event_hooks_are_assigned_still_refuses_a_credentialed_hop(
    name: str,
) -> None:
    """A guarded client whose ``event_hooks`` is assigned a mapping with no response hook
    still refuses a Location that carries credentials with redirect_refused, and does not
    dial it."""
    face, factory = FACTORIES[name]
    with _redirecting("https://user:secret@{host}/0") as peer:
        client = factory(verify=peer.trust(), timeout=TIMEOUT_S)
        client.event_hooks = {"response": []}
        with pytest.raises(httpx.RequestError) as caught:
            face.closing(client, lambda c: c.get(f"{peer.url}/start"))
        assert refusal_outcome(caught.value) == "refused:redirect_refused", repr(caught.value)

        assert peer.paths() == ["/start"]


@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_a_credentialed_redirect_is_the_answer_of_a_send_that_does_not_follow(get: Get) -> None:
    """With redirects off the 3xx is the answer, whatever its Location carries, as in Go
    and TypeScript: the credentials refusal is a rule of following."""
    with _redirecting("https://user:secret@{host}/0") as peer:
        resp = get(f"{peer.url}/start", peer.trust(), follow_redirects=False)
        assert resp.status_code == 302

        assert peer.paths() == ["/start"]


@pytest.mark.parametrize("headers", [{}, {"Location": ""}], ids=["absent", "empty"])
@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_a_redirect_with_no_location_is_the_answer(get: Get, headers: dict[str, str]) -> None:
    """A 302 with no Location, or an empty one, names no target, so it is the answer, as in
    Go and TypeScript."""
    with peernet.serve(peernet.by_path(lambda _path, _peer: (302, headers))) as peer:
        assert get(f"{peer.url}/start", peer.trust()).status_code == 302

        assert peer.paths() == ["/start"]


# The scheme corpus at the request URL: each row a scheme, and the outcome of a request to
# a URL of it. The redirect hook applies the same allowlist to a redirect target; the
# redirect-scheme corpus below replays it there.
@pytest.mark.parametrize(("pointer", "row"), cases("ssrf-scheme", SCHEME_ROWS))
def test_the_well_known_key_resolver_reads_each_scheme_as_the_corpus_records(
    pointer: str, row: dict[str, Any]
) -> None:
    """The well-known key resolver's plain default client dials a URL of http or https and
    refuses any other scheme with scheme_refused before a dial, as Go's well-known key
    resolver and the TypeScript reads do. An https URL reaches the peer's /0; an http one
    reaches its TLS listener in plaintext and fails there, with no token."""
    assert SCHEME_ROWS, "the scheme corpus has no row"
    want = expected_outcome(pointer, row["outcome"])
    with peernet.serve(_OK) as peer:
        authority = peer.host if row["port"] else peer.name
        resolver = WellKnownKeyResolver(f"{row['scheme']}://{authority}/0", verify=peer.trust())
        with pytest.raises(DirectoryUnavailableError) as caught:
            resolver.resolve("any-key")
        assert refusal_outcome(caught.value) == want, repr(caught.value)
        if want != ACCEPTED:
            assert peer.connections() == 0, "the refused URL was dialled"
        elif row["scheme"].lower() == "https":
            assert peer.paths() == ["/0"]
        else:
            assert peer.connections() == 1, "the http URL was not dialled"


@pytest.mark.parametrize(("pointer", "row"), cases("ssrf-redirect-scheme", REDIRECT_SCHEME_ROWS))
def test_the_plain_client_follows_each_redirect_hop_as_the_corpus_records(
    pointer: str, row: dict[str, Any]
) -> None:
    """The first peer, over https or in plaintext as the row's ``from`` says, redirects
    /start to /0 on a second peer, named with the row's ``to`` scheme. The second peer
    serves TLS when ``to`` is https and plaintext otherwise, so a target httpx would dial as
    http (ws) reaches it if followed. The well-known key resolver's plain default client
    follows the hop or refuses it, by the token, as the corpus records: a hop it follows
    reaches the second peer's /0, whose empty 200 then fails to decode with no token, and a
    hop it refuses never connects to the second peer. The first peer received /start
    either way, so the redirect was answered."""
    assert REDIRECT_SCHEME_ROWS, "the redirect-scheme corpus has no row"
    want = expected_outcome(pointer, row["outcome"])
    with peernet.serve(_OK, plaintext=row["to"] != "https") as target:
        location = f"{row['to']}://{target.host}/0"
        with _redirecting(location, plaintext=row["from"] != "https") as start:
            assert start.url.startswith(f"{row['from']}://"), start.url
            resolver = WellKnownKeyResolver(f"{start.url}/start", verify=start.trust())
            with pytest.raises(DirectoryUnavailableError) as caught:
                resolver.resolve("any-key")

            assert start.paths() == ["/start"]
            assert refusal_outcome(caught.value) == want, repr(caught.value)
            if want == ACCEPTED:
                assert target.paths() == ["/0"]
            else:
                assert target.connections() == 0, "the refused target was dialled"


def _countdown(path: str, _peer: peernet.Peer) -> peernet.Answer:
    """/n redirects to /(n-1), relatively, and /0 answers 200."""
    hops = int(path.removeprefix("/"))
    return (200, {}) if hops <= 0 else (302, {"Location": f"/{hops - 1}"})


@pytest.mark.parametrize("row", REDIRECT_CHAINS, ids=lambda v: v["name"])
@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_each_redirect_chain_of_the_shared_corpus_is_followed_or_refused(
    get: Get, row: dict[str, Any]
) -> None:
    """A chain the corpus accepts is followed to its 200, each hop its own request through
    the guarded transport. A chain it refuses is refused with the row's token, after the
    cap's hops, and the hop past the cap is never dialled. That refusal is httpx's own
    ``TooManyRedirects``, caused by the ``redirect_refused`` refusal."""
    assert REDIRECT_CHAINS, "the redirect corpus has no row"
    refused = row["outcome"] != "accepted"
    with peernet.serve(peernet.by_path(_countdown)) as peer:
        url = f"{peer.url}/{row['hops']}"
        if refused:
            with pytest.raises(httpx.TooManyRedirects) as caught:
                get(url, peer.trust())
            assert refusal_outcome(caught.value) == row["outcome"]
        else:
            assert get(url, peer.trust()).status_code == 200
        sent = REDIRECT_CAP + 1 if refused else row["hops"] + 1
        assert peer.paths() == [f"/{row['hops'] - n}" for n in range(sent)]
