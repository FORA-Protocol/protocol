"""Both guarded factories re-check every redirect hop, driven at a live peer.

The peer (``peernet.serve``) is the first hop, on an address the guard passes, reached
through the SDK's normal path: ``guarded_client`` and ``guarded_async_client``, the guard
on, the peer trusted through ``verify=`` alone. Its answer redirects, so each refusal
comes from the next hop, which httpx sends through the same guarded transport as the
first. A redirect into each reserved address of the shared corpus is refused at that
hop's dial, and a redirect to plaintext http is refused by its scheme before any dial.
A redirect whose Location carries credentials or does not parse is refused before
httpx follows it. Each time only the redirecting request reaches the peer. Each chain of
the shared redirect-depth corpus is followed or refused, by the token, as the corpus
records, and a refused chain never dials past the cap. A 302 with no Location is the
answer.
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from harness import peernet
from harness.corpus import (
    GO_RESOLVERS_TESTDATA,
    RESERVED_ROWS,
    load_json,
    refusal_outcome,
    url_host,
)
from harness.trust_legs import GETS

from fora_sdk import refusal_reason
from fora_sdk.resolvers import DirectoryUnavailableError, SsrfError, WellKnownKeyResolver

if TYPE_CHECKING:
    from collections.abc import Iterator

    from harness.trust_legs import Get

pytestmark = pytest.mark.peer

# Every reserved row of the shared corpus, by name, as the host of a URL.
_RESERVED = {v["name"]: url_host(v["addr"]) for v in RESERVED_ROWS}
_OUTCOMES = {v["name"]: v["outcome"] for v in RESERVED_ROWS}


def _to_reserved(path: str) -> peernet.Answer:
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


@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_a_redirect_to_plaintext_http_is_refused_before_a_dial(get: Get) -> None:
    # The Location names the peer's own host and port over http, so a dial of it would be
    # a second connection the peer accepts.
    host: list[str] = []
    with peernet.serve(
        peernet.by_path(lambda _path: (302, {"Location": f"http://{host[0]}/0"}))
    ) as peer:
        host.append(peer.host)
        with pytest.raises(SsrfError) as caught:
            get(f"{peer.url}/plain", peer.trust())
        assert refusal_reason(caught.value) == "scheme_refused"

        assert peer.paths() == ["/plain"]
        assert peer.accepted() == 1, "the plaintext target was dialled"


@contextmanager
def _redirecting(location: str) -> Iterator[peernet.Peer]:
    """A peer on which /start redirects to ``location``, its ``{host}`` the peer's own, and
    any other path answers 200, so a redirect that is followed succeeds."""
    host: list[str] = []

    def answer(path: str) -> peernet.Answer:
        if path != "/start":
            return 200, {}
        return 302, {"Location": location.format(host=host[0])}

    with peernet.serve(peernet.by_path(answer)) as peer:
        host.append(peer.host)
        yield peer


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
    does not parse, or names no host httpx can build a request for, with malformed_url, as in
    Go and TypeScript; none is dialled."""
    with _redirecting(location) as peer:
        with pytest.raises(httpx.RequestError) as caught:
            get(f"{peer.url}/start", peer.trust())
        assert refusal_outcome(caught.value) == outcome, repr(caught.value)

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
    with peernet.serve(peernet.by_path(lambda _path: (302, headers))) as peer:
        assert get(f"{peer.url}/start", peer.trust()).status_code == 302

        assert peer.paths() == ["/start"]


#: The shared scheme-allowlist corpus, which the Go oracle emits from SSRFCheckRedirect:
#: each row a scheme a redirect may name, and the outcome of following it.
_SCHEMES = load_json(GO_RESOLVERS_TESTDATA / "ssrf-scheme-vectors.json")["vectors"]


@pytest.mark.parametrize("row", _SCHEMES, ids=[f"ssrf-scheme#{v['name']}" for v in _SCHEMES])
def test_the_well_known_key_resolver_reads_each_scheme_as_the_corpus_records(
    row: dict[str, Any],
) -> None:
    """The well-known key resolver's plain default client dials a URL of http or https and
    refuses any other scheme with scheme_refused before a dial, as Go's SSRFCheckRedirect
    and the TypeScript reads do. An https URL reaches the peer's /0; an http one reaches its
    TLS listener in plaintext and fails there, with no token."""
    assert _SCHEMES, "the scheme corpus has no row"
    with peernet.serve(peernet.by_path(lambda _path: (200, {}))) as peer:
        resolver = WellKnownKeyResolver(f"{row['scheme']}://{peer.host}/0", verify=peer.trust())
        with pytest.raises(DirectoryUnavailableError) as caught:
            resolver.resolve("any-key")
        assert refusal_outcome(caught.value) == row["outcome"], repr(caught.value)
        if row["outcome"] != "accepted":
            assert peer.accepted() == 0, "the refused URL was dialled"
        elif row["scheme"].lower() == "https":
            assert peer.paths() == ["/0"]
        else:
            assert peer.accepted() == 1, "the http URL was not dialled"


@pytest.mark.parametrize("location", ["http://{host}/0", "ws://{host}/0"], ids=["http", "ws"])
def test_the_plain_client_refuses_a_redirect_out_of_https(location: str) -> None:
    """A redirect from https down to plaintext http, or to a scheme other than http(s), is
    refused with scheme_refused before the target is dialled, as in Go and TypeScript."""
    with _redirecting(location) as peer:
        resolver = WellKnownKeyResolver(f"{peer.url}/start", verify=peer.trust())
        with pytest.raises(DirectoryUnavailableError) as caught:
            resolver.resolve("any-key")
        assert refusal_outcome(caught.value) == "refused:scheme_refused", repr(caught.value)
        assert peer.paths() == ["/start"]
        assert peer.accepted() == 1, "the refused target was dialled"


#: The shared redirect-depth corpus, which the Go oracle emits: each row a chain of
#: ``hops`` redirects, and the guarded client's outcome for it.
_CHAINS = load_json(GO_RESOLVERS_TESTDATA / "ssrf-redirect-vectors.json")["vectors"]

#: The longest chain the corpus follows: the redirect cap.
_CAP = max(v["hops"] for v in _CHAINS if v["outcome"] == "accepted")


def _countdown(path: str) -> peernet.Answer:
    """/n redirects to /(n-1), relatively, and /0 answers 200."""
    hops = int(path.removeprefix("/"))
    return (200, {}) if hops <= 0 else (302, {"Location": f"/{hops - 1}"})


@pytest.mark.parametrize("row", _CHAINS, ids=lambda v: v["name"])
@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_each_redirect_chain_of_the_shared_corpus_is_followed_or_refused(
    get: Get, row: dict[str, Any]
) -> None:
    """A chain the corpus accepts is followed to its 200, each hop its own request through
    the guarded transport. A chain it refuses is refused with the row's token, after the
    cap's hops, and the hop past the cap is never dialled. That refusal is httpx's own
    ``TooManyRedirects``, caused by the ``redirect_refused`` refusal."""
    assert _CHAINS, "the redirect corpus has no row"
    refused = row["outcome"] != "accepted"
    with peernet.serve(peernet.by_path(_countdown)) as peer:
        url = f"{peer.url}/{row['hops']}"
        if refused:
            with pytest.raises(httpx.TooManyRedirects) as caught:
                get(url, peer.trust())
            assert refusal_outcome(caught.value) == row["outcome"]
        else:
            assert get(url, peer.trust()).status_code == 200
        sent = _CAP + 1 if refused else row["hops"] + 1
        assert peer.paths() == [f"/{row['hops'] - n}" for n in range(sent)]
