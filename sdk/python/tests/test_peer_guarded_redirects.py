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

from typing import TYPE_CHECKING, Any

import httpx
import peernet
import pytest
from address_corpus import RESERVED_ROWS, url_host
from conftest import GO_RESOLVERS_TESTDATA, load_json
from corpus_outcome import outcome_of
from guarded_gets import GETS

from fora_sdk import refusal_reason
from fora_sdk.resolvers import SsrfError

if TYPE_CHECKING:
    from guarded_gets import Get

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
            assert outcome_of(caught.value) == _OUTCOMES[name], name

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


@pytest.mark.parametrize(
    ("location", "outcome"),
    [
        ("https://user:secret@{host}/0", "refused:redirect_refused"),
        ("https://[::1/", "refused:malformed_url"),
    ],
    ids=["credentials", "unparseable"],
)
@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_a_redirect_hop_the_client_does_not_take_is_refused_before_a_dial(
    get: Get, location: str, outcome: str
) -> None:
    """A Location that carries credentials is refused with redirect_refused, and one that
    does not parse with malformed_url, as in Go and TypeScript; neither is dialled."""
    host: list[str] = []

    def answer(path: str) -> peernet.Answer:
        """/start redirects to ``location``; any other path answers 200."""
        return (302, {"Location": location.format(host=host[0])}) if path == "/start" else (200, {})

    with peernet.serve(peernet.by_path(answer)) as peer:
        host.append(peer.host)
        with pytest.raises((SsrfError, httpx.RemoteProtocolError)) as caught:
            get(f"{peer.url}/start", peer.trust())
        assert outcome_of(caught.value) == outcome, repr(caught.value)

        assert peer.paths() == ["/start"]


@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_a_redirect_with_no_location_is_the_answer(get: Get) -> None:
    """A 302 with no Location names no target, so it is the answer, as in Go and
    TypeScript."""
    with peernet.serve(peernet.by_path(lambda _path: (302, {}))) as peer:
        assert get(f"{peer.url}/start", peer.trust()).status_code == 302

        assert peer.paths() == ["/start"]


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
            assert outcome_of(caught.value) == row["outcome"]
        else:
            assert get(url, peer.trust()).status_code == 200
        sent = _CAP + 1 if refused else row["hops"] + 1
        assert peer.paths() == [f"/{row['hops'] - n}" for n in range(sent)]
