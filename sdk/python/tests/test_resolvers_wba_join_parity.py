"""Cross-language directory-read parity (Python side).

The pure URL builder is already pinned by ``wba-url-vectors.json``, which takes the
host as it is. ``sdk/go/resolvers/testdata/wba-join-vectors.json`` pins what the
offer-directory read builds its URL from: the domain an offer names, its own port
included, over https alone. The Go emitter writes each row by driving its
``CachedOfferKeyResolver``, and this module replays it. Each vector is
``{label, domain, expected_host, outcome}``.

Asserted through ``create_wba_offer_directory_fetch``: the fetch really builds its URL
from the shared ``wba_directory_url`` builder rather than from a string of its own. The
transport records the URL httpx actually constructed, so the assertion is on a dialed
request rather than on a return value.

Which rows the fetch dials comes from the corpus's ``outcome`` column. A row whose domain
does not form a URL is ``refused:malformed_url``, a failure of a fetch, which the fetch
contains as None, so this replay checks only that nothing was dialled (ADR-002 rule
4). A request hook of the SDK's guarded client records the URL httpx actually built. No
name of the corpus is a peer, so the guard refuses every one that is dialled. A row this
port does not meet is held to the outcome its expected-failure entry records.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.corpus import (
    ACCEPTED,
    GO_RESOLVERS_TESTDATA,
    cases,
    expected_outcome,
    load_json,
    own_result_applies,
)
from harness.trust_legs import fetch_once

from fora_sdk.resolvers import create_wba_offer_directory_fetch, wba_directory_url

if TYPE_CHECKING:
    from collections.abc import Callable

    import httpx
    from harness.peers import Peer


_CORPUS = load_json(GO_RESOLVERS_TESTDATA / "wba-join-vectors.json")

# Each vector carries ``outcome``: the fetcher's decision. An accepted row dials
# https://expected_host; a refused one dials nothing. Which behaviors the corpus must cover
# is the Go oracle's list (``requiredJoinLabels`` in
# ``sdk/go/resolvers/wba_join_corpus_test.go``): all three replays read this one file, so a
# thinner corpus fails Go's suite.


#: The one failure of a fetch the corpus records. The fetch contains it as None, so its
#: token is not visible here (ADR-002 rule 4): a row the port refuses is read as this one.
_CONTAINED = "refused:malformed_url"


def test_wba_join_corpus_nonempty() -> None:
    assert len(_CORPUS["vectors"]) > 0


@pytest.mark.parametrize(("pointer", "vec"), cases("wba-join", _CORPUS["vectors"]))
def test_the_fetch_dials_the_host_the_go_oracle_dials(
    pointer: str, vec: dict[str, Any], peer: Peer, own_client: Callable[..., Any]
) -> None:
    """The fetch meets the row's outcome, and dials the shared builder applied to
    the host Go's read dialled when the row is accepted.

    A refused row dials NOTHING. The one failure of a fetch the corpus records, the domain
    that does not form a URL (the bare literal ``::1``), is contained as None, so the
    malformed-URL arm of the failure contract is asserted here rather than assumed. Which
    rows those are comes from the corpus, which the Go oracle emits from its own
    resolver's decisions.
    """
    urls: list[str] = []

    def record(request: httpx.Request) -> None:
        urls.append(str(request.url))

    client = own_client(peer, event_hooks={"request": [record]})
    want = expected_outcome(pointer, vec["outcome"])

    result = fetch_once(create_wba_offer_directory_fetch(http=client), vec["domain"])

    if want != ACCEPTED:
        assert want == _CONTAINED, f"{pointer}: the row is {want}, but the fetch was built"
        assert urls == [], (
            f"{pointer}: the row is {want} for domain={vec['domain']!r}, "
            f"so the fetch must dial nothing, but it dialled {urls}"
        )
        assert result is None, f"{pointer}: a refused fetch must be None, got {result!r}"
        return

    if not own_result_applies(pointer):
        # A row this port does not meet: its entry records that the fetch dials, and the
        # row's expected host is the oracle's, not this port's.
        assert urls, f"{pointer}: the port was expected to dial where the Go oracle refuses"
        return
    expected_url = wba_directory_url("https", vec["expected_host"])
    assert urls == [expected_url], (
        f"{pointer}: the fetch dialled {urls} for domain={vec['domain']!r}, "
        f"but the Go oracle dials {vec['expected_host']!r}"
    )
