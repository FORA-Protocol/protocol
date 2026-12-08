"""Cross-language directory-read parity (Python side).

The pure URL builder is already pinned by ``wba-url-vectors.json``, which takes the
host as it is. ``sdk/go/resolvers/testdata/wba-join-vectors.json`` pins what the
offer-directory read builds its URL from: the domain an offer names, its own port
included, over https alone. The Go emitter writes each row by driving its
``CachedOfferKeyResolver``, and this module replays it. Each vector is
``{label, domain, expected_host, outcome}``.

Asserted through ``CachedOfferKeyResolver.resolve``: the read really builds its URL from
the shared ``wba_directory_url`` builder rather than from a string of its own. A request
hook of the SDK's guarded client records the URL httpx actually constructed, so the
assertion is on a dialed request rather than on a return value.

Which rows the read dials comes from the corpus's ``outcome`` column. A refused row dials
nothing and carries the row's refusal token. No name of the corpus is a peer, so the guard
refuses every one that is dialled.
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
    refusal_outcome,
)

from fora_sdk.resolvers import CachedOfferKeyResolver, wba_directory_url

if TYPE_CHECKING:
    from collections.abc import Callable

    import httpx
    from harness.peers import Peer


_CORPUS = load_json(GO_RESOLVERS_TESTDATA / "wba-join-vectors.json")

# Each vector carries ``outcome``: the read's decision. An accepted row dials
# https://expected_host; a refused one dials nothing. Which behaviors the corpus must cover
# is the Go oracle's list (``requiredJoinLabels`` in
# ``sdk/go/resolvers/wba_join_corpus_test.go``): all three replays read this one file, so a
# thinner corpus fails Go's suite.


def test_wba_join_corpus_nonempty() -> None:
    assert len(_CORPUS["vectors"]) > 0


@pytest.mark.parametrize(("pointer", "vec"), cases("wba-join", _CORPUS["vectors"]))
def test_the_read_dials_the_host_the_go_oracle_dials(
    pointer: str, vec: dict[str, Any], peer: Peer, own_client: Callable[..., Any]
) -> None:
    """The read meets the row's outcome, and dials the shared builder applied to the host
    Go's read dialled when the row is accepted. A refused row dials NOTHING and carries the
    row's token: the bare literal ``::1`` does not form a URL (``malformed_url``), and a
    reference that names http is refused before a dial (``scheme_refused``)."""
    urls: list[str] = []

    def record(request: httpx.Request) -> None:
        urls.append(str(request.url))

    client = own_client(peer, event_hooks={"request": [record]})
    want = expected_outcome(pointer, vec["outcome"])

    failure: BaseException | None = None
    try:
        CachedOfferKeyResolver(http=client).resolve(vec["domain"])
    except Exception as raised:  # the refusal is classified, not handled
        failure = raised

    if want != ACCEPTED:
        assert urls == [], (
            f"{pointer}: the row is {want} for domain={vec['domain']!r}, "
            f"so the read must dial nothing, but it dialled {urls}"
        )
        assert refusal_outcome(failure) == want, repr(failure)
        return

    expected_url = wba_directory_url("https", vec["expected_host"])
    assert urls == [expected_url], (
        f"{pointer}: the read dialled {urls} for domain={vec['domain']!r}, "
        f"but the Go oracle dials {vec['expected_host']!r}"
    )
