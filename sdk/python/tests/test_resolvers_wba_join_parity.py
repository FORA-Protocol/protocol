"""Cross-language fetcher-level host+port parity (Python side).

The pure URL builder is already pinned by ``wba-url-vectors.json``, which takes the
host as it is. ``sdk/go/resolvers/testdata/wba-join-vectors.json`` pins what the
offer-directory fetch builds its URL from: the domain an offer names, its own port
included, with the deprecated ``port`` argument accepting only https's default. The Go
emitter writes each row by driving its ``NewWBADirectoryFetcher``, and this module
replays it. Each vector is ``{label, domain, port, expected_host, outcome}``.

Asserted through ``create_wba_offer_directory_fetch``: the fetch really builds its URL
from the shared ``wba_directory_url`` builder rather than from a string of its own. The
transport records the URL httpx actually constructed, so the assertion is on a dialed
request rather than on a return value.

Which rows the fetch dials comes from the corpus's ``outcome`` column. A row naming a
port other than https's default is ``refused:port_refused``: the deprecated argument is
refused when the fetch is built, so this replay compares that token. A row whose domain
does not form a URL is ``refused:malformed_url``, a failure of a fetch, which the fetch
contains as None, so this replay checks only that nothing was dialled (ADR-002 rule
4). A request hook of the SDK's guarded client records the URL httpx actually built. No
name of the corpus is a peer, so the guard refuses every one that is dialled.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.corpus import (
    ACCEPTED,
    GO_RESOLVERS_TESTDATA,
    labelled_params,
    load_json,
    refusal_outcome,
)
from harness.trust_legs import fetch_once

from fora_sdk.resolvers import (
    DirectoryUnavailableError,
    create_wba_offer_directory_fetch,
    wba_directory_url,
)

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
#: token is not visible here (ADR-002 rule 4); every other refused row is refused when the
#: fetch is built.
_CONTAINED = "refused:malformed_url"


def test_wba_join_corpus_nonempty() -> None:
    assert len(_CORPUS["vectors"]) > 0


@pytest.mark.parametrize("vec", labelled_params(_CORPUS["vectors"]))
def test_the_fetch_dials_the_host_the_go_oracle_dials(
    vec: dict[str, Any], peer: Peer, own_client: Callable[..., Any]
) -> None:
    """The fetch meets the row's outcome, and dials the shared builder applied to
    the host Go's fetch dialled when the row is accepted.

    A refused row dials NOTHING. A refused deprecated port argument is refused when the
    fetch is built, with the row's token. The one failure of a fetch the corpus records,
    the domain that does not form a URL (the bare literal ``::1``), is contained as None,
    so the malformed-URL arm of the failure contract is asserted here rather than assumed.
    Which rows those are comes from the corpus, which the Go oracle emits from its own
    fetcher's decisions.
    """
    urls: list[str] = []

    def record(request: httpx.Request) -> None:
        urls.append(str(request.url))

    client = own_client(peer, event_hooks={"request": [record]})
    expected_url = wba_directory_url("https", vec["expected_host"])

    try:
        if vec["port"]:
            with pytest.warns(DeprecationWarning, match="deprecated, removed in 2.0"):
                fetch = create_wba_offer_directory_fetch(http=client, port=vec["port"])
        else:
            fetch = create_wba_offer_directory_fetch(http=client)
    except DirectoryUnavailableError as exc:
        assert refusal_outcome(exc) == vec["outcome"], f"{vec['label']}: built with {exc!r}"
        assert urls == [], f"{vec['label']}: a refused fetch dialled {urls}"
        return
    result = fetch_once(fetch, vec["domain"])

    if vec["outcome"] != ACCEPTED:
        assert vec["outcome"] == _CONTAINED, (
            f"{vec['label']}: the row is {vec['outcome']}, but the fetch was built"
        )
        assert urls == [], (
            f"{vec['label']}: the row is {vec['outcome']} for domain={vec['domain']!r} "
            f"port={vec['port']!r}, so the fetch must dial nothing, but it dialled {urls}"
        )
        assert result is None, f"{vec['label']}: a refused fetch must be None, got {result!r}"
        return

    assert urls == [expected_url], (
        f"{vec['label']}: the fetch dialled {urls} for domain={vec['domain']!r} "
        f"port={vec['port']!r}, but the Go oracle dials {vec['expected_host']!r}"
    )
