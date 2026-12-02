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
contains as None, so this replay checks only that nothing was dialled; Go's replay
compares that token.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from conftest import GO_RESOLVERS_TESTDATA, load_json
from corpus_outcome import outcome_of
from resolver_faces import fetch_once
from responders import Recorder

from fora_sdk.resolvers import (
    DirectoryUnavailableError,
    create_wba_offer_directory_fetch,
    wba_directory_url,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

    import httpx


_CORPUS = load_json(GO_RESOLVERS_TESTDATA / "wba-join-vectors.json")

# Each vector carries ``outcome``: the fetcher's decision. An accepted row dials
# https://expected_host; a refused one dials nothing. Which behaviors the
# corpus must cover is the Go oracle's list (``requiredJoinLabels`` in
# ``sdk/go/resolvers/wba_join_corpus_test.go``): all three replays read this one file, so a
# thinner corpus fails Go's suite.


#: The one failure of a fetch the corpus records. The fetch contains it as None, so its
#: token is not visible here; every other refused row is refused when the fetch is built.
_CONTAINED = "refused:malformed_url"


def test_wba_join_corpus_nonempty() -> None:
    assert len(_CORPUS["vectors"]) > 0


@pytest.fixture
def recorder() -> Iterator[tuple[Recorder, httpx.Client]]:
    # An empty body is enough: the fetch's decode arm turns it into None, and this module
    # asserts on the URL rather than on the decoded directory.
    rec = Recorder(b"")
    with rec.sync() as client:
        yield rec, client


@pytest.mark.parametrize(
    "vec",
    _CORPUS["vectors"],
    ids=[v["label"] for v in _CORPUS["vectors"]],
)
def test_the_fetch_dials_the_host_the_go_oracle_dials(
    vec: dict[str, Any], recorder: tuple[Recorder, httpx.Client]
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
    rec, client = recorder
    expected_url = wba_directory_url("https", vec["expected_host"])

    try:
        if vec["port"]:
            with pytest.warns(DeprecationWarning, match="deprecated, removed in 2.0"):
                fetch = create_wba_offer_directory_fetch(http=client, port=vec["port"])
        else:
            fetch = create_wba_offer_directory_fetch(http=client)
    except DirectoryUnavailableError as exc:
        assert outcome_of(exc) == vec["outcome"], f"{vec['label']}: built with {exc!r}"
        assert rec.urls() == [], f"{vec['label']}: a refused fetch dialled {rec.urls()}"
        return
    result = fetch_once(fetch, vec["domain"])

    if vec["outcome"] != "accepted":
        assert vec["outcome"] == _CONTAINED, (
            f"{vec['label']}: the row is {vec['outcome']}, but the fetch was built"
        )
        assert rec.urls() == [], (
            f"{vec['label']}: the row is {vec['outcome']} for domain={vec['domain']!r} "
            f"port={vec['port']!r}, so the fetch must dial nothing, but it dialled {rec.urls()}"
        )
        assert result is None, f"{vec['label']}: a refused fetch must be None, got {result!r}"
        return

    assert rec.urls() == [expected_url], (
        f"{vec['label']}: the fetch dialled {rec.urls()} for domain={vec['domain']!r} "
        f"port={vec['port']!r}, but the Go oracle dials {vec['expected_host']!r}"
    )
