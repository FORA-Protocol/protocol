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
port other than https's default is ``refused:port_refused``, and one whose domain does
not form a URL is ``refused:malformed_url``; for both the fetch dials nothing and
returns None. The fetch answers None for every failure, so the refusal token is not
visible through it, and this replay checks only that nothing was dialled; Go's replay
compares the token. The replays restate no rule of their own.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

import pytest
from conftest import GO_RESOLVERS_TESTDATA, load_json
from recorder import Recorder

from fora_sdk.resolvers import create_wba_offer_directory_fetch, wba_directory_url

if TYPE_CHECKING:
    from collections.abc import Iterator

    import httpx
    from wire.models import WBAFile

    from fora_sdk.resolvers import DirectoryFetch


def _run(fetch: DirectoryFetch, domain: str) -> WBAFile | None:
    """Drive one fetch to completion.

    ``DirectoryFetch`` is declared as returning an ``Awaitable``, which
    ``asyncio.run`` does not accept; awaiting it inside a coroutine is what gives the
    call a type instead of an ignore comment.
    """

    async def go() -> WBAFile | None:
        return await fetch(domain)

    return asyncio.run(go())


_CORPUS = load_json(GO_RESOLVERS_TESTDATA / "wba-join-vectors.json")

# The corpus MUST cover exactly these behaviors (stated here as the contract so a
# thinner corpus fails this suite, not just the corpus-contract gate):
#   - empty-port          : the domain is dialled as it is
#   - default-port        : "443", https's default, is accepted and adds nothing
#   - domain-with-port-default-port : so a domain carrying its own port keeps it
#   - plain-domain        : a port other than 443 is refused
#   - bare-ipv6           : a port other than 443 is refused, for an IPv6 literal too
#   - bracketed-ipv6      : and for a bracketed one
#   - domain-with-port    : and for a domain that carries its own port
#   - empty-port-bare-ipv6: a bare IPv6 literal does not form a URL
# Each vector also carries ``outcome``: the fetcher's decision. An accepted row dials
# https://expected_host; a refused one dials nothing and returns None.
_REQUIRED_LABELS = frozenset(
    {
        "empty-port",
        "default-port",
        "domain-with-port-default-port",
        "plain-domain",
        "bare-ipv6",
        "bracketed-ipv6",
        "domain-with-port",
        "empty-port-bare-ipv6",
    }
)


def test_wba_join_corpus_nonempty() -> None:
    assert len(_CORPUS["vectors"]) > 0


def test_wba_join_corpus_covers_required_behaviors() -> None:
    labels = {v["label"] for v in _CORPUS["vectors"]}
    missing = _REQUIRED_LABELS - labels
    assert not missing, f"corpus is missing required vectors: {sorted(missing)}"


@pytest.fixture
def recorder() -> Iterator[tuple[Recorder, httpx.Client]]:
    # An empty body is enough: the fetch's decode arm turns it into None, and this module
    # asserts on the URL rather than on the decoded directory.
    rec = Recorder()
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

    A refused row dials NOTHING and is contained as None. That covers the
    deprecated port argument (``refused:port_refused``) and the domain that does not
    form a URL (``refused:malformed_url``: the bare literal ``::1``), so the
    malformed-URL arm of the failure contract is asserted here rather than assumed.
    Which rows those are comes from the corpus, which the Go oracle emits from its own
    fetcher's decisions. DirectoryFetch returns None for every failure, so the refusal
    token is not visible here.
    """
    rec, client = recorder
    expected_url = wba_directory_url("https", vec["expected_host"])

    if vec["port"]:
        with pytest.warns(DeprecationWarning, match="deprecated, removed in 2.0"):
            fetch = create_wba_offer_directory_fetch(http=client, port=vec["port"])
    else:
        fetch = create_wba_offer_directory_fetch(http=client)
    result = _run(fetch, vec["domain"])

    if vec["outcome"] != "accepted":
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
