"""Replays manifest-host-vectors.json: which host each face that reads
``/.well-known/fora.json``, or the WBA key directory of a bare host, dials for the host it
is handed, or which refusal it answers with before dialling.

Every such read takes the host as the wire carries one (``is_bare_domain``, a port
allowed), the rule the Go oracle's ``ParseHost`` applies. Each row hands its ``host`` to
its ``face`` (``HOST_FACES``) through a client that records every URL it is asked for and
routes every request to the peer. An accepted row dials exactly
``https://expected_host`` followed by the row's ``path``; a refused row dials nothing and
carries the row's token.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.corpus import (
    ACCEPTED,
    GO_RESOLVERS_TESTDATA,
    call_outcome,
    cases,
    expected_outcome,
    load_json,
)
from harness.trust_legs import HOST_FACES

if TYPE_CHECKING:
    import httpx
    from harness.clients import ClientFactory
    from harness.peers import Peer

_CORPUS = load_json(GO_RESOLVERS_TESTDATA / "manifest-host-vectors.json")


def test_manifest_host_corpus_nonempty() -> None:
    assert len(_CORPUS["vectors"]) > 0


@pytest.mark.parametrize(("pointer", "row"), cases("manifest-host", _CORPUS["vectors"]))
def test_the_read_dials_the_host_the_go_oracle_dials(
    pointer: str, row: dict[str, Any], peer: Peer, own_client: ClientFactory
) -> None:
    urls: list[str] = []

    def record(request: httpx.Request) -> None:
        urls.append(str(request.url))

    client = own_client(peer, anywhere=True, event_hooks={"request": [record]})
    face = HOST_FACES[row["face"]]
    want = expected_outcome(pointer, row["outcome"])

    outcome, _, failure = call_outcome(lambda: face(row["host"], http=client))

    if want != ACCEPTED:
        assert urls == [], f"{pointer}: the row is {want}, so the read must dial nothing"
        assert outcome == want, repr(failure)
        return
    assert urls == [f"https://{row['expected_host']}{row['path']}"], f"{pointer}: {urls}"
