"""The guarded clients carry the SSRF guard's redirect-depth cap (the input->verdict
predicate parity for redirect + host-set lives in test_resolvers_wba_ssrf.py, next to the
address/scheme replays).

The real httpx client is configured to the same redirect cap the shared corpus pins
(max_redirects). The real-dial confirmation, each chain of that corpus followed or
refused through each guarded client, is a peer test, in test_peer_guarded_redirects.py.
The overall wall-clock budget of one read is pinned against a live peer, in
test_peer_fetch_deadline.py.
"""

from __future__ import annotations

import pytest
from harness.faces import Face
from harness.trust_legs import FACTORIES

from fora_sdk.resolvers._ssrf import MAX_REDIRECTS


@pytest.mark.parametrize("name", FACTORIES)
def test_the_guarded_clients_carry_the_shared_redirect_cap(name: str) -> None:
    """Each guarded factory, the sync one and the async one, builds its client to follow
    redirects with the corpus's redirect cap, not httpx's default of 20. This reads the
    built client's settings; the peer test dials a redirect chain through each."""
    face_name, factory = FACTORIES[name]
    face = Face(face_name)
    client = factory()
    try:
        assert client.max_redirects == MAX_REDIRECTS
        assert client.follow_redirects is True
    finally:
        face.close_client(client)
        face.close()
