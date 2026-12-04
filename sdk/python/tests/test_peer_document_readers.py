"""The document readers at a live peer, through the client each builds when the caller
passes none: the guarded client, which trusts the run's test CA through ``verify=``.
"""

from __future__ import annotations

import pytest
from harness import peernet
from harness.corpus import refusal_outcome

from fora_sdk.resolvers import (
    WBA_DIRECTORY_PATH,
    DirectoryUnavailableError,
    RedirectRefusedError,
    read_wba_directory,
)

pytestmark = pytest.mark.peer


def test_a_key_directory_read_refuses_a_location_httpx_cannot_parse() -> None:
    """A key directory is read with redirects off. A 302 whose Location httpx cannot parse
    is refused before the read sees the status, with malformed_url, and is not a refused
    redirect. Only the read itself reaches the peer."""
    unparseable = peernet.by_path(lambda _path, _peer: (302, {"Location": "https://[::1/"}))
    with peernet.serve(unparseable) as peer:
        with pytest.raises(DirectoryUnavailableError) as caught:
            read_wba_directory(f"{peer.url}{WBA_DIRECTORY_PATH}", verify=peer.trust())

        assert peer.paths() == [WBA_DIRECTORY_PATH]
        assert refusal_outcome(caught.value) == "refused:malformed_url", repr(caught.value)
        assert not isinstance(caught.value, RedirectRefusedError)
