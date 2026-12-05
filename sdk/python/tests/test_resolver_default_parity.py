"""Replays resolver-default-vectors.json: which transport each resolver face takes when the
caller injects none, and what that default does with each target.

The Go oracle (``sdk/go/resolvers/gen_resolver_default_vectors_test.go``) emits every row by
driving its own face against a real listener, so the outcomes are Go's observed behaviour, not
a table written by hand. Each row carries the scheme it dials, and the corpus carries the
license digest, so this replay keeps no copy of either. It drives the same face through this
SDK's public constructor, against the harness's two targets:

- the ``peer``, on a public address the guard passes, which counts the TCP connections it
  accepts, so a refusal before the dial is observable as zero connections. A row that expects
  a connection (``reached``), or a refusal of the scheme, runs against it;
- the ``blocked`` target, a loopback listener the guard refuses, for a row whose outcome is a
  refusal of the address. The fixture fails the test if a connection arrives.

The rows name their own host when they dial an address the guard refuses
(``10.0.0.5:9``, ``169.254.169.254:9``); no listener is there, and the address check refuses
before any dial. The key resolver's default is the plain client, so its rows are reached.

A row's outcome is ``accepted`` when a connection reached the listener, or
``refused:<token>`` with the token of the face's refusal (``harness.corpus``), so a face
refused for another reason does not pass. The offer-directory fetch contains every failure
as None, so its refused row is replayed as nothing reached and nothing raised (ADR-002
rule 4). Nothing in the SDK is replaced: the transport under test is the face's own
default, except in the control row, which injects ``own_client``, a client a user supplies.

The rule the rows pin is that a resolver's default follows its URL's provenance: a fixed,
operator-chosen address takes the plain client, a host another party named takes the guarded
one. Changing a row obliges a check of the ``License.uri`` SSRF guards in
``proto/fora/v1/fora.proto`` and Licensing Terms (``/protocol/licensing-terms/``), which say
what a consumer must apply before it fetches a URL another party named.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.corpus import (
    ACCEPTED,
    GO_RESOLVERS_TESTDATA,
    expected_outcome,
    load_json,
    outcome_of,
)
from harness.trust_legs import HOST_FACES
from wire.models import License

from fora_sdk import refusal_reason
from fora_sdk.resolvers import (
    WBAKeyResolver,
    WellKnownKeyResolver,
    read_license_document,
    read_revocation_list,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.blocked import Blocked
    from harness.clients import ClientFactory
    from harness.peers import Peer

_LICENSE_DIGEST = load_json(GO_RESOLVERS_TESTDATA / "resolver-default-vectors.json")[
    "license_digest"
]


def _license(base: str) -> None:
    read_license_document(License(uri=f"{base}/license", uri_digest=_LICENSE_DIGEST))


# The faces that read a URL given whole, called on base, which is scheme://host, as a
# caller injecting nothing. The faces that build their URL from a host are the harness's
# HOST_FACES; they read over https and are not given the scheme, which is
# deprecated-option-vectors.json's subject.
_URL_FACES: dict[str, Callable[[str], object]] = {
    "wellknown_key_resolver": lambda base: WellKnownKeyResolver(
        f"{base}/.well-known/fora.json"
    ).resolve("ex.v1"),
    "revocation_list_reader": lambda base: read_revocation_list(f"{base}/revocation"),
    "license_document_reader": _license,
    "wba_key_resolver": lambda base: WBAKeyResolver().resolve("ex.v1", base),
}


def _exercise(row: dict[str, Any], host: str, http: Any) -> None:
    """Run the row's face against ``scheme://host`` as a caller would: with its own default
    client, or with ``http`` injected. Only a host face has a control row."""
    face = row["face"]
    if face in HOST_FACES:
        HOST_FACES[face](host, **({} if http is None else {"http": http}))
    elif http is None:
        _URL_FACES[face](f"{row['scheme']}://{host}")
    else:
        raise AssertionError(f"{face} takes no injected client in this replay")


#: The face that contains every failure as None, so its refusal cannot be read here
#: (ADR-002 rule 4).
_CONTAINS_FAILURES = "offer_directory_fetch"


def _refusal(exc: BaseException | None) -> str:
    """The outcome of a row that reached no listener: ``refused:<token>`` with the token of
    the face's refusal, or, when there is none, a description that matches no outcome."""
    reason = refusal_reason(exc)
    if not reason:
        return f"not reached, refused with no token: {exc!r}"
    return outcome_of(False, reason)


def _dials_blocked(row: dict[str, Any]) -> bool:
    """Whether the row's target is this run's loopback address: a default that refuses the
    address is sent to the ``blocked`` target, which must see no connection."""
    return bool(
        row["transport"] == "default"
        and row["host"] == ""
        and row["target"] == "loopback_https"
        and row["outcome"] != ACCEPTED
    )


@pytest.mark.corpus("resolver-default")
def test_a_resolver_default_matches_the_oracle_or_its_recorded_failure(
    pointer: str, row: dict[str, Any], peer: Peer, blocked: Blocked, own_client: ClientFactory
) -> None:
    target = blocked if _dials_blocked(row) else peer
    host = row["host"] or target.host
    http = own_client(peer, guarded=False) if row["transport"] == "plain" else None
    exc: BaseException | None = None
    try:
        _exercise(row, host, http)
    except Exception as raised:  # the refusal is classified, not handled
        exc = raised
    connections = 0 if row["host"] else target.connections
    want = expected_outcome(pointer, row["outcome"])
    if row["face"] == _CONTAINS_FAILURES and want != ACCEPTED:
        # The fetch answers None for every failure: with no connection made and nothing
        # raised, that is all its seam reports.
        assert connections == 0, f"{pointer}: a refused fetch reached the listener"
        assert exc is None, f"{pointer}: the fetch raised {exc!r}"
        return
    got = ACCEPTED if connections > 0 else _refusal(exc)

    assert got == want, (
        f"{pointer}: this SDK's default transport gave {got!r}, expected {want!r} (the Go "
        f"oracle {row['outcome']!r}). If the change is intended, change the oracle and check "
        "it against the License.uri SSRF guards in proto/fora/v1/fora.proto."
    )
