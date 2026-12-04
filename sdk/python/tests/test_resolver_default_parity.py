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

A row whose ``allow_insecure`` column is set asks the oracle for the ``ALLOW_INSECURE`` switch
on a face with a guarded default, so that its plain-http target reaches the address check. No
test may depend on that switch (AGENTS.md, "SDK code"), so such a row runs without it, and
this port's expected-failure file records the outcome it gives: the guard refuses the scheme
before the address (``refused_scheme``). The replay asserts that outcome, so the entry fails
when the row starts passing and when the face fails differently. The row's own host is dialled
when it names one (``10.0.0.5:9``, ``169.254.169.254:9``); no listener is there, and the
scheme is refused before any dial. The one face with a plain default, the key resolver, reads
no switch and meets all its rows.

A refusal is classified by the oracle's own rule (``classifyRefusal``), so a face refused for
another reason does not pass. Nothing in the SDK is replaced: the transport under test is the
face's own default, except in the control row, which injects ``own_client``, a client a user
supplies.

The rule the rows pin is that a resolver's default follows its URL's provenance: a fixed,
operator-chosen address takes the plain client, a host another party named takes the guarded
one. Changing a row obliges a check of the ``License.uri`` SSRF guards in
``proto/fora/v1/fora.proto`` and Licensing Terms (``/protocol/licensing-terms/``), which say
what a consumer must apply before it fetches a URL another party named.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.corpus import GO_RESOLVERS_TESTDATA, expected_outcome, load_json, own_result_applies
from harness.faces import run_async
from wire.models import License

from fora_sdk.resolvers import (
    WBAKeyResolver,
    WellKnownEndpointResolver,
    WellKnownKeyResolver,
    WellKnownRequirementsReader,
    create_wba_offer_directory_fetch,
    read_license_document,
    read_manifest,
    read_revocation_list,
    read_wba_directory,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.blocked import Blocked
    from harness.clients import ClientFactory
    from harness.peers import Peer

_LICENSE_DIGEST = load_json(GO_RESOLVERS_TESTDATA / "resolver-default-vectors.json")[
    "license_digest"
]

#: The face whose default transport is the plain one: a fixed, operator-chosen URL, so no
#: guard, and no switch read.
_PLAIN_FACES = frozenset({"wellknown_key_resolver"})


def _offer_directory(scheme: str, host: str, http: Any = None) -> None:
    fetch = create_wba_offer_directory_fetch(scheme=scheme, http=http)

    async def read() -> None:
        await fetch(host)

    run_async(read())


def _license(base: str) -> None:
    read_license_document(License(uri=f"{base}/license", uri_digest=_LICENSE_DIGEST))


#: Each face's DEFAULT construction, as a caller injecting nothing: (scheme, host, base),
#: where base is scheme://host.
_FACES: dict[str, Callable[[str, str, str], object]] = {
    "wellknown_key_resolver": lambda _s, _h, base: WellKnownKeyResolver(
        f"{base}/.well-known/fora.json"
    ).resolve("ex.v1"),
    "wellknown_endpoint_resolver": lambda s, h, _b: WellKnownEndpointResolver(
        scheme=s
    ).resolve_endpoint(h),
    "registration_requirements_reader": lambda s, h, _b: WellKnownRequirementsReader(
        scheme=s
    ).resolve_registration_requirements(h),
    "manifest_reader": lambda s, h, _b: read_manifest(h, scheme=s),
    "wba_directory_reader": lambda s, h, _b: read_wba_directory(h, scheme=s),
    "revocation_list_reader": lambda _s, _h, base: read_revocation_list(f"{base}/revocation"),
    "license_document_reader": lambda _s, _h, base: _license(base),
    "wba_key_resolver": lambda _s, _h, base: WBAKeyResolver().resolve("ex.v1", base),
    "offer_directory_fetch": lambda s, h, _b: _offer_directory(s, h),
}


def _exercise(row: dict[str, Any], host: str, http: Any) -> None:
    """Run the row's face against ``scheme://host`` as a caller would: with its own default
    client, or with ``http`` injected. Only the offer-directory fetch has a control row."""
    face, scheme = row["face"], row["scheme"]
    if http is None:
        _FACES[face](scheme, host, f"{scheme}://{host}")
    elif face == "offer_directory_fetch":
        _offer_directory(scheme, host, http)
    else:
        raise AssertionError(f"{face} takes no injected client in this replay")


def _classify(exc: BaseException | None) -> str:
    """Which check refused, by the Go oracle's ``classifyRefusal`` rule applied to the
    exception's message and the messages of its ``__cause__`` chain, as Go applies it to a
    wrapped error. Python words the scheme refusal "non-https scheme" where Go says
    "disallowed scheme", and both Python refusals say "refusing to dial", so the scheme phrase
    is checked first."""
    if exc is None:
        return "no error"
    messages: list[str] = []
    cur: BaseException | None = exc
    while cur is not None:
        messages.append(str(cur))
        cur = cur.__cause__
    text = ": ".join(messages)
    if "non-https scheme" in text and "SSRF guard" in text:
        return "refused_scheme"
    if "refusing to dial" in text and "SSRF guard" in text:
        return "refused_address"
    return f"other: {text}"


def _outcome_at(connections: int, exc: BaseException | None) -> str:
    """The outcome of a row against a target that counts connections: ``reached`` when one
    arrived, else the refusal. A face that contains its failures returns "no directory", and
    with no connection made that is all its seam reports: ``not_reached``."""
    if connections > 0:
        return "reached"
    return "not_reached" if exc is None else _classify(exc)


def _needs_the_switch(row: dict[str, Any]) -> bool:
    """Whether the oracle ran the row under the ``ALLOW_INSECURE`` switch: its column is set
    on a face whose default is guarded."""
    return bool(row["allow_insecure"]) and str(row["face"]) not in _PLAIN_FACES


def _dials_blocked(row: dict[str, Any]) -> bool:
    """Whether the row's target is this run's loopback address: a guarded default is sent
    to the ``blocked`` target, which it must refuse before a connection."""
    return bool(
        row["face"] not in _PLAIN_FACES
        and row["transport"] == "default"
        and row["host"] == ""
        and row["target"] in ("loopback", "loopback_https")
    )


@pytest.mark.corpus("resolver-default")
def test_a_resolver_default_matches_the_oracle_or_its_recorded_failure(
    pointer: str, row: dict[str, Any], peer: Peer, blocked: Blocked, own_client: ClientFactory
) -> None:
    assert _needs_the_switch(row) == (not own_result_applies(pointer)), (
        f"{pointer}: a row that needs the switch is listed as an expected failure, and only "
        "such a row is"
    )
    target = blocked if _dials_blocked(row) else peer
    host = row["host"] or target.host
    http = own_client(peer, guarded=False) if row["transport"] == "plain" else None
    exc: BaseException | None = None
    try:
        _exercise(row, host, http)
    except Exception as raised:  # the refusal is classified, not handled
        exc = raised
    connections = 0 if row["host"] else target.connections
    got = _outcome_at(connections, exc)
    want = expected_outcome(pointer, row["outcome"])

    assert got == want, (
        f"{pointer}: this SDK's default transport gave {got!r}, expected {want!r} (the Go "
        f"oracle {row['outcome']!r}). If the change is intended, change the oracle and check "
        "it against the License.uri SSRF guards in proto/fora/v1/fora.proto."
    )
