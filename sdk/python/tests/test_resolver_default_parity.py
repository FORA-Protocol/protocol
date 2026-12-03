"""Replays resolver-default-vectors.json: which transport each resolver face takes when the
caller injects none, and what that default does with each target.

The Go oracle (``sdk/go/resolvers/gen_resolver_default_vectors_test.go``) emits every row by
driving its own face against a real listener, so the outcomes are Go's observed behaviour,
not a table written by hand. Each row carries the scheme and host it dials, and the corpus
carries the license digest, so this replay keeps no copy of either. It drives the same face
through this SDK's public constructor against the same harness:

- one loopback origin (the shared harness's ``Origin``) that counts the TCP connections it
  accepts, so a refusal before the dial is observable as zero connections; a row with an
  empty host dials it;
- the row's own host for the targets that have no listener.

A row's outcome is ``accepted`` when a connection reached the listener, or
``refused:<token>`` with the token of the face's refusal (``harness.corpus``), so a face
refused for another reason does not pass. The offer-directory fetch contains every failure
as None, so its refused row is replayed as nothing reached and nothing raised. Nothing in the
SDK is replaced: the transport under test is the face's own default, except in a control
row, which injects the harness's plain ``loopback_client()``.

The rule the rows pin is that a resolver's default follows its URL's provenance: a fixed,
operator-chosen address takes the plain client, a host another party named takes the guarded
one. Changing a row obliges a check of the ``License.uri`` SSRF guards in
``proto/fora/v1/fora.proto`` and Licensing Terms (``/protocol/licensing-terms/``), which say
what a consumer must apply before it fetches a URL another party named.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.corpus import ACCEPTED, GO_RESOLVERS_TESTDATA, load_json, outcome_of
from harness.loopback import loopback_client
from harness.origin import Origin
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

    import httpx

_CORPUS = load_json(GO_RESOLVERS_TESTDATA / "resolver-default-vectors.json")
_VECTORS = _CORPUS["resolver_defaults"]


def _license(base: str) -> None:
    read_license_document(License(uri=f"{base}/license", uri_digest=_CORPUS["license_digest"]))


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


def _exercise(face: str, scheme: str, host: str, http: httpx.Client | None) -> None:
    """Run one face against ``scheme://host`` as a caller would: with its own default
    client, or with ``http`` injected. Only a host face takes an injected client here."""
    if face in HOST_FACES:
        HOST_FACES[face](host, **({} if http is None else {"http": http}))
    elif http is None:
        _URL_FACES[face](f"{scheme}://{host}")
    else:
        raise AssertionError(f"{face} takes no injected client in this replay")


#: The face that contains every failure as None, so its refusal cannot be read here.
_CONTAINS_FAILURES = "offer_directory_fetch"


def _refusal(exc: BaseException | None) -> str:
    """The outcome of a row that reached no listener: ``refused:<token>`` with the token of
    the face's refusal, or, when there is none, a description that matches no outcome."""
    reason = refusal_reason(exc)
    if not reason:
        return f"not reached, refused with no token: {exc!r}"
    return outcome_of(False, reason)


def _run(vector: dict[str, Any], host: str) -> BaseException | None:
    """The exception the face raised, or None when it returned."""
    try:
        if vector["transport"] == "plain":
            with loopback_client() as client:
                _exercise(vector["face"], vector["scheme"], host, client)
        else:
            _exercise(vector["face"], vector["scheme"], host, None)
    except Exception as exc:  # the refusal is classified, not handled
        return exc
    return None


@pytest.mark.parametrize("vector", _VECTORS, ids=[v["name"] for v in _VECTORS])
@pytest.mark.usefixtures("ssrf_env")
def test_resolver_default_matches_the_oracle(vector: dict[str, Any]) -> None:
    if vector["host"]:
        exc, reached = _run(vector, vector["host"]), False
    else:
        origin = Origin()
        try:
            exc = _run(vector, origin.host)
        finally:
            origin.close()
        reached = origin.connections() > 0
    if vector["face"] == _CONTAINS_FAILURES and vector["outcome"] != ACCEPTED:
        # The fetch answers None for every failure: with no connection made and nothing
        # raised, that is all its seam reports.
        assert not reached, f"{vector['name']}: a refused fetch reached the listener"
        assert exc is None, f"{vector['name']}: the fetch raised {exc!r}"
        return
    got = ACCEPTED if reached else _refusal(exc)

    assert got == vector["outcome"], (
        f"{vector['name']}: this SDK's default transport gave {got!r}, the Go oracle "
        f"{vector['outcome']!r}. If the change is intended, change the oracle and check it "
        "against the License.uri SSRF guards in proto/fora/v1/fora.proto."
    )
