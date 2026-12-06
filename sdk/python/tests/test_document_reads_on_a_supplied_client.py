"""A document read holds its own rules on a client the caller supplies.

I2: a caller may supply its own HTTP client, and then only the transport guard, the address
check and the TLS trust, is the caller's. The protocol-level checks still run: every read
requires https on the first URL and on every redirect hop, follows at most five hops, and
refuses a hop that carries credentials, whatever policy the supplied client has. The clients
here are plain ``httpx`` clients that trust the run's test CA and follow up to fifty
redirects themselves when a read lets them, so a refusal is the read's own and not the
SDK's guarded client's. A refusal carries its token, and no refused hop is dialled.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer, Request
from harness.clocks import ANCHOR
from harness.corpus import REDIRECT_CAP, refusal_outcome
from harness.origin import REVOCATION_PATH, PlainOrigin, revocations
from wire.models import License

from fora_sdk.resolvers import (
    DirectoryUnavailableError,
    read_license_document,
    read_manifest,
    read_revocation_list,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.origin import Origin
    from harness.peers import Peer


def _plain(own_client: Callable[..., Any], peer: Peer) -> Any:
    """The client a user supplies: plain httpx, trusting the peer's CA, following redirects
    itself up to fifty hops."""
    return own_client(peer, guarded=False, follow_redirects=True, max_redirects=50)


def _read(url: str, http: Any) -> object:
    return read_revocation_list(url, http=http)


@pytest.mark.parametrize("guarded", [True, False], ids=["guarded", "plain"])
def test_a_plaintext_url_is_refused_before_a_dial(
    guarded: bool, origins: Callable[..., Origin], own_client: Callable[..., Any]
) -> None:
    plain = origins(PlainOrigin)
    plain.revocations(revocations(ANCHOR, []))
    http = own_client(plain, guarded=guarded)

    with pytest.raises(DirectoryUnavailableError) as caught:
        _read(f"http://{plain.host}{REVOCATION_PATH}", http)

    assert refusal_outcome(caught.value) == "refused:scheme_refused", repr(caught.value)
    assert plain.connections == 0


def test_a_plaintext_license_uri_is_refused_before_a_dial(
    origins: Callable[..., Origin], own_client: Callable[..., Any]
) -> None:
    plain = origins(PlainOrigin)
    http = own_client(plain, guarded=False)
    with pytest.raises(DirectoryUnavailableError) as caught:
        read_license_document(
            License(uri=f"http://{plain.host}/license", uri_digest="sha256:" + "0" * 64), http=http
        )
    assert refusal_outcome(caught.value) == "refused:scheme_refused", repr(caught.value)
    assert plain.connections == 0


def test_a_hop_to_plaintext_is_refused_before_a_dial(
    origin: Origin, origins: Callable[..., Origin], own_client: Callable[..., Any]
) -> None:
    plain = origins(PlainOrigin)
    plain.revocations(revocations(ANCHOR, []))
    origin.route(REVOCATION_PATH, Answer.redirect(f"http://{plain.host}{REVOCATION_PATH}"))

    with pytest.raises(DirectoryUnavailableError) as caught:
        _read(origin.revocation_url(), _plain(own_client, origin))

    assert refusal_outcome(caught.value) == "refused:scheme_refused", repr(caught.value)
    assert plain.connections == 0, "the plaintext hop was dialled"


def test_a_hop_that_carries_credentials_is_refused_before_a_dial(
    origin: Origin, own_client: Callable[..., Any]
) -> None:
    origin.route(
        REVOCATION_PATH, Answer.redirect(f"https://user:secret@{origin.host}{REVOCATION_PATH}")
    )

    with pytest.raises(DirectoryUnavailableError) as caught:
        _read(origin.revocation_url(), _plain(own_client, origin))

    assert refusal_outcome(caught.value) == "refused:redirect_refused", repr(caught.value)
    assert origin.hits(REVOCATION_PATH) == 1


def _countdown(request: Request) -> Answer:
    """/n redirects to /(n-1), relatively, and /0 answers a revocation list."""
    hops = int(request.path.removeprefix("/"))
    if hops <= 0:
        return Answer.json(revocations(ANCHOR, []))
    return Answer.redirect(f"/{hops - 1}")


@pytest.mark.parametrize(
    ("hops", "outcome"),
    [(0, "accepted"), (REDIRECT_CAP, "accepted"), (REDIRECT_CAP + 1, "refused:redirect_refused")],
    ids=["none", "at_cap", "one_over_cap"],
)
def test_the_hop_cap_is_the_reads_whatever_the_client_allows(
    hops: int, outcome: str, origin: Origin, own_client: Callable[..., Any]
) -> None:
    """A client that would follow fifty redirects is held to five by the read."""
    origin.answer(_countdown)
    failure: BaseException | None = None
    try:
        _read(f"{origin.url}/{hops}", _plain(own_client, origin))
    except DirectoryUnavailableError as raised:
        failure = raised

    assert refusal_outcome(failure) == outcome, repr(failure)
    sent = hops + 1 if outcome == "accepted" else REDIRECT_CAP + 1
    assert [r.path for r in origin.requests] == [f"/{hops - n}" for n in range(sent)]


def test_the_manifest_read_holds_the_same_rules_on_a_supplied_client(
    origin: Origin, own_client: Callable[..., Any]
) -> None:
    origin.route(
        "/.well-known/fora.json", Answer.redirect(f"http://{origin.host}/.well-known/fora.json")
    )
    with pytest.raises(DirectoryUnavailableError) as caught:
        read_manifest(origin.host, http=_plain(own_client, origin))
    assert refusal_outcome(caught.value) == "refused:scheme_refused", repr(caught.value)
