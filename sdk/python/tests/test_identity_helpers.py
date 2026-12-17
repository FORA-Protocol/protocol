"""Identity helpers: mint an agent identity a verifier can resolve, with no hand assembly.

Three public helpers, each closing one step a caller otherwise writes by hand:

- ``generate_key()`` returns a fresh Ed25519 key and its RFC 7638 thumbprint, which is
  the keyid every FORA signature names;
- ``directory_document(keys)`` returns the Web Bot Auth key-directory JSON for a key set,
  in the schema the SDK's own WBA resolver reads, each key carrying the validity window
  the resolver requires before it will hand the key out;
- ``signing_transport_for(key, directory)`` returns a ``SigningTransport`` that signs as
  that identity: the keyid is the key's thumbprint and Signature-Agent is the directory.

The proof is the verify path, end to end. The directory document is served by a real
origin, signed by the keys it lists as the Web Bot Auth profile requires
(the harness signs it with ``sign_directory_response``), and parsed by
``WBAKeyResolver``. A request signed through the client with the transport the third
helper built reaches a peer that resolves the caller's key in the directory the
signature's covered Signature-Agent member names, the way an Exchange does, and
verifies the signature with ``verify_request_server``.
"""

from __future__ import annotations

import urllib.parse
from datetime import datetime
from typing import TYPE_CHECKING, Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from harness.agent import the_agent
from harness.answers import Answer
from harness.exchange import EXCHANGE_HOST
from harness.origin import wba_resolver
from harness.verbs import verb_answer

import fora_sdk
from fora_sdk import WBAKeyResolverOptions
from fora_sdk.b64 import b64url_nopad
from fora_sdk.client import CallError, CallErrorKind
from fora_sdk.resolvers import (
    DirectoryUnavailableError,
    ResolverError,
    UnknownKeyError,
    WBAKeyResolver,
)
from fora_sdk.signing_transport import SigningTransport
from fora_sdk.thumbprint import thumbprint

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.agent import Agent
    from harness.clients import ClientFactory
    from harness.clocks import Clock
    from harness.faces import Face
    from harness.keys import Keys
    from harness.origin import Origin
    from harness.peers import Peer

_JWK_MEMBERS = {"kty", "crv", "alg", "use", "x", "not_before", "not_after"}


def _raw(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes_raw()


def _resolver(
    origin: Origin, own_client: Callable[..., Any], clock: Clock | None = None
) -> WBAKeyResolver:
    # The window ``directory_document`` chooses must contain the resolver's "now": the
    # test clock where the test gives one, otherwise the real clock on both sides.
    if clock is None:
        return WBAKeyResolver(WBAKeyResolverOptions(http=own_client(origin)))
    return wba_resolver(own_client(origin), clock)


class _DirectoryKeys:
    """The KeyResolver an Exchange wires: each keyid resolved in the directory the
    signature's covered Signature-Agent member names. A key the directory does not hold
    resolves to nothing, which the verifier reports as a signature failure."""

    def __init__(self, wba: WBAKeyResolver) -> None:
        self._wba = wba

    def resolve(self, keyid: str | None, directory: str) -> bytes | None:
        try:
            return self._wba.resolve(keyid or "", directory)
        except ResolverError:
            return None


def _minted(keys: Keys) -> tuple[Ed25519PrivateKey, str]:
    """A fresh identity whose key signs the served directory that lists it."""
    key, keyid = fora_sdk.generate_key()
    keys.from_seed(key.private_bytes_raw().hex())
    return key, keyid


def _discover_as(face: Face, client: ClientFactory, signer: SigningTransport, peer: Peer) -> None:
    # On a direct request the requester is the host of the directory the request is
    # signed as.
    domain = urllib.parse.urlsplit(signer.signature_agent).netloc
    sdk = client(peer, signer=signer, requester={**the_agent().requester, "domain": domain})
    face.run(sdk.discover({"exchange": EXCHANGE_HOST}))


# ---------------------------------------------------------------------------
# generate_key
# ---------------------------------------------------------------------------


def test_generate_key_returns_a_fresh_key_and_its_thumbprint() -> None:
    key, keyid = fora_sdk.generate_key()
    other, other_keyid = fora_sdk.generate_key()

    assert isinstance(key, Ed25519PrivateKey)
    assert keyid == thumbprint(_raw(key))
    assert _raw(other) != _raw(key)
    assert other_keyid != keyid


# ---------------------------------------------------------------------------
# directory_document
# ---------------------------------------------------------------------------


def test_directory_document_carries_each_key_with_its_validity_window(clock: Clock) -> None:
    first, _ = fora_sdk.generate_key()
    second, _ = fora_sdk.generate_key()
    # The SDK's default reads the wall clock, so the window is checked against it.
    now = clock.wall()

    document = fora_sdk.directory_document([first.public_key(), second.public_key()])

    assert set(document) == {"keys"}
    assert [jwk["x"] for jwk in document["keys"]] == [
        b64url_nopad(_raw(first)),
        b64url_nopad(_raw(second)),
    ]
    for jwk in document["keys"]:
        assert set(jwk) == _JWK_MEMBERS
        assert (jwk["kty"], jwk["crv"], jwk["alg"], jwk["use"]) == (
            "OKP",
            "Ed25519",
            "EdDSA",
            "sig",
        )
        not_before = datetime.fromisoformat(jwk["not_before"])
        not_after = datetime.fromisoformat(jwk["not_after"])
        assert not_before.tzinfo is not None
        assert not_after.tzinfo is not None
        assert not_before <= now < not_after


def test_the_sdk_resolver_reads_every_key_of_a_served_document(
    origin: Origin, own_client: Callable[..., Any], clock: Clock, keys: Keys
) -> None:
    first, first_id = _minted(keys)
    second, second_id = _minted(keys)
    origin.directory(
        fora_sdk.directory_document([first.public_key(), second.public_key()], now=clock.now())
    )
    resolver = _resolver(origin, own_client, clock)

    assert resolver.resolve(first_id, origin.url) == _raw(first)
    assert resolver.resolve(second_id, origin.url) == _raw(second)


def test_a_key_outside_the_served_document_does_not_resolve(
    origin: Origin, own_client: Callable[..., Any], clock: Clock, keys: Keys
) -> None:
    listed, _ = _minted(keys)
    _, unlisted_id = _minted(keys)
    origin.directory(fora_sdk.directory_document([listed.public_key()], now=clock.now()))

    with pytest.raises(UnknownKeyError):
        _resolver(origin, own_client, clock).resolve(unlisted_id, origin.url)


def test_a_listed_key_that_did_not_sign_the_directory_does_not_resolve(
    origin: Origin, own_client: Callable[..., Any], clock: Clock, keys: Keys
) -> None:
    # Both listed, only one signed the response: the resolver hands out only that one,
    # and a directory nobody signed is a directory it cannot use at all.
    signer, signer_id = _minted(keys)
    unsigned, unsigned_id = fora_sdk.generate_key()
    origin.directory(
        fora_sdk.directory_document([signer.public_key(), unsigned.public_key()], now=clock.now())
    )
    resolver = _resolver(origin, own_client, clock)

    assert resolver.resolve(signer_id, origin.url) == _raw(signer)
    with pytest.raises(UnknownKeyError):
        resolver.resolve(unsigned_id, origin.url)

    origin.directory(fora_sdk.directory_document([unsigned.public_key()], now=clock.now()))
    with pytest.raises(DirectoryUnavailableError):
        _resolver(origin, own_client, clock).resolve(unsigned_id, origin.url)


# ---------------------------------------------------------------------------
# signing_transport_for, through the client and the verifier
# ---------------------------------------------------------------------------


def test_signing_transport_for_signs_as_the_identity(agent: Agent) -> None:
    key, keyid = fora_sdk.generate_key()

    transport = fora_sdk.signing_transport_for(key, agent.directory_url)

    assert isinstance(transport, SigningTransport)
    signed = transport.sign_outbound(
        method="POST", url=f"https://{EXCHANGE_HOST}/x", body=b"{}", authorization=""
    )
    assert (
        signed.headers["signature-agent"]
        == f'sig1="{agent.directory_url}/.well-known/http-message-signatures-directory"'
    )
    assert f'keyid="{keyid}"' in signed.headers["signature-input"]


def test_a_fresh_identity_is_accepted_by_a_verifier_reading_its_directory(
    face: Face,
    origin: Origin,
    peer: Peer,
    client: ClientFactory,
    own_client: Callable[..., Any],
    keys: Keys,
) -> None:
    # The real clock: the client signs, and the peer verifies, at the time of the call.
    key, keyid = _minted(keys)
    origin.directory(fora_sdk.directory_document([key.public_key()]))
    peer.verify_with(_DirectoryKeys(_resolver(origin, own_client)))
    peer.answer(Answer.json(verb_answer()))

    _discover_as(face, client, fora_sdk.signing_transport_for(key, origin.url), peer)

    got = peer.only()
    assert got.verdict is not None
    assert got.verdict.valid, got.verdict.reason
    assert got.verdict.signature_agent == origin.url
    assert (
        got.verdict.key_directory == f"{origin.url}/.well-known/http-message-signatures-directory"
    )
    assert (
        got.header("signature-agent")
        == f'sig1="{origin.url}/.well-known/http-message-signatures-directory"'
    )
    assert f'keyid="{keyid}"' in (got.header("signature-input") or "")


def test_an_identity_its_directory_does_not_list_is_refused(
    face: Face,
    origin: Origin,
    peer: Peer,
    client: ClientFactory,
    own_client: Callable[..., Any],
    keys: Keys,
) -> None:
    """Signing with one fresh key while the served directory lists another: the peer
    resolves no key, the verifier refuses the signature, and the client reports the
    peer's refusal."""
    listed, _ = _minted(keys)
    impostor, _ = _minted(keys)
    origin.directory(fora_sdk.directory_document([listed.public_key()]))
    peer.verify_with(_DirectoryKeys(_resolver(origin, own_client)))
    peer.answer(Answer.json(verb_answer()))

    with pytest.raises(CallError) as caught:
        _discover_as(face, client, fora_sdk.signing_transport_for(impostor, origin.url), peer)

    got = peer.only()
    assert got.verdict is not None
    assert not got.verdict.valid
    assert got.verdict.reason == "signature"
    assert caught.value.kind is CallErrorKind.REFUSED
    assert caught.value.status == 401
    assert caught.value.reason == "unauthenticated"
