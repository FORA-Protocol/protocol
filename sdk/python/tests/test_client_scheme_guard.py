"""The guarded legs refuse a dial the SDK will not make, and say so in the typed taxonomy.

Mirrors sdk/ts/tests/client-scheme-guard.test.ts.

Two rules meet here. The scheme gate (``_SchemeGuardTransport``) refuses plaintext and
anything that is not http(s), and the address pin refuses a private target. Both used to
escape untyped: ``SsrfError`` subclasses ``OSError``, not ``httpx.HTTPError``, so it went
past every send site raw and broke the contract this package states, that every verb
raises ``CallError`` and nothing else.

They report UNREACHABLE, which is what the oracle answers — measured, not assumed: in Go
the same refusal comes out of the RoundTripper, so the client reads it as a dial that did
not happen. Nothing was sent either way, and a caller who retries gets the identical
refusal.

Which legs, mirroring Go: the offer-derived legs and the delivery fetch, whose hosts
another party names. The configured home Exchange keeps a plain transport, as it does in
Go and TypeScript, because an operator that points the SDK at a private origin chose that
address.

A refusal before the dial is observed on the peer network by what did not arrive: the
``blocked`` listener, which fails its test if the guard lets a connection through, for the
address pin, and the public peer's connection count for the scheme gate, since the peer's
address passes the pin and only the scheme can stop a dial to it.
"""

from __future__ import annotations

import contextlib
from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.clients import FixedEndpoint, client_config
from harness.exchange import EXCHANGE_HOST
from harness.verbs import verb_answer

from fora_sdk import sync as blocking
from fora_sdk.client.errors import CallError, CallErrorKind

if TYPE_CHECKING:
    from harness.agent import Agent
    from harness.blocked import Blocked
    from harness.clients import ClientFactory
    from harness.faces import Face
    from harness.peers import Peer

_LIVE_CREDENTIAL_QUERY = "/a?token=live-credential"


def _report(agent: Agent, host: str, endpoint: str) -> CallError:
    """The failure of a usage report to the Exchange ``host``, whose endpoint the injected
    resolver says is ``endpoint``."""
    config = client_config(
        agent, "https://exchange.fora.test", endpoint_resolver=FixedEndpoint(endpoint)
    )
    client = blocking.Client(config)
    with client, pytest.raises(CallError) as caught:
        client.report_usage({"exchange": host, "transaction_id": "t-1"})
    return caught.value


def test_the_offer_derived_leg_refuses_plaintext(agent: Agent, peer: Peer) -> None:
    # http://<host> is anchored and credential-free, so it passes the endpoint rule;
    # what stops it is the scheme.
    failure = _report(agent, peer.host, f"http://{peer.host}")
    assert failure.kind is CallErrorKind.UNREACHABLE
    assert "scheme" in str(failure).lower()
    assert peer.connections == 0, "the plaintext dial was made"


def test_the_offer_derived_leg_refuses_a_private_address(agent: Agent, blocked: Blocked) -> None:
    failure = _report(agent, blocked.host, blocked.https_url)
    assert failure.kind is CallErrorKind.UNREACHABLE


def test_the_delivery_leg_refuses_plaintext(agent: Agent, peer: Peer) -> None:
    client = blocking.Client(client_config(agent, peer.url), verify=peer.trust)
    with client, pytest.raises(CallError) as info:
        client.fetch(f"http://{peer.host}{_LIVE_CREDENTIAL_QUERY}")
    caught = info.value
    assert caught.kind is CallErrorKind.UNREACHABLE
    assert peer.connections == 0, "the plaintext dial was made"
    # The refusal reaches a log; a delivery URL carries a live credential in its query.
    assert "live-credential" not in str(caught)


# The scheme check has to sit ABOVE the transport, because the transport is replaceable.
# _SchemeGuardTransport is where the policy lives, and an injected client replaces it —
# deliberately, since an injected client carries both legs. Measured before this: a signed
# usage report reached http://issuer.test with the signature header attached. The injected
# client here is a plain httpx client with no guard of its own, so only the check above the
# transport can stop the dial.
class _Plaintext:
    def resolve_endpoint(self, host: str) -> str:
        return f"http://{host}"


def _injected_sdk(
    face: Face, peer: Peer, own_client: ClientFactory, agent: Agent, **config: Any
) -> Any:
    """A client over an unguarded injected httpx client, against a peer that answers a verb."""
    peer.answer(Answer.json(verb_answer()))
    injected = own_client(peer, asynchronous=face.is_async, guarded=False)
    return face.client_class()(client_config(agent, peer.url, **config), http=injected)


def test_an_injected_client_cannot_carry_a_signed_report_over_plaintext(
    face: Face, peer: Peer, own_client: ClientFactory, agent: Agent
) -> None:
    sdk = _injected_sdk(face, peer, own_client, agent, endpoint_resolver=_Plaintext())
    with pytest.raises(CallError) as info:
        face.run(sdk.report_usage({"exchange": peer.host, "transaction_id": "t-1"}))
    assert info.value.kind is CallErrorKind.UNREACHABLE
    assert peer.requests == [], "the injected client was reached over plaintext"
    assert peer.connections == 0, "the injected client dialled over plaintext"


def test_an_injected_client_cannot_carry_a_delivery_proof_over_plaintext(
    face: Face, peer: Peer, own_client: ClientFactory, agent: Agent
) -> None:
    sdk = _injected_sdk(face, peer, own_client, agent)
    with pytest.raises(CallError) as info:
        face.run(sdk.fetch(f"http://{peer.host}{_LIVE_CREDENTIAL_QUERY}"))
    caught = info.value
    assert caught.kind is CallErrorKind.UNREACHABLE
    assert peer.requests == []
    assert peer.connections == 0, "the injected client dialled over plaintext"
    # The refusal reaches a log; a delivery URL's query is the credential.
    assert "live-credential" not in str(caught)


def test_but_the_home_exchange_keeps_its_latitude(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    # The operator configured that address. Same split as TypeScript's unaryCall and Go's
    # NewGuardedTransport: only the legs whose host another party named are gated.
    #
    # This is the only case that catches the gate firing too WIDELY, and it has to run on
    # both faces for the same reason the two above do: dropping the guarded-leg condition in
    # the async client alone would otherwise refuse an address the operator chose and
    # nothing would say so.
    #
    # The peer speaks TLS only, so the plaintext request cannot complete; what shows the home
    # leg was not refused is that it dialled, and that it dialled in plaintext: the peer
    # accepted the connection and no TLS handshake began.
    peer.answer(Answer.json(verb_answer()))
    sdk = client(peer, base_url=f"http://{peer.host}")
    with contextlib.suppress(CallError):
        face.run(sdk.discover({"exchange": EXCHANGE_HOST}))
    assert peer.connections > 0, "the home leg was refused before it dialed"
    assert peer.handshakes == 0, "the home leg dialled over TLS, not as configured"
