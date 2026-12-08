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

Which legs: every one that signs or presents a proof, the home Exchange, the Broker, the
catalog and the operator plane as well as the offer-derived legs and the delivery fetch,
are https alone. Only the offer-derived legs and the delivery fetch, whose hosts another
party names, also run over the address guard: the configured address stays the operator's,
because an operator that points the SDK at a private origin chose that address.

A refusal before the dial is observed on the peer network by what did not arrive: the
``blocked`` listener, which fails its test if the guard lets a connection through, for the
address pin, and the public peer's connection count for the scheme gate, since the peer's
address passes the pin and only the scheme can stop a dial to it.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.agent import the_agent
from harness.answers import Answer
from harness.clients import ROLES, FixedEndpoint, client_config, role_config
from harness.exchange import EXCHANGE_HOST, signed_offer, verified_offer
from harness.verbs import VERB_CASES, VerbCase, verb_answer

from fora_sdk import refusal_reason
from fora_sdk import sync as blocking
from fora_sdk.client.errors import CallError, CallErrorKind

if TYPE_CHECKING:
    from collections.abc import Callable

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
    assert refusal_reason(failure) == "scheme_refused"
    assert peer.connections == 0, "the plaintext dial was made"


def test_the_offer_derived_leg_refuses_a_private_address(agent: Agent, blocked: Blocked) -> None:
    failure = _report(agent, blocked.host, blocked.https_url)
    assert failure.kind is CallErrorKind.UNREACHABLE
    assert refusal_reason(failure) == "address_refused"


def test_the_offer_derived_leg_refuses_a_host_that_does_not_resolve(agent: Agent) -> None:
    # issuer.test does not resolve: the guard refuses it as it refuses a reserved address,
    # and nothing is dialled.
    failure = _report(agent, "issuer.test", "https://issuer.test")
    assert failure.kind is CallErrorKind.UNREACHABLE
    assert refusal_reason(failure) == "address_refused"


def test_the_delivery_leg_refuses_plaintext(agent: Agent, peer: Peer) -> None:
    client = blocking.Client(client_config(agent, peer.url), verify=peer.trust)
    with client, pytest.raises(CallError) as info:
        client.fetch(f"http://{peer.host}{_LIVE_CREDENTIAL_QUERY}")
    caught = info.value
    assert caught.kind is CallErrorKind.UNREACHABLE
    assert refusal_reason(caught) == "scheme_refused"
    assert peer.connections == 0, "the plaintext dial was made"
    # The refusal reaches a log; a delivery URL carries a live credential in its query.
    assert "live-credential" not in str(caught)


#: Hosts that are wire-valid as an offer's exchange or a delivery URL's host and that
#: httpx cannot dial, with the token each is refused with. A malformed ``xn--`` A-label
#: does not form a request: httpx raises ``idna.IDNAError`` while building it. A label over
#: 63 characters builds, and fails inside ``getaddrinfo``, which IDNA-encodes the name
#: first, so the guard refuses it as a name it cannot resolve. Neither raise is an
#: ``httpx.HTTPError``, so each escaped the client raw before it was typed. Nothing is
#: dialled, so these tests need no peer.
UNDIALABLE_HOSTS = {
    "a malformed A-label": ("xn--zz.example", "malformed_url"),
    "a label over 63 characters": ("a" * 64 + ".example", "address_refused"),
}


@pytest.mark.parametrize(("host", "token"), UNDIALABLE_HOSTS.values(), ids=UNDIALABLE_HOSTS.keys())
def test_the_offer_derived_leg_types_a_host_it_cannot_dial(
    face: Face, agent: Agent, host: str, token: str
) -> None:
    config = client_config(
        agent, "https://exchange.fora.test", endpoint_resolver=FixedEndpoint(f"https://{host}")
    )
    sdk = face.client_class()(config)
    with pytest.raises(CallError) as info:
        face.closing(sdk, lambda c: c.report_usage({"exchange": host, "transaction_id": "t-1"}))
    assert info.value.kind is CallErrorKind.UNREACHABLE
    assert refusal_reason(info.value) == token


@pytest.mark.parametrize(("host", "token"), UNDIALABLE_HOSTS.values(), ids=UNDIALABLE_HOSTS.keys())
def test_the_delivery_leg_types_a_host_it_cannot_dial(
    face: Face, agent: Agent, host: str, token: str
) -> None:
    sdk = face.client_class()(client_config(agent, "https://exchange.fora.test"))
    with pytest.raises(CallError) as info:
        face.closing(sdk, lambda c: c.fetch(f"https://{host}{_LIVE_CREDENTIAL_QUERY}"))
    caught = info.value
    assert caught.kind is CallErrorKind.UNREACHABLE
    assert refusal_reason(caught) == token
    # The refusal reaches a log; a delivery URL's query is the credential.
    assert "live-credential" not in str(caught)


# The scheme check has to sit ABOVE the transport, because the transport is replaceable.
# _SchemeGuardTransport is where the policy lives, and an injected client replaces it —
# deliberately, since an injected client carries both legs. Measured before this: a signed
# usage report reached http://issuer.test with the signature header attached. The injected
# client here is a plain httpx client with no guard of its own, so only the check above the
# transport can stop the dial. Each test below runs on both faces: the pre-flight is written
# once in the async client and once in the blocking facade, so a test that drives only one
# of them gates only half of it.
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
    assert refusal_reason(info.value) == "scheme_refused"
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
    assert refusal_reason(caught) == "scheme_refused"
    assert peer.requests == []
    assert peer.connections == 0, "the injected client dialled over plaintext"
    # The refusal reaches a log; a delivery URL's query is the credential.
    assert "live-credential" not in str(caught)


#: The verbs that go to the configured address: one of each client class, and the four
#: admin ones. The verbs routed by a request's ``exchange`` run on the offer-derived leg.
_HOME_VERBS = {
    "discover",
    "resolve",
    "push_resources",
    "remove_resources",
    "refresh_catalog",
    "set_tenant_fee_rate",
    "set_reporting_policy",
    "request_domain_verification",
    "confirm_domain_verification",
}
_HOME_CASES = [c for c in VERB_CASES if c.verb in _HOME_VERBS][:1] + [
    c for c in VERB_CASES if c.verb in _HOME_VERBS and c.verb != "discover"
]


def _home_sdk(face: Face, peer: Peer, role: str, make: ClientFactory, *, supplied: bool) -> Any:
    """A client of ``role`` whose configured address is the peer's, in plaintext: built by
    the SDK with ``make`` as the ``client`` fixture, or over the plain httpx client that
    ``make`` is as the ``own_client`` fixture, the caller's own."""
    plaintext = f"http://{peer.host}"
    if not supplied:
        return make(peer, role=role, base_url=plaintext)
    config = role_config(role, peer, the_agent(), base_url=plaintext)
    injected = make(peer, asynchronous=face.is_async, guarded=False)
    return face.client_class(ROLES[role].face_class)(config, http=injected)


def _require_plaintext_refused(peer: Peer, send: Callable[[], Any]) -> None:
    """``send`` fails as a call that did not happen, with ``scheme_refused``, and the peer
    saw no connection."""
    with pytest.raises(CallError) as info:
        send()
    assert info.value.kind is CallErrorKind.UNREACHABLE
    assert refusal_reason(info.value) == "scheme_refused"
    assert peer.requests == []
    assert peer.connections == 0, "the plaintext address was dialled"


@pytest.mark.parametrize("supplied", [False, True], ids=["built", "supplied"])
@pytest.mark.parametrize("case", _HOME_CASES, ids=[c.verb for c in _HOME_CASES])
def test_every_signing_leg_refuses_a_plaintext_home_address(
    face: Face,
    peer: Peer,
    client: ClientFactory,
    own_client: ClientFactory,
    case: VerbCase,
    *,
    supplied: bool,
) -> None:
    """The address of the home Exchange, the Broker, a catalog and the operator plane is the
    operator's, so no address guard applies to it, but a signature never goes out over
    plaintext: not on a client the SDK builds, and not on one the caller supplies. A built
    client refuses it above its transport, and a supplied client has no transport of the
    SDK's, so only the check above both can stop the dial."""
    peer.answer(case.answer())
    make = own_client if supplied else client
    sdk = _home_sdk(face, peer, case.role, make, supplied=supplied)
    message = case.at(peer).message
    _require_plaintext_refused(
        peer, lambda: face.closing(sdk, lambda c: getattr(c, case.verb)(message))
    )


@pytest.mark.parametrize("supplied", [False, True], ids=["built", "supplied"])
def test_a_purchase_refuses_a_plaintext_home_address(
    face: Face,
    peer: Peer,
    client: ClientFactory,
    own_client: ClientFactory,
    *,
    supplied: bool,
) -> None:
    peer.answer(Answer.json(verb_answer()))
    make = own_client if supplied else client
    sdk = _home_sdk(face, peer, "agent", make, supplied=supplied)
    offer = verified_offer(*signed_offer(peer.host, "offer-good"))
    _require_plaintext_refused(peer, lambda: face.closing(sdk, lambda c: c.execute(offer)))


def test_the_home_exchange_keeps_its_address_and_dials_over_https(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    """The positive control of the refusals above: the same client at the peer's https
    address is dialled and answered, so the refusal is the scheme's doing and the address
    the operator chose is still its own."""
    peer.answer(Answer.json(verb_answer()))
    face.run(client(peer).discover({"exchange": EXCHANGE_HOST}))
    assert peer.only().path.endswith("/DiscoverResources")
