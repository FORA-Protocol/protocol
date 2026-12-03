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
"""

from __future__ import annotations

import contextlib

import pytest
from harness.client import (
    EXCHANGE_HOST,
    FACE_IDS,
    FACES,
    Face,
    FixedEndpoint,
    Recorder,
    agent_config,
    call_fails,
)
from harness.verbs import verb_answer

from fora_sdk import refusal_reason
from fora_sdk import sync as blocking
from fora_sdk.client.errors import CallError, CallErrorKind


def _report(endpoint: str) -> CallError:
    client = blocking.Client(agent_config(endpoint_resolver=FixedEndpoint(endpoint)))
    with client:
        return call_fails(
            lambda: client.report_usage({"exchange": "issuer.test", "transaction_id": "t-1"})
        )


def test_the_offer_derived_leg_refuses_plaintext() -> None:
    # http://issuer.test is anchored and credential-free, so it passes the endpoint rule;
    # what stops it is the scheme.
    failure = _report("http://issuer.test")
    assert failure.kind is CallErrorKind.UNREACHABLE
    assert refusal_reason(failure) == "scheme_refused"


def test_the_offer_derived_leg_refuses_a_host_that_does_not_resolve() -> None:
    # issuer.test does not resolve; the guard refuses it as it refuses a reserved address.
    failure = _report("https://issuer.test")
    assert failure.kind is CallErrorKind.UNREACHABLE
    assert refusal_reason(failure) == "address_refused"


def test_the_delivery_leg_refuses_plaintext() -> None:
    client = blocking.Client(agent_config())
    with client:
        caught = call_fails(lambda: client.fetch("http://edge.test/a?token=live-credential"))
    assert caught.kind is CallErrorKind.UNREACHABLE
    assert refusal_reason(caught) == "scheme_refused"
    # The refusal reaches a log; a delivery URL carries a live credential in its query.
    assert "live-credential" not in str(caught)


#: Hosts that are wire-valid as an offer's exchange or a delivery URL's host and that
#: httpx cannot dial, with the token each is refused with. A malformed ``xn--`` A-label
#: does not form a request: httpx raises ``idna.IDNAError`` while building it. A label over
#: 63 characters builds, and fails inside ``getaddrinfo``, which IDNA-encodes the name
#: first, so the guard refuses it as a name it cannot resolve. Neither raise is an
#: ``httpx.HTTPError``, so each escaped the client raw before it was typed.
UNDIALABLE_HOSTS = {
    "a malformed A-label": ("xn--zz.example", "malformed_url"),
    "a label over 63 characters": ("a" * 64 + ".example", "address_refused"),
}


@pytest.mark.parametrize(("host", "token"), UNDIALABLE_HOSTS.values(), ids=UNDIALABLE_HOSTS.keys())
@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_the_offer_derived_leg_types_a_host_it_cannot_dial(
    face: Face, host: str, token: str
) -> None:
    config = agent_config(endpoint_resolver=FixedEndpoint("https://{host}"))
    client = face.own("Client", config, None)
    caught = call_fails(
        lambda: client.report_usage({"exchange": host, "transaction_id": "t-1"}), face
    )
    assert caught.kind is CallErrorKind.UNREACHABLE
    assert refusal_reason(caught) == token


@pytest.mark.parametrize(("host", "token"), UNDIALABLE_HOSTS.values(), ids=UNDIALABLE_HOSTS.keys())
@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_the_delivery_leg_types_a_host_it_cannot_dial(face: Face, host: str, token: str) -> None:
    client = face.own("Client", agent_config(), None)
    caught = call_fails(lambda: client.fetch(f"https://{host}/a?token=live-credential"), face)
    assert caught.kind is CallErrorKind.UNREACHABLE
    assert refusal_reason(caught) == token
    # The refusal reaches a log; a delivery URL's query is the credential.
    assert "live-credential" not in str(caught)


# The scheme check has to sit ABOVE the transport, because the transport is replaceable.
# _SchemeGuardTransport is where the policy lives, and an injected client replaces it —
# deliberately, since an injected client carries both legs. Measured before this: a signed
# usage report reached http://issuer.test with the signature header attached. Each test
# below injects a client with no scheme policy of its own (the documented `http=` seam),
# on both faces: the pre-flight is written once in the async client and once in the
# blocking facade, so a test that drives only one of them gates only half of it.
_PLAINTEXT = "http://{host}"


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_an_injected_client_cannot_carry_a_signed_report_over_plaintext(face: Face) -> None:
    recorder = Recorder(verb_answer())
    client = face.client(agent_config(endpoint_resolver=FixedEndpoint(_PLAINTEXT)), recorder)
    caught = call_fails(
        lambda: client.report_usage({"exchange": "issuer.test", "transaction_id": "t-1"}), face
    )
    assert caught.kind is CallErrorKind.UNREACHABLE
    assert refusal_reason(caught) == "scheme_refused"
    assert recorder.seen == [], "the injected client was reached over plaintext"


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_an_injected_client_cannot_carry_a_delivery_proof_over_plaintext(face: Face) -> None:
    recorder = Recorder(verb_answer())
    client = face.client(agent_config(), recorder)
    caught = call_fails(lambda: client.fetch("http://edge.test/a?token=live-credential"), face)
    assert caught.kind is CallErrorKind.UNREACHABLE
    assert refusal_reason(caught) == "scheme_refused"
    assert recorder.seen == []
    # The refusal reaches a log; a delivery URL's query is the credential.
    assert "live-credential" not in str(caught)


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_but_the_home_exchange_keeps_its_latitude(face: Face) -> None:
    # The operator configured that address. Same split as TypeScript's unaryCall and Go's
    # NewGuardedTransport: only the legs whose host another party named are gated.
    #
    # This is the only case that catches the gate firing too WIDELY, and it has to run on
    # both faces for the same reason the two above do: dropping the guarded-leg condition in
    # the async client alone would otherwise refuse an address the operator chose and
    # nothing would say so.
    plain = f"http://{EXCHANGE_HOST}"
    recorder = Recorder(verb_answer())
    client = face.client(agent_config(base_url=plain), recorder)
    with contextlib.suppress(CallError):
        face.run(client.discover({"exchange": EXCHANGE_HOST}))
    assert recorder.seen, "the home leg was refused before it dialed"
    assert recorder.urls[-1].startswith(plain)
