"""SigningTransport under the Web Bot Auth profile: the per-request signer source, the
append mode and coverage of an earlier signature, and the five-minute window.

Each behavior is proved through the verifier a peer runs: a signature the transport
emits is checked by ``verify_multisig_request_server`` with a resolver that answers
only for the directory each key is published in, so a signature resolved through the
wrong member finds no key.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from harness.clocks import SIGNED_AT, SIGNED_UNTIL
from harness.exchange import EXECUTE_BODY, EXECUTE_URL
from harness.replay import NONCE_PARAM, MemoryReplayStore, RecordingResolver

from fora_sdk import HttpRequest, SigningTransportOptions, SignOptions
from fora_sdk.httpsig import sign_request
from fora_sdk.resolvers import WBA_DIRECTORY_PATH
from fora_sdk.server_verify import MultisigVerdict, verify_multisig_request_server
from fora_sdk.signing_transport import SigningTransport
from fora_sdk.wba import SignatureAgentNotOriginError, SignatureLifetimeError
from fora_sdk.window import monotonic_window

if TYPE_CHECKING:
    from harness.agent import Agent
    from harness.keys import KeyPair, Keys

#: The directory that publishes the second signer's key, a Broker's.
_BROKER_DIR = "https://broker.example"


def _verify(headers: dict[str, str], *published: tuple[str, KeyPair]) -> MultisigVerdict:
    """The peer's verdict, its keys each found only in the directory that publishes it."""
    return verify_multisig_request_server(
        HttpRequest(method="POST", url=EXECUTE_URL, body=EXECUTE_BODY, headers=headers),
        resolver=RecordingResolver({(d, key.thumbprint): key.public for d, key in published}),
        replay_store=MemoryReplayStore(),
        now=SIGNED_AT + 10,
    )


def _transport(
    agent: Agent,
    key: KeyPair | None = None,
    directory: str | None = None,
    *,
    append_only: bool = False,
    cover_previous: bool = False,
) -> SigningTransport:
    """A transport that signs with ``key`` (the agent's by default) under its thumbprint
    from ``directory`` (the agent's by default), in the fixed window."""
    signer = key or agent.keys
    return agent.signer(
        directory,
        signer_seed=signer.seed,
        keyid=signer.thumbprint,
        window=lambda: (SIGNED_AT, SIGNED_UNTIL),
        append_only=append_only,
        cover_previous=cover_previous,
    )


def _send(transport: SigningTransport, headers: dict[str, str] | None = None) -> dict[str, str]:
    signed = transport.sign_outbound(
        method="POST", url=EXECUTE_URL, body=EXECUTE_BODY, authorization="", headers=headers
    )
    return signed.headers


# --- the per-request signer source ----------------------------------------------------


def test_a_signer_source_names_the_signer_per_request(agent: Agent) -> None:
    asked: list[HttpRequest] = []

    def source(request: HttpRequest) -> tuple[bytes, str, str]:
        asked.append(request)
        return agent.keys.seed, agent.keys.thumbprint, agent.directory_url

    transport = SigningTransport(
        SigningTransportOptions(signer_source=source, window=lambda: (SIGNED_AT, SIGNED_UNTIL))
    )
    first, second = _send(transport), _send(transport)

    # Two identical requests in the same second: a fresh nonce each, distinct signatures,
    # both verifying in the source's directory.
    assert first["signature"] != second["signature"]
    for headers in (first, second):
        verdict = _verify(headers, (agent.directory_url, agent.keys))
        assert verdict.valid is True, verdict.reason
        assert verdict.directories == (agent.directory_url,)
    assert [(r.method, r.url, r.body) for r in asked] == [("POST", EXECUTE_URL, EXECUTE_BODY)] * 2


def test_a_failing_signer_source_signs_nothing() -> None:
    def source(_request: HttpRequest) -> tuple[bytes, str, str]:
        raise LookupError("no identity for this caller")

    transport = SigningTransport(SigningTransportOptions(signer_source=source))
    with pytest.raises(LookupError):
        _send(transport)


def test_a_signer_source_naming_no_origin_signs_nothing(agent: Agent) -> None:
    transport = SigningTransport(
        SigningTransportOptions(signer_source=lambda _r: (agent.keys.seed, "k", "agent.example"))
    )
    with pytest.raises(SignatureAgentNotOriginError):
        _send(transport)


def test_a_transport_needs_a_key_or_a_source(agent: Agent) -> None:
    with pytest.raises(ValueError, match="signer_seed or a signer_source"):
        agent.signer(signer_seed=None)


# --- append mode and coverage of an earlier signature ----------------------------------


def test_append_only_signs_a_fresh_request_as_sig1(agent: Agent) -> None:
    headers = _send(_transport(agent, append_only=True))
    nonce = NONCE_PARAM.search(headers["signature-input"])
    assert nonce is not None
    keyid = agent.keys.thumbprint
    fresh = sign_request(
        HttpRequest(method="POST", url=EXECUTE_URL, body=EXECUTE_BODY),
        signer_seed=agent.keys.seed,
        keyid=keyid,
        options=SignOptions(
            created=SIGNED_AT,
            expires=SIGNED_UNTIL,
            signature_agent=agent.directory_url,
            nonce=nonce.group(1),
        ),
    )
    assert headers["signature-input"] == fresh.signature_input
    assert headers["signature-agent"] == fresh.signature_agent


@pytest.mark.parametrize("append_only", [False, True])
def test_a_signed_request_gets_a_second_signature_beside_the_first(
    append_only: bool, agent: Agent, keys: Keys
) -> None:
    broker = keys("broker")
    first = _send(_transport(agent))
    relayed = _send(_transport(agent, broker, _BROKER_DIR, append_only=append_only), first)

    assert relayed["signature-input"].startswith(first["signature-input"] + ", sig2=(")
    assert relayed["signature"].startswith(first["signature"] + ", sig2=:")
    assert relayed["signature-agent"] == (
        f'sig1="{agent.directory_url}{WBA_DIRECTORY_PATH}", '
        f'sig2="{_BROKER_DIR}{WBA_DIRECTORY_PATH}"'
    )
    # Independent: the second signature covers only its own request and member.
    assert '"signature";key="sig1"' not in relayed["signature-input"]
    verdict = _verify(relayed, (agent.directory_url, agent.keys), (_BROKER_DIR, broker))
    assert verdict.valid is True, verdict.reason
    assert verdict.directories == (agent.directory_url, _BROKER_DIR)


def test_cover_previous_covers_the_earlier_signature_completely(agent: Agent, keys: Keys) -> None:
    broker = keys("broker")
    first = _send(_transport(agent))
    forwarded = _send(_transport(agent, broker, _BROKER_DIR, cover_previous=True), first)

    sig2 = forwarded["signature-input"].split(", sig2=")[1]
    for component in (
        '"signature-agent";key="sig1"',
        '"signature";key="sig1"',
        '"signature-input";key="sig1"',
    ):
        assert component in sig2
    verdict = _verify(forwarded, (agent.directory_url, agent.keys), (_BROKER_DIR, broker))
    assert verdict.valid is True, verdict.reason

    # Covered, so the earlier signature can no longer be swapped out from under it.
    tampered = dict(forwarded)
    tampered["signature"] = forwarded["signature"].replace(
        first["signature"], _send(_transport(agent))["signature"]
    )
    verdict = _verify(tampered, (agent.directory_url, agent.keys), (_BROKER_DIR, broker))
    assert verdict.valid is False


# --- the window -------------------------------------------------------------------------


def test_a_window_longer_than_five_minutes_signs_nothing(agent: Agent) -> None:
    transport = agent.signer(keyid=agent.keys.thumbprint, now=lambda: float(SIGNED_AT), ttl_sec=600)
    with pytest.raises(SignatureLifetimeError):
        _send(transport)


def test_the_monotonic_window_signs_at_the_clock_time() -> None:
    window = monotonic_window(lambda: float(SIGNED_AT), 300)
    assert [window() for _ in range(3)] == [(SIGNED_AT, SIGNED_UNTIL)] * 3
