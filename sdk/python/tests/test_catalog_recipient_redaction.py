"""A recipient the wire will not carry is refused locally, without echoing a credential.

``is_bare_domain`` answers False for a value carrying userinfo — a verdict, not a parse
error — so the value reaches the message and would be echoed whole unless the refusal
redacts it. The routing check next door already redacts; this pins the catalog leg to the
same rule, in the language the Go oracle is mirrored into.

The other cases are the ones the ROUTING predicate would have waved through. Each is a
usable host and none is a value ``exchange`` may hold, so vetting with the wider rule
signed and sent a request the recipient could only refuse.

Mirrors sdk/ts/tests/catalog-recipient-redaction.test.ts.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.exchange import EXCHANGE_HOST, EXCHANGE_WITH_PATH
from harness.verbs import sample_push, verb_answer

from fora_sdk.client import CallError

if TYPE_CHECKING:
    from harness.clients import ClientFactory
    from harness.faces import Face
    from harness.peers import Peer

#: ``EXCHANGE_HOST`` as a URL: not a bare domain, so a recipient field refuses it.
EXCHANGE_URL = f"https://{EXCHANGE_HOST}"
CREDENTIAL = "s3cr3t"
WITH_USERINFO = f"publisher:{CREDENTIAL}@{EXCHANGE_HOST}"


def _push(client: ClientFactory, peer: Peer, exchange: str) -> Any:
    """The push of a resource to ``exchange`` through a catalog client of ``peer``."""
    return client(peer, role="catalog").push_resources({**sample_push(), "exchange": exchange})


def _refusal(face: Face, client: ClientFactory, peer: Peer, exchange: str) -> str:
    """The CallError a push to ``exchange`` ends in, as text; fails the test when the
    push sends anything."""
    peer.answer(Answer.json(verb_answer()))
    with pytest.raises(CallError) as err:
        face.run(_push(client, peer, exchange))
    assert peer.requests == [], "the request was sent before it was refused"
    return str(err.value)


def test_recipient_refusal_redacts_a_credential(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    text = _refusal(face, client, peer, WITH_USERINFO)

    assert CREDENTIAL not in text, f"the refusal repeats the credential: {text}"
    assert "[redacted]" in text, f"the refusal does not name the redaction: {text}"


@pytest.mark.parametrize(
    "exchange",
    [f"_x.{EXCHANGE_HOST}", f"{EXCHANGE_HOST}.", "[::1]:443", EXCHANGE_URL, EXCHANGE_WITH_PATH],
)
def test_a_recipient_the_wire_refuses_is_refused_before_signing(
    face: Face, peer: Peer, client: ClientFactory, exchange: str
) -> None:
    assert "is not a bare domain" in _refusal(face, client, peer, exchange)


@pytest.mark.parametrize("exchange", [EXCHANGE_HOST, f"{EXCHANGE_HOST}:8443", "edge"])
def test_a_conformant_recipient_is_not_refused(
    face: Face, peer: Peer, client: ClientFactory, exchange: str
) -> None:
    """The other half, or the check above would pass on a predicate that refuses all.

    A port is part of a bare domain and a single-label host is one.
    """
    peer.answer(Answer.json(verb_answer()))
    face.run(_push(client, peer, exchange))
    peer.only()
