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

import asyncio

import pytest
from harness.client import EXCHANGE_HOST, EXCHANGE_URL, EXCHANGE_WITH_PATH, Recorder, call_fails
from harness.verbs import sample_push, verb_answer

from fora_sdk.client import CatalogClient, ClientConfig

CREDENTIAL = "s3cr3t"
WITH_USERINFO = f"publisher:{CREDENTIAL}@{EXCHANGE_HOST}"


def _push(exchange: str, rec: Recorder) -> None:
    client = CatalogClient(ClientConfig(base_url=EXCHANGE_URL), http=rec.async_())
    asyncio.run(client.push_resources({**sample_push(), "exchange": exchange}))


def _refusal(exchange: str) -> str:
    """The CallError a push to ``exchange`` ends in, as text; fails the test when the
    push sends anything."""
    rec = Recorder(verb_answer())
    err = call_fails(lambda: _push(exchange, rec))
    assert rec.seen == [], "the request was sent before it was refused"
    return str(err)


def test_recipient_refusal_redacts_a_credential() -> None:
    text = _refusal(WITH_USERINFO)

    assert CREDENTIAL not in text, f"the refusal repeats the credential: {text}"
    assert "[redacted]" in text, f"the refusal does not name the redaction: {text}"


@pytest.mark.parametrize(
    "exchange",
    [f"_x.{EXCHANGE_HOST}", f"{EXCHANGE_HOST}.", "[::1]:443", EXCHANGE_URL, EXCHANGE_WITH_PATH],
)
def test_a_recipient_the_wire_refuses_is_refused_before_signing(exchange: str) -> None:
    assert "is not a bare domain" in _refusal(exchange)


@pytest.mark.parametrize("exchange", [EXCHANGE_HOST, f"{EXCHANGE_HOST}:8443", "edge"])
def test_a_conformant_recipient_is_not_refused(exchange: str) -> None:
    """The other half, or the check above would pass on a predicate that refuses all.

    A port is part of a bare domain and a single-label host is one.
    """
    rec = Recorder(verb_answer())
    _push(exchange, rec)
    assert len(rec.seen) == 1
