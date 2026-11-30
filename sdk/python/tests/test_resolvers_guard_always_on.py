"""The guarded clients have no switch (mirror of sdk/go/resolvers/guardedclient_test.go).

``SKIP_SSRF`` and ``ALLOW_INSECURE`` once turned the two checks off for a whole process;
they are set here to prove nothing reads them any more. Through the public
``guarded_client`` and ``guarded_async_client``, every refused row of the shared address
corpus is refused with the token the row records and a plaintext URL with
``scheme_refused``, and a loopback origin standing in for the target records that no
connection was made. This is the replay of the corpus's refused rows through the guarded
clients; its accepted rows are public addresses, which a guarded client would dial, so
they are replayed at the classifier (``test_resolvers_wba_ssrf.py``). Nothing here needs a
network: a refusal for the wrong reason fails offline.
"""

from __future__ import annotations

import asyncio
import re
from typing import TYPE_CHECKING

import httpx
import pytest
from address_corpus import RESERVED_ROWS, url_host
from dns_answers import NO_ADDRESS, NO_ANSWER, answer_dns
from guarded_gets import GETS
from resolvers_harness import Origin

from fora_sdk import refusal_reason
from fora_sdk.resolvers import SsrfError, guarded_async_client, guarded_client

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from guarded_gets import Get

#: The environment variables that used to relax the guard.
RETIRED_SWITCHES = ("SKIP_SSRF", "ALLOW_INSECURE")

_RESERVED = [v["addr"] for v in RESERVED_ROWS]


@pytest.fixture
def listener(monkeypatch: pytest.MonkeyPatch) -> Iterator[Origin]:
    for name in RETIRED_SWITCHES:
        monkeypatch.setenv(name, "true")
    served = Origin()
    try:
        yield served
    finally:
        served.close()


def _assert_refused(exc: BaseException, outcome: str) -> None:
    """``exc`` is the refusal ``outcome`` (``refused:<token>``) names, by its token."""
    assert f"refused:{refusal_reason(exc)}" == outcome, f"want {outcome}, got {exc!r}"


def test_the_sync_client_relaxes_nothing(listener: Origin) -> None:
    """Every reserved row is refused for its address and a plaintext URL for its scheme.
    The plaintext URL names an address the address check also refuses, so only the token
    tells the two checks apart, and no case needs a network."""
    assert _RESERVED, "the address corpus has no reserved row"
    with guarded_client(timeout=2.0) as client:
        for row in RESERVED_ROWS:
            with pytest.raises(SsrfError) as caught:
                client.get(f"https://{url_host(row['addr'])}:{listener.port}/")
            _assert_refused(caught.value, row["outcome"])
        with pytest.raises(SsrfError) as caught:
            client.get(f"{listener.url}/")
        _assert_refused(caught.value, "refused:scheme_refused")
    assert listener.connections() == 0, "a refused target is never dialed"


def test_the_async_client_relaxes_nothing(listener: Origin) -> None:
    assert _RESERVED, "the address corpus has no reserved row"

    async def run() -> None:
        async with guarded_async_client(timeout=2.0) as client:
            for row in RESERVED_ROWS:
                with pytest.raises(SsrfError) as caught:
                    await client.get(f"https://{url_host(row['addr'])}:{listener.port}/")
                _assert_refused(caught.value, row["outcome"])
            with pytest.raises(SsrfError) as caught:
                await client.get(f"{listener.url}/")
            _assert_refused(caught.value, "refused:scheme_refused")

    asyncio.run(run())
    assert listener.connections() == 0, "a refused target is never dialed"


def test_every_reserved_row_as_a_resolver_answer_is_refused(
    listener: Origin, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every reserved row, the zoned ones included, is refused when the resolver answers
    a name with it, by the sync and the async client.

    The resolver answers, so only the address check can refuse: a check that let a zoned
    address through would hand it to the dial, and the request would fail with a
    connection error rather than the guard's refusal.
    """
    # The resolver's answer carries each row exactly as the corpus writes it, the zone
    # included, which is what the guard sees on a platform whose resolver keeps the zone.
    names = [f"row-{i}.peer.example" for i in range(len(_RESERVED))]
    asked = answer_dns(monkeypatch, dict(zip(names, _RESERVED, strict=True)))
    assert any("%" in addr for addr in _RESERVED), "the corpus has no zoned row"

    async def run_async() -> None:
        async with guarded_async_client(timeout=2.0) as client:
            for name in names:
                with pytest.raises(SsrfError) as caught:
                    await client.get(f"https://{name}:{listener.port}/")
                _assert_refused(caught.value, "refused:address_refused")

    with guarded_client(timeout=2.0) as client:
        for name in names:
            with pytest.raises(SsrfError) as caught:
                client.get(f"https://{name}:{listener.port}/")
            _assert_refused(caught.value, "refused:address_refused")
    asyncio.run(run_async())
    # Each name was asked once by the sync client, then once by the async one.
    assert asked == names + names
    assert listener.connections() == 0, "a refused target is never dialed"


@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_a_reserved_answer_no_address_and_no_answer_are_one_refusal(
    get: Get, listener: Origin, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The address refusal tells nothing about the resolver's answer: one name answered
    with a reserved address, with no address and not at all is refused with the same
    token, the same message and no cause chained to it, so not even the chain tells which.

    The reserved answer is the listener's own address, so a guard that let it through
    would dial the listener, and the connection count would say so.
    """
    refusals: list[BaseException] = []
    for answer in ("127.0.0.1", NO_ADDRESS, NO_ANSWER):
        asked = answer_dns(monkeypatch, {"peer.example": answer})
        with pytest.raises(SsrfError) as caught:
            get(f"https://peer.example:{listener.port}/")
        assert asked == ["peer.example"], answer
        refusals.append(caught.value)
    for exc in refusals:
        _assert_refused(exc, "refused:address_refused")
        assert (exc.__cause__, exc.__context__) == (None, None), repr(exc)
    assert len({(type(exc), str(exc)) for exc in refusals}) == 1, refusals
    assert listener.connections() == 0, "a refused target is never dialed"


@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_a_name_too_long_to_resolve_is_refused_as_one_that_does_not(
    get: Get, listener: Origin
) -> None:
    """A label over 63 characters fails inside ``getaddrinfo``, which IDNA-encodes the name
    before it resolves anything, with a codec error rather than an ``OSError``. Both
    factories refuse it as a name the guard cannot resolve, with no cause chained."""
    with pytest.raises(SsrfError) as caught:
        get(f"https://{'a' * 64}.example:{listener.port}/")
    _assert_refused(caught.value, "refused:address_refused")
    assert caught.value.__cause__ is None, repr(caught.value.__cause__)
    assert listener.connections() == 0, "a refused target is never dialed"


@pytest.mark.parametrize("factory", [guarded_client, guarded_async_client])
def test_proxy_env_does_not_tunnel_past_guard(
    monkeypatch: pytest.MonkeyPatch, factory: Callable[..., httpx.Client | httpx.AsyncClient]
) -> None:
    """A set HTTP(S)_PROXY does not take a dial around the address guard.

    A client that honoured the proxy would dial the proxy, and the guard would refuse the
    proxy's address, so the refusal must name the target. The proxy needs no listener:
    the guard refuses a loopback proxy before connecting, so a refusal naming the proxy is
    what a proxy-honouring client produces.
    """
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:3128")

    async def get_async(client: httpx.AsyncClient) -> None:
        async with client:
            await client.get("https://10.0.0.1/")

    client = factory(timeout=2.0)
    with pytest.raises(SsrfError, match=re.escape("refusing to dial '10.0.0.1'")):
        if isinstance(client, httpx.AsyncClient):
            asyncio.run(get_async(client))
        else:
            with client:
                client.get("https://10.0.0.1/")
