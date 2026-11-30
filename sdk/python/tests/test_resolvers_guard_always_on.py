"""The guarded clients have no switch (mirror of sdk/go/resolvers/guardedclient_test.go).

``SKIP_SSRF`` and ``ALLOW_INSECURE`` once turned the two checks off for a whole process;
they are set here to prove nothing reads them any more. Through the public
``guarded_client`` and ``guarded_async_client``, every reserved address of the shared
address corpus is refused by the address check and a plaintext URL by the scheme check,
each asserted by its own reason, and a loopback origin standing in for the target records
that no connection was made. Nothing here needs a network: a refusal for the wrong reason
fails offline.
"""

from __future__ import annotations

import asyncio
import re
from typing import TYPE_CHECKING

import httpx
import pytest
from conftest import GO_RESOLVERS_TESTDATA, load_json
from dns_answers import answer_dns
from resolvers_harness import Origin

from fora_sdk import refusal_reason
from fora_sdk.resolvers import SsrfError, guarded_async_client, guarded_client

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

#: The environment variables that used to relax the guard.
RETIRED_SWITCHES = ("SKIP_SSRF", "ALLOW_INSECURE")

# Every reserved row of the shared corpus.
_RESERVED = [
    v["addr"]
    for v in load_json(GO_RESOLVERS_TESTDATA / "ssrf-address-vectors.json")["vectors"]
    if v["outcome"] != "accepted"
]


@pytest.fixture
def listener(monkeypatch: pytest.MonkeyPatch) -> Iterator[Origin]:
    for name in RETIRED_SWITCHES:
        monkeypatch.setenv(name, "true")
    served = Origin()
    try:
        yield served
    finally:
        served.close()


def _url_host(addr: str) -> str:
    """``addr`` as a URL writes it: a zone in an IPv6 literal the RFC 6874 way."""
    return addr.replace("%", "%25")


def _reserved_url(addr: str, port: int) -> str:
    # An IPv6 literal is bracketed.
    host = f"[{_url_host(addr)}]" if ":" in addr else addr
    return f"https://{host}:{port}/"


def _assert_address_refusal(exc: BaseException, addr: str) -> None:
    """``exc`` is the address check's refusal: it names the target as the URL wrote it,
    and carries no token."""
    assert isinstance(exc, SsrfError), f"{addr}: refused for another reason: {exc!r}"
    named = f"refusing to dial {_url_host(addr)!r}"
    assert named in str(exc), f"{addr}: not the address check: {exc}"
    assert refusal_reason(exc) == "", f"{addr}: the address check carries no token, got {exc!r}"


def _assert_scheme_refusal(exc: BaseException) -> None:
    """``exc`` is the scheme check's refusal, by its token."""
    assert refusal_reason(exc) == "scheme_refused", f"not the scheme check: {exc!r}"


def test_the_sync_client_relaxes_nothing(listener: Origin) -> None:
    """Every reserved row is refused for its address and a plaintext URL for its scheme.
    The plaintext URL names an address the address check also refuses, so only the token
    tells the two checks apart, and no case needs a network."""
    assert _RESERVED, "the address corpus has no reserved row"
    with guarded_client(timeout=2.0) as client:
        for addr in _RESERVED:
            with pytest.raises(SsrfError) as caught:
                client.get(_reserved_url(addr, listener.port))
            _assert_address_refusal(caught.value, addr)
        with pytest.raises(SsrfError) as caught:
            client.get(f"{listener.url}/")
        _assert_scheme_refusal(caught.value)
    assert listener.connections() == 0, "a refused target is never dialed"


def test_the_async_client_relaxes_nothing(listener: Origin) -> None:
    assert _RESERVED, "the address corpus has no reserved row"

    async def run() -> None:
        async with guarded_async_client(timeout=2.0) as client:
            for addr in _RESERVED:
                with pytest.raises(SsrfError) as caught:
                    await client.get(_reserved_url(addr, listener.port))
                _assert_address_refusal(caught.value, addr)
            with pytest.raises(SsrfError) as caught:
                await client.get(f"{listener.url}/")
            _assert_scheme_refusal(caught.value)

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
                with pytest.raises(SsrfError, match=re.escape(f"refusing to dial '{name}'")):
                    await client.get(f"https://{name}:{listener.port}/")

    with guarded_client(timeout=2.0) as client:
        for name in names:
            with pytest.raises(SsrfError, match=re.escape(f"refusing to dial '{name}'")):
                client.get(f"https://{name}:{listener.port}/")
    asyncio.run(run_async())
    # Each name was asked once by the sync client, then once by the async one.
    assert asked == names + names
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
