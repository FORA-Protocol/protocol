"""What the shared corpus does not carry about the endpoint resolver's DEFAULT client.

Which outcome the default gives for a loopback, private or link-local address and for plain
http is pinned by ``resolver-default-vectors.json``, which the Go oracle emits and the
TypeScript suite replays (``resolver-defaults.parity.test.ts``). This port has no replay of
it: a row's ``allow_insecure`` column asks for the ``ALLOW_INSECURE`` switch, which no new
test may depend on. The cases here are the ones that corpus does not express: a host NAME
that resolves to a reserved address, IPv4 and IPv6, rather than an IP literal; an injected
client used exactly as given; and the default built once per resolver rather than per
resolve. TypeScript pins the same three cases in
``resolvers-wellknown-endpoint-guarded-default.test.ts`` and
``resolvers-wellknown-endpoint-default-transport.test.ts``.

Nothing in the SDK or the standard library is replaced. The run's hosts file maps each
reserved name (the ``reserved_name`` fixture) to its reserved address and no peer
listens there, and the fixture first shows that the name resolves to that address, so the
refusal is the guard's answer to a reserved address and not to a name that does not
resolve. The once-per-resolver case counts connections at a peer that keeps them open: a
default built per resolve would dial a new connection each time.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from harness.origin import PooledOrigin, manifest

from fora_sdk.resolvers import (
    DirectoryUnavailableError,
    EndpointRefusedError,
    SsrfError,
    WellKnownEndpointResolver,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.clients import ClientFactory
    from harness.origin import Origin
    from harness.peers import ReservedName


def _guard_refusal(resolve: Callable[[], object]) -> SsrfError:
    """The guard refusal a resolve ends in: a DirectoryUnavailableError (a failed read,
    the only retryable exit) caused by the guarded client's SsrfError, so a refusal for
    any other reason does not pass."""
    with pytest.raises(DirectoryUnavailableError) as excinfo:
        resolve()
    cause = excinfo.value.__cause__
    assert isinstance(cause, SsrfError), f"refused for another reason: {cause!r}"
    return cause


def test_refuses_an_exchange_whose_name_resolves_to_a_reserved_address(
    reserved_name: ReservedName,
) -> None:
    # The default https scheme, so only the address guard can refuse.
    r = WellKnownEndpointResolver()
    refusal = _guard_refusal(lambda: r.resolve_endpoint(reserved_name.name))
    # The generic refusal: it names the host, never the address it resolved to.
    assert reserved_name.name in str(refusal)
    assert reserved_name.address not in str(refusal)


def test_uses_an_injected_client_exactly_as_given(
    origin: Origin, own_client: ClientFactory
) -> None:
    # No trust parameter is given, so the default client would refuse the origin's
    # certificate, which no default store holds: only the injected client, which trusts
    # the test CA and is used as given, can reach it.
    endpoint = f"{origin.url}/fora.v1.ExchangeService"
    origin.manifest(manifest(endpoint))
    seen: list[str] = []
    client = own_client(origin)
    client.event_hooks["request"].append(lambda request: seen.append(str(request.url)))
    r = WellKnownEndpointResolver(http=client)
    assert r.resolve_endpoint(origin.host) == endpoint
    assert seen == [f"{origin.url}/.well-known/fora.json"]


def test_an_httpx_client_is_built_once_per_resolver_not_per_resolve(
    origins: Callable[..., Origin],
) -> None:
    """The default client holds a connection pool, so a default built per resolve would dial
    a new connection each time. A refusal is never cached, so each of the resolves below goes
    back to the transport, and the peer sees fewer connections than resolves."""
    origin = origins(PooledOrigin)
    resolves = 6
    origin.manifest(manifest("https://cdn.other.example/fora.v1.ExchangeService"))
    r = WellKnownEndpointResolver(verify=origin.trust)
    for _ in range(resolves):
        with pytest.raises(EndpointRefusedError):
            r.resolve_endpoint(origin.host)
    assert len(origin.requests) == resolves, "every resolve reached the peer"
    assert origin.connections < resolves
