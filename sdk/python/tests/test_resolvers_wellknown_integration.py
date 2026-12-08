"""Integration suite (TDD red) for the ported STATIC, WELL-KNOWN-KEY, and
WELL-KNOWN-ENDPOINT resolver faces — mirroring sdk/go/helpers
keyresolver_test.go + endpointresolver_test.go 1:1, plus the skip-not-fail
JWKS matrix.

These faces are IO-bound, so every case reads from a real TLS origin (the ``origin``
fixture) over the peer network and asserts the resolved key/endpoint back out. Each
resolver trusts the origin's test CA through its ``verify=`` parameter and dials through
its own default client; only the clock is injected.

RED CONTRACT: the fetching faces + typed error classes live in
``fora_sdk.resolvers`` (IO kept OUT of ``fora_sdk.core`` so its httpx-ban guard
stays green) and DO NOT EXIST YET. The import below raises ModuleNotFoundError,
so the whole file is RED at collection until the next atom lands the faces — RED
on the missing faces, not on a fixture error.
"""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from harness.answers import Answer
from harness.bursts import Burst
from harness.clocks import ANCHOR, HOUR
from harness.origin import JWKS_PATH, ed25519_jwk, jwks, jwks_entry, manifest

# The static face already ships in fora_sdk.keyresolver; it is exercised here for
# parity with the Go static test.
from fora_sdk.keyresolver import StaticKeyResolver

# RED: fora_sdk.resolvers does not exist yet (TDD red). The typed error
# classes and the fetching faces are the ported public surface.
from fora_sdk.resolvers import (
    DirectoryUnavailableError,
    EndpointRefusedError,
    ManifestVersionRefusedError,
    NoEndpointError,
    WellKnownEndpointResolver,
    WellKnownKeyResolver,
)
from fora_sdk.wire import WellKnownPath

if TYPE_CHECKING:
    from harness.clients import ClientFactory
    from harness.clocks import Clock
    from harness.keys import Keys
    from harness.origin import Origin
    from harness.peers import PeerFactory


def test_static_key_resolver_hit_and_unknown_miss(keys: Keys) -> None:
    a = keys("a")
    b = keys("b")
    r = StaticKeyResolver({"a.v1": a.public})
    assert r.resolve("a.v1") == a.public
    # A plain unknown key is None (the fall-through miss), not an exception.
    assert r.resolve("missing") is None
    r.put("b.v1", b.public)
    assert r.resolve("b.v1") == b.public


def test_wellknown_key_fetch_then_cache(keys: Keys, origin: Origin) -> None:
    k = keys("k")
    origin.jwks(jwks([jwks_entry("ex.v1", k.x)]))
    r = WellKnownKeyResolver(origin.url_for("/keys.json"), ttl=HOUR, verify=origin.trust)
    assert r.resolve("ex.v1") == k.public
    # Cached: no second fetch.
    assert r.resolve("ex.v1") == k.public
    assert origin.hits(JWKS_PATH) == 1
    # Unknown kid within the cache is None and does not refetch.
    assert r.resolve("nope") is None
    assert origin.hits(JWKS_PATH) == 1


def test_wellknown_key_ttl_refresh(keys: Keys, origin: Origin, clock: Clock) -> None:
    k = keys("k")
    origin.jwks(jwks([jwks_entry("ex.v1", k.x)]))
    r = WellKnownKeyResolver(
        origin.url_for("/keys.json"), ttl=timedelta(minutes=1), now=clock.now, verify=origin.trust
    )
    assert r.resolve("ex.v1") == k.public
    clock.set(ANCHOR + timedelta(minutes=2))  # expire the cache
    assert r.resolve("ex.v1") == k.public
    assert origin.hits(JWKS_PATH) == 2


def test_wellknown_key_non200_raises_directory_unavailable(origin: Origin) -> None:
    origin.jwks(Answer.bytes(status=500))
    r = WellKnownKeyResolver(origin.url_for("/keys.json"), ttl=HOUR, verify=origin.trust)
    # An outage is a raised DirectoryUnavailableError (fail-closed halt),
    # DISTINCT from a None miss that a composite would treat as "unknown key,
    # fall through".
    with pytest.raises(DirectoryUnavailableError):
        r.resolve("ex.v1")


def test_wellknown_key_skips_malformed_entries_resolves_survivors(
    keys: Keys, origin: Origin
) -> None:
    # JWKS extraction is skip-not-fail — one malformed key must not kill the
    # whole publisher key set; survivors still resolve, bad entries become misses.
    good = keys("good")
    non_ed = keys("non-ed")
    origin.jwks(
        jwks(
            [
                ed25519_jwk(keys("no-kid").x),  # missing kid → skip
                # non-Ed25519 → skip
                {**jwks_entry("rsa.v1", non_ed.x), "kty": "RSA"},
                # bad-length x → skip
                jwks_entry("short.v1", "AAAA"),
                jwks_entry("good.v1", good.x),  # valid survivor
            ]
        )
    )
    r = WellKnownKeyResolver(origin.url_for("/keys.json"), ttl=HOUR, verify=origin.trust)
    assert r.resolve("good.v1") == good.public
    # Skipped entries are misses (None), NOT a raised parse failure.
    assert r.resolve("rsa.v1") is None
    assert r.resolve("short.v1") is None


# Every endpoint below is LATE-BOUND to the origin that serves it: an Exchange
# advertises ITSELF, so the value is not known until its server has an address.
# That is not test bookkeeping — it is the endpoint rule. An endpoint on any other
# host is one the resolver refuses to hand back, so a fixed exchange.example string
# served from another peer's port would exercise the refusal path rather than the
# behaviour each of these tests is about.
def test_endpoint_per_host_isolation(origin: Origin, peers: PeerFactory) -> None:
    a = origin
    b = peers("peer", type(origin))
    ep_a = f"{a.url}/fora.v1.ExchangeService"
    ep_b = f"{b.url}/fora.v1.ExchangeService"
    a.manifest(manifest(ep_a))
    b.manifest(manifest(ep_b))
    r = WellKnownEndpointResolver(ttl=HOUR, verify=a.trust)
    assert r.resolve_endpoint(a.host) == ep_a
    assert r.resolve_endpoint(b.host) == ep_b
    # Re-resolving A must never return B's endpoint — the cache is keyed per
    # host and B did not clobber A.
    assert r.resolve_endpoint(a.host) == ep_a


def test_endpoint_cache_hit(origin: Origin) -> None:
    ep = f"{origin.url}/fora.v1.ExchangeService"
    origin.manifest(manifest(ep))
    r = WellKnownEndpointResolver(ttl=HOUR, verify=origin.trust)
    assert r.resolve_endpoint(origin.host) == ep
    assert r.resolve_endpoint(origin.host) == ep
    assert origin.hits(WellKnownPath) == 1


def test_endpoint_ttl_refresh(origin: Origin, clock: Clock) -> None:
    ep = f"{origin.url}/fora.v1.ExchangeService"
    origin.manifest(manifest(ep))
    r = WellKnownEndpointResolver(ttl=timedelta(minutes=1), now=clock.now, verify=origin.trust)
    assert r.resolve_endpoint(origin.host) == ep
    clock.set(ANCHOR + timedelta(minutes=2))
    assert r.resolve_endpoint(origin.host) == ep
    assert origin.hits(WellKnownPath) == 2


def test_endpoint_non200_raises_directory_unavailable(origin: Origin) -> None:
    origin.manifest(Answer.bytes(status=503))
    r = WellKnownEndpointResolver(verify=origin.trust)
    with pytest.raises(DirectoryUnavailableError):
        r.resolve_endpoint(origin.host)


def test_endpoint_decode_failure_raises_directory_unavailable(origin: Origin) -> None:
    origin.manifest(Answer.bytes(b"{not json", headers={"content-type": "application/json"}))
    r = WellKnownEndpointResolver(verify=origin.trust)
    with pytest.raises(DirectoryUnavailableError):
        r.resolve_endpoint(origin.host)


def test_wellknown_key_is_not_gated_on_a_manifest_version(keys: Keys, origin: Origin) -> None:
    """The manifest version gate belongs to the two MANIFEST faces, and this is not one
    of them. A key document is a plain JWK Set: it carries no ``WellKnownManifest.ver``,
    and one that happens to carry a ``ver`` those faces would refuse still resolves
    keys. Pins that decision — gating the key face fails here."""
    k = keys("k")
    for ver_member in ({}, {"ver": "2.0"}, {"ver": 1}):
        origin.jwks({**ver_member, **jwks([jwks_entry("ex.v1", k.x)])})
        r = WellKnownKeyResolver(origin.url_for("/keys.json"), ttl=HOUR, verify=origin.trust)
        assert r.resolve("ex.v1") == k.public, ver_member


def test_endpoint_non_string_version_is_refused_as_a_verdict(origin: Origin) -> None:
    """A ``ver`` that is not a JSON string is refused as absent — a VERDICT, the
    answer Go and TS give — not a decode failure the client would retry."""
    ep = f"{origin.url}/fora.v1.ExchangeService"
    r = WellKnownEndpointResolver(verify=origin.trust)
    for ver in (1, None, {"major": 1}):
        origin.manifest({"ver": ver, "role": "ROLE_EXCHANGE", "endpoint": ep})
        with pytest.raises(ManifestVersionRefusedError):
            r.resolve_endpoint(origin.host)


def test_endpoint_missing_field_raises_no_endpoint(origin: Origin) -> None:
    origin.manifest(manifest(None))  # valid manifest, no endpoint
    r = WellKnownEndpointResolver(verify=origin.trust)
    # NoEndpointError must be DISTINCT from DirectoryUnavailableError: the
    # manifest was reachable and decoded, it simply advertises no endpoint.
    with pytest.raises(NoEndpointError):
        r.resolve_endpoint(origin.host)
    assert origin.hits(WellKnownPath) == 1


def test_wellknown_key_concurrent_refresh_singleflight(
    keys: Keys, origin: Origin, clock: Clock
) -> None:
    """A concurrent burst of cold resolves for one JWKS URL coalesces to exactly ONE
    upstream fetch (independent of burst size). The origin holds the leader's fetch on
    a gate; followers park on the resolver's refresh lock and, once the leader fills
    the cache, return the cached key without a second fetch.

    Guards the resolver's existing single-flight (WellKnownKeyResolver._refresh holds
    _lock and double-checks freshness) — the same shape asserted for Go and TS. RED if
    single-flight regresses: a burst of N cold resolves would drive N JWKS fetches.
    """
    k = keys("k")
    origin.jwks(jwks([jwks_entry("ex.v1", k.x)]))
    gate = origin.hold(JWKS_PATH)
    r = WellKnownKeyResolver(
        origin.url_for(JWKS_PATH), ttl=HOUR, now=clock.now, verify=origin.trust
    )

    burst = Burst(12, lambda: r.resolve("ex.v1"))
    burst.start()

    # The leader is parked in the origin holding the refresh lock; followers
    # coalesce behind it. Release only after the leader has arrived.
    gate.arrived.get(timeout=5)
    gate.opened.set()
    burst.join()

    assert burst.errors == [None] * burst.size
    assert burst.results == [k.public] * burst.size
    assert origin.hits(JWKS_PATH) == 1


# The WIRING half of the endpoint rule. Which endpoints the rule refuses is settled
# by the shared vectors (test_host_rule_parity.py and test_endpoint_vet_parity.py);
# what these cases pin is that the resolver actually asks — before it hands
# anything back, and before it caches.
def test_endpoint_on_an_unrelated_host_is_refused(origin: Origin) -> None:
    origin.manifest(manifest("https://cdn.other.example/fora.v1.ExchangeService"))
    r = WellKnownEndpointResolver(ttl=HOUR, verify=origin.trust)
    # A VERDICT, not a transport failure: the Exchange answered and the answer
    # is unusable, so a caller classifying retryability reads this as final.
    with pytest.raises(EndpointRefusedError):
        r.resolve_endpoint(origin.host)


def test_endpoint_carrying_credentials_is_refused_with_or_without_a_scheme(
    origin: Origin,
) -> None:
    r = WellKnownEndpointResolver(verify=origin.trust)
    for ep in (
        f"https://user:pass@{origin.host}/fora.v1.ExchangeService",
        # Schemeless. A plain URL parse reads "user" as the scheme and finds no
        # userinfo at all, while the anchor check recovers the host and matches
        # it — so this is the shape a rule that reads the reference twice lets
        # through.
        f"user:pass@{origin.host}/fora.v1.ExchangeService",
    ):
        origin.manifest(manifest(ep))
        with pytest.raises(EndpointRefusedError):
            r.resolve_endpoint(origin.host)


def test_a_refused_endpoint_is_not_cached(origin: Origin) -> None:
    origin.manifest(manifest("https://cdn.other.example/fora.v1.ExchangeService"))
    r = WellKnownEndpointResolver(ttl=HOUR, verify=origin.trust)
    with pytest.raises(EndpointRefusedError):
        r.resolve_endpoint(origin.host)
    # The Exchange fixes its manifest. A resolver that had cached the refused
    # value would keep refusing for the whole TTL.
    ep = f"{origin.url}/fora.v1.ExchangeService"
    origin.manifest(manifest(ep))
    assert r.resolve_endpoint(origin.host) == ep


def test_a_host_that_is_not_bare_never_reaches_the_network(origin: Origin) -> None:
    origin.manifest(manifest(f"{origin.url}/fora.v1.ExchangeService"))
    r = WellKnownEndpointResolver(verify=origin.trust)
    # The fetch URL is built by concatenation, so a smuggled path would choose
    # WHAT gets fetched. Refused before the network, so the origin is never hit.
    #
    # The refusal is the invalid-host fault, NOT EndpointRefusedError: the bad
    # value is the caller's argument, and no manifest was read to have a verdict
    # on.
    for bad in (f"{origin.host}/.well-known/evil.json", f"http://{origin.host}", ""):
        with pytest.raises(ValueError, match="not a usable host"):
            r.resolve_endpoint(bad)
    assert origin.hits(WellKnownPath) == 0


# The bare-host check is documented as running BEFORE the allow overlay and before
# the network. Three comments say so and nothing tested it: a resolver that ran the
# overlay first, or built the URL and dialled, would satisfy every other case here.
def test_a_host_that_is_not_bare_is_refused_before_the_overlay_and_the_network(
    origin: Origin, own_client: ClientFactory
) -> None:
    asked: list[str] = []
    origin.manifest({"endpoint": f"{origin.url}/v1"})

    def allow(host: str) -> bool:
        asked.append(host)
        return True

    r = WellKnownEndpointResolver(allow=allow, http=own_client(origin))
    with pytest.raises(ValueError, match="not a usable host"):
        r.resolve_endpoint("a.example/.well-known/evil.json")
    assert asked == []
    assert origin.requests == []
