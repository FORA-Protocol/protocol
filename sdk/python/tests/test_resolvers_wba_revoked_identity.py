"""``WBAKeyResolver.revoked`` finds the list it answers from by directory identity.

A snapshot is stored under the host a fetch spelled, and a caller may name the
same directory another way — an offer's bare exchange domain, an origin with
``:443`` written out, different letter case. Those name the same party under the
request-recipient identity rule, so they must reach the same list: matching the
spelling only would read a revoked key as unrevoked. A subdomain is a different
party and never borrows the list. Port of the Go
``TestRevokedMatchesTheDirectoryIdentity``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.clocks import ANCHOR
from harness.origin import REVOCATION_PATH, active_jwk, revocations, signed_directory, wba_directory

from fora_sdk import WBAKeyResolverOptions
from fora_sdk.resolvers import WBA_DIRECTORY_PATH, KeyRevokedError, WBAKeyResolver

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.answers import Request
    from harness.clocks import Clock
    from harness.keys import Keys
    from harness.origin import Origin

#: The two directories the resolver reads, by the host they are served under: each lists both
#: keys and revokes one of them, so a list that answered for the wrong directory would show.
_NAMED = "exchange.example"
_ADDRESS = "127.0.0.1:8443"


def _resolver(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> WBAKeyResolver:
    """A resolver that has read both directories, through a client that routes any host to
    the origin, as a user's own does; the snapshots are stored under the host each read
    spelled."""
    named, address = keys("named"), keys("address")
    revoked = {_NAMED: named.thumbprint, _ADDRESS: address.thumbprint}

    def host_of(request: Request) -> str:
        return (request.header("host") or "").lower()

    def directory(request: Request) -> Answer:
        host = host_of(request)
        document = wba_directory(
            [active_jwk(named.x), active_jwk(address.x)],
            revocation_url=f"https://{host}{REVOCATION_PATH}",
        )
        return signed_directory(document)(request)

    def revocation(request: Request) -> Answer:
        return Answer.json(revocations(ANCHOR, [revoked[host_of(request)]]))

    origin.route(WBA_DIRECTORY_PATH, directory)
    origin.route(REVOCATION_PATH, revocation)
    resolver = WBAKeyResolver(
        WBAKeyResolverOptions(http=own_client(origin, anywhere=True), now=clock.now)
    )
    for host, key in ((_NAMED, named), (_ADDRESS, address)):
        # The key the directory's own list revokes is refused: the list has been read.
        with pytest.raises(KeyRevokedError):
            resolver.resolve(key.thumbprint, f"https://{host}")
    return resolver


@pytest.mark.parametrize(
    "case",
    [
        ("named", "https://exchange.example", True),
        ("named", "exchange.example", True),
        ("named", "https://Exchange.EXAMPLE", True),
        ("named", "https://exchange.example:443", True),
        ("named", "exchange.example:443", True),
        ("named", "https://sub.exchange.example", False),
        ("named", "https://example", False),
        ("named", "https://exchange.example:8443", False),
        ("other", "https://exchange.example", False),
        ("address", "https://127.0.0.1:8443", True),
        ("address", "https://127.0.0.1:9443", False),
        ("named", "", False),
        ("", "https://exchange.example", False),
    ],
)
def test_revoked_matches_the_directory_identity(
    case: tuple[str, str, bool],
    origin: Origin,
    own_client: Callable[..., Any],
    keys: Keys,
    clock: Clock,
) -> None:
    key, directory, want = case
    resolver = _resolver(origin, own_client, keys, clock)
    key_id = keys(key).thumbprint if key else ""
    assert resolver.revoked(key_id, directory) is want
