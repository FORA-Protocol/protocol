"""require_revocation fails closed on an UNEVALUATED revocation channel.

Port of the Go oracle's TestWBAKeyResolver_RequireRevocationUnevaluated. A
directory that declares a revocation_url whose snapshot never lands (here:
cross-host, so the host-anchor guard refuses the poll) leaves revocation
UNEVALUATED. The default best-effort mode still resolves the key; the
require_revocation mode fails closed with RevocationUnevaluatedError — DISTINCT
from KeyRevokedError ("evaluated and revoked").
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from harness.clocks import ANCHOR, HOUR
from harness.origin import revocations, wba_directory, wba_jwk

from fora_sdk import WBAKeyResolverOptions
from fora_sdk.resolvers import (
    KeyRevokedError,
    RevocationUnevaluatedError,
    WBAKeyResolver,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import Any

    from harness.clocks import Clock
    from harness.keys import Keys
    from harness.origin import Origin


def test_require_revocation_unevaluated_fails_closed(
    origin: Origin,
    origins: Callable[..., Origin],
    own_client: Callable[..., Any],
    keys: Keys,
    clock: Clock,
) -> None:
    key = keys("require-revocation")

    # A revocation host the resolver must NOT follow: it declares the key as
    # revoked, but sits on a different host than the directory, so the anchor
    # guard refuses the poll and no snapshot ever lands.
    evil = origins()
    evil.revocations(revocations(ANCHOR, [key.thumbprint]))
    origin.directory(
        wba_directory(
            [wba_jwk(key.x, ANCHOR - HOUR, ANCHOR + HOUR)],
            revocation_url=evil.revocation_url(),  # cross-host → not anchored
        )
    )

    # Default (best-effort): resolves despite the unevaluated revocation channel.
    best = WBAKeyResolver(WBAKeyResolverOptions(http=own_client(origin), now=clock.now))
    assert best.resolve(key.thumbprint, origin.url) == key.public

    # require_revocation: fail closed — revocation_url declared, no snapshot.
    strict = WBAKeyResolver(
        WBAKeyResolverOptions(http=own_client(origin), now=clock.now, require_revocation=True)
    )
    with pytest.raises(RevocationUnevaluatedError) as excinfo:
        strict.resolve(key.thumbprint, origin.url)
    # Unevaluated must be DISTINCT from revoked.
    assert not isinstance(excinfo.value, KeyRevokedError)
