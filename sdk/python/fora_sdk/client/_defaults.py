"""The defaults a client fills in when it is built, and the transports it then owns.

Both faces of every client call :func:`_with_defaults` from their constructor, so a
default that needs a transport is built once per client, and closed with it.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from fora_sdk.resolvers import WellKnownRequirementsReader, guarded_client

if TYPE_CHECKING:
    import ssl

    import httpx

    from ._planning import ClientConfig


@dataclass(frozen=True)
class _Owned:
    """The transports a client built for the defaults it filled in, and so must close."""

    requirements: httpx.Client | None = None

    def close(self) -> None:
        if self.requirements is not None:
            self.requirements.close()


def _with_defaults(
    config: ClientConfig, verify: ssl.SSLContext | None
) -> tuple[ClientConfig, _Owned]:
    """Fill in the default requirements reader ONCE, on a guarded client trusting the
    client's ``verify``, and report the transport that came with it.

    Both client facades call this from their constructor, which is the tier Go resolves
    the same defaults at. Per CALL it would build an SSRF-guarded httpx client for every
    registration and close none of them; per CLIENT it is one pooled transport, with an
    owner that can close it.

    The caller's config is never mutated — a caller may hold it, reuse it across
    clients, or read it back — so the filled-in default rides on a copy. The second
    return is the transport this client OWNS: none for a seam the caller injected,
    because then the transport inside it is theirs.

    The bounds are checked again here, whatever the caller assigned to a field since the
    config was built, so no client holds a timeout or a cap that removes itself.
    """
    config.check_limits()
    requirements: httpx.Client | None = None
    if config.registration_requirements is None:
        requirements = guarded_client(verify=verify)
        config = replace(
            config, registration_requirements=WellKnownRequirementsReader(http=requirements)
        )
    return config, _Owned(requirements=requirements)
