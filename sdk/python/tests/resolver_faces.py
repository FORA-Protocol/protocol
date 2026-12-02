"""How the Python suites call the resolver faces through the public API.

``HOST_FACES`` is the one table of the faces that read a host another party named, by the
name the Go corpora give them (resolver-default-vectors.json and
deprecated-option-vectors.json). Each entry calls the face with the host and the keyword
arguments a row sets: an injected ``http`` client, the deprecated ``scheme`` or ``port``,
an ``allow`` overlay. A row that sets nothing calls the face as a caller injecting nothing
does, and only an argument the row sets is passed, so a deprecated argument warns only
when a row names it.

``fetch_once`` runs one offer-directory fetch to completion through the async face, for
every suite that needs the result of a ``DirectoryFetch`` outside a coroutine.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from client_harness import ASYNC_FACE

from fora_sdk.resolvers import (
    WellKnownEndpointResolver,
    WellKnownRequirementsReader,
    create_wba_offer_directory_fetch,
    read_manifest,
    read_wba_directory,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from wire.models import WBAFile

    from fora_sdk.resolvers import DirectoryFetch


def fetch_once(fetch: DirectoryFetch, domain: str) -> WBAFile | None:
    """What one call of ``fetch`` for ``domain`` returns, run to completion under the async
    face (``client_harness.ASYNC_FACE``), typed as the fetch's result."""
    result: WBAFile | None = ASYNC_FACE.run(fetch(domain))
    return result


HOST_FACES: dict[str, Callable[..., object]] = {
    "manifest_reader": read_manifest,
    "wba_directory_reader": read_wba_directory,
    "wellknown_endpoint_resolver": lambda host, **options: WellKnownEndpointResolver(
        **options
    ).resolve_endpoint(host),
    "registration_requirements_reader": lambda host, **options: WellKnownRequirementsReader(
        **options
    ).resolve_registration_requirements(host),
    "offer_directory_fetch": lambda host, **options: fetch_once(
        create_wba_offer_directory_fetch(**options), host
    ),
}
