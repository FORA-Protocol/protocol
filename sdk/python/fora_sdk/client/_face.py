"""What the async verbs share: the config, the two transports and the send.

Split from :mod:`fora_sdk.client`, which holds the clients built on it.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import httpx

from fora_sdk._trust import plain_async_client
from fora_sdk.resolvers import _ssrf, guarded_async_client

from . import _defaults, _planning
from ._call import (
    Answer,
)
from ._read import (
    bounded_chunks,
    refuse_unrequested_encoding,
    require_dialable_scheme,
    rpc_failure,
    rpc_stream_args,
)
from .errors import CallError, CallErrorKind

if TYPE_CHECKING:
    import ssl

    from ._planning import ClientConfig


class _Face:
    """What the async verbs share: the config, the two transports and the send.

    TWO transports, mirroring the Go client. The configured home Exchange and the Broker
    are reached over a plain one — an operator that points the SDK at a private origin
    chose that address. The offer-derived legs get an address-guarded one, because there
    the caller named a domain, a manifest named the endpoint, and a signed call now goes
    wherever that pointed. Sharing one guarded client for everything looked safer and was
    not: it refused a home Exchange Go and TypeScript reach, and injecting a client to get
    that back disarmed the guard on the leg that needed it.

    A client passed as ``http`` carries every leg, used as given and closed by whoever built
    it. It is the caller's responsibility, and the https check of every leg that signs, the
    delivery fetch included, runs above it (AGENTS.md, "SDK code"). ``verify`` sets the TLS roots
    (certifi's by default) of the clients this face builds: the home leg, the guarded leg
    (which the delivery fetch shares) and the default requirements reader; none reads a
    trust, proxy or switch variable.
    """

    def __init__(
        self,
        config: ClientConfig,
        *,
        http: httpx.AsyncClient | None = None,
        verify: ssl.SSLContext | None = None,
    ) -> None:
        self._owns = http is None
        self._http = (
            http if http is not None else plain_async_client(verify, follow_redirects=False)
        )
        # An injected client carries BOTH legs, as the class docstring says.
        self._guarded = (
            self._http
            if not self._owns
            else guarded_async_client(verify=verify, follow_redirects=False)
        )
        self._config, self._owned = _defaults._with_defaults(config, verify)
        #: The requirements reader's transport when this client built it; kept by name
        #: because a test proves it is closed with the client.
        self._requirements_http = self._owned.requirements

    async def aclose(self) -> None:
        """Close the transports this client built. An injected one is left alone."""
        # Independent of the RPC legs above: this client is built here whenever the
        # caller injected no reader, whether or not it injected an RPC transport, so it
        # is closed on its own terms rather than behind that ownership question.
        self._owned.close()
        if not self._owns:
            return
        await self._http.aclose()
        if self._guarded is not self._http:
            await self._guarded.aclose()

    async def __aenter__(self) -> _Face:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    def _refuse_if_closed(self, op: str) -> None:
        """A call on a client that has been closed is the caller's own mistake, and it is
        still a call that did not happen — so it is reported the way every other one is.
        httpx raises a bare RuntimeError here, which is not a failure this package says it
        raises."""
        if self._http.is_closed or self._guarded.is_closed:
            raise CallError(CallErrorKind.NOT_SENT, op, cause="the client has been closed")

    async def _send(self, plan: _planning.Plan) -> Answer:
        """Send one RPC and read its answer under the cap.

        Streamed, so the cap bounds the READ. httpx buffers a whole response before
        ``.content`` exists and decompresses on the way, so a check afterwards measures an
        allocation that already happened — two hundred kilobytes of gzip reach two hundred
        megabytes before it could fire. These peers include one an offer named.
        """
        self._refuse_if_closed(plan.op)
        # The scheme, before the transport, which an injected client replaces: every leg
        # signs, and a signature never goes out over plaintext. The address of the home
        # Exchange stays the operator's own; only the scheme is held to https.
        require_dialable_scheme(plan.op, plan.url)
        http = self._guarded if plan.guarded else self._http
        try:
            async with http.stream("POST", plan.url, **rpc_stream_args(plan)) as response:
                refuse_unrequested_encoding(plan.op, response)
                read = bounded_chunks(plan.op, plan.max_bytes, response)
                async for chunk in response.aiter_bytes():
                    read.add(chunk)
                return Answer(response.status_code, read.text(), response.headers)
        except (httpx.HTTPError, _ssrf.SsrfError) as exc:
            raise rpc_failure(plan.op, exc) from exc
