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
    as_call_error,
)
from ._read import (
    bounded_chunks,
    refuse_unrequested_encoding,
    require_dialable_scheme,
    rpc_headers,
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

    A client the SDK built is closed with it; one a caller injected is theirs to close.
    ``verify`` replaces the TLS roots (certifi's by default) of the home leg, the guarded leg
    (offer-derived calls, delivery fetch) and the default requirements reader. None reads a
    trust, proxy or guard variable.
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
        # An injected client carries BOTH legs: a caller that replaced the transport
        # replaced it, and quietly routing half the calls somewhere else would make the
        # injection a lie.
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
        # The scheme, before the transport — which an injected client replaces. Only the
        # guarded legs: the configured home Exchange is the operator's own address.
        if plan.guarded:
            require_dialable_scheme(plan.op, plan.url)
        http = self._guarded if plan.guarded else self._http
        try:
            async with http.stream(
                "POST",
                plan.url,
                content=plan.body,
                headers=rpc_headers(plan),
                timeout=plan.timeout,
                follow_redirects=False,
            ) as response:
                refuse_unrequested_encoding(plan.op, response)
                read = bounded_chunks(plan.op, plan.max_bytes, response)
                async for chunk in response.aiter_bytes():
                    read.add(chunk)
                return Answer(response.status_code, read.text(), response.headers)
        except httpx.HTTPError as exc:
            raise as_call_error(plan.op, exc) from exc
        except _ssrf.SsrfError as exc:
            # The guard's refusal is an OSError, not an httpx error, so it would otherwise
            # escape untyped and break the contract this package states.
            #
            # UNREACHABLE, not NOT_SENT, because that is what the oracle answers: in Go the
            # same refusal comes out of the RoundTripper, so the client reads it as a dial
            # that did not happen — measured, not assumed. Nothing was sent either way, and
            # a caller who retries gets the identical refusal.
            raise CallError(CallErrorKind.UNREACHABLE, plan.op, cause=str(exc)) from exc
