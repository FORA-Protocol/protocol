"""The redirect policy of the clients the resolvers build.

Those are :func:`~fora_sdk.resolvers.guarded_client`,
:func:`~fora_sdk.resolvers.guarded_async_client` and
:func:`~fora_sdk.resolvers.default_client`.

httpx follows the redirects; this module adds what httpx does not do and gives its own
refusals their reason tokens, so the three SDKs report the same token for the same
redirect. A response hook runs on every answer of a chain, before httpx reads its
``Location`` (``event_hooks["response"]``, which httpx runs ahead of its redirect step):

- an empty ``Location`` names no target, so it is removed and the 3xx is the answer, as Go's
  net/http and the TypeScript redirect step answer it (httpx would follow it to the same URL
  until its cap);
- a ``Location`` httpx cannot parse is refused with httpx's own ``RemoteProtocolError``,
  caused by the ``malformed_url`` refusal; httpx parses it whether or not it follows it, so
  so does the hook;
- the redirect past ``max_redirects`` is left to httpx, which refuses it before a dial, so
  the cap decides that hop's token, as in Go and TypeScript;
- a ``Location`` that carries credentials is refused, when the send follows redirects, with
  an ``httpx.RequestError`` caused by the ``redirect_refused`` refusal;
- a ``Location`` whose scheme is not http or https, or that steps down from https to
  plaintext http (an on-path party could then answer for the origin), is refused, when the
  send follows redirects, with the scheme refusal, ``scheme_refused``, as Go's
  ``SSRFCheckRedirect`` and the TypeScript redirect step refuse it. httpx alone would follow
  ``ws`` and ``wss`` as http.

A send that does not follow gets the 3xx, as in Go and TypeScript. httpx does not pass its
follow setting or its count of redirects to the hook, so :class:`PolicyClient`'s ``send``
puts both in a context variable the hook reads; a context variable, so each thread and each
asyncio task sees its own send's.

``send`` refuses a request whose scheme is not http or https with the scheme refusal, as the
TypeScript reads refuse one, and gives httpx's refusal of the redirect past ``max_redirects``
(``TooManyRedirects``) the ``redirect_refused`` refusal as its cause.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import httpx

from fora_sdk.resolvers import _ssrf

if TYPE_CHECKING:
    from collections.abc import Iterator


@dataclass
class _Send:
    """The send under way: whether it follows redirects, and how many more it may follow."""

    following: bool
    redirects_left: int


#: The send under way. A hook that runs outside a send of these clients has none, and then
#: applies every rule to every redirect: the default fails closed.
_SEND: ContextVar[_Send | None] = ContextVar("fora_sdk_resolvers_send", default=None)

_CREDENTIALS = "a redirect carrying credentials"


#: The schemes these clients dial, on a request and on every redirect they follow.
_SCHEMES = ("http", "https")


def _malformed_location(request: httpx.Request, exc: httpx.InvalidURL) -> httpx.RemoteProtocolError:
    """The error of a redirect whose ``Location`` gives no request: one the hook cannot
    parse, or one httpx cannot build the next hop from. The caller raises it from the
    ``malformed_url`` refusal of ``exc``."""
    return httpx.RemoteProtocolError(
        f"invalid URL in a redirect's Location: {exc}", request=request
    )


def vet_answer(response: httpx.Response) -> None:
    """The response hook: the rules of the module docstring, on one answer."""
    if response.headers.get("Location") == "":
        del response.headers["Location"]
    if not response.has_redirect_location:
        return
    request = response.request
    try:
        target = request.url.join(response.headers["Location"])
    except httpx.InvalidURL as exc:
        raise _malformed_location(request, exc) from _ssrf.malformed_url(exc)
    send = _SEND.get()
    if send is not None:
        if not send.following:
            return
        send.redirects_left -= 1
        if send.redirects_left < 0:
            return
    if target.userinfo:
        raise httpx.RequestError(
            f"refusing {_CREDENTIALS}", request=request
        ) from _ssrf.redirect_refusal(_CREDENTIALS)
    steps_down = request.url.scheme == "https" and target.scheme == "http"
    if target.scheme not in _SCHEMES or steps_down:
        raise _ssrf.SchemeRefusedError(target.scheme)


async def _vet_answer_async(response: httpx.Response) -> None:
    """:func:`vet_answer` as the async client awaits a hook."""
    vet_answer(response)


def _hooked(kwargs: dict[str, Any], hook: Any) -> dict[str, Any]:
    """``kwargs`` with ``hook`` first among the response hooks, ahead of the caller's own."""
    hooks = dict(kwargs.pop("event_hooks", None) or {})
    hooks["response"] = [hook, *hooks.get("response", [])]
    return {**kwargs, "event_hooks": hooks}


def _follows(client: httpx.Client | httpx.AsyncClient, follow_redirects: Any) -> bool:
    """Whether a send with ``follow_redirects`` follows: the client's own setting by default."""
    if follow_redirects is httpx.USE_CLIENT_DEFAULT:
        return client.follow_redirects
    return bool(follow_redirects)


@contextmanager
def _policy(
    client: httpx.Client | httpx.AsyncClient, request: httpx.Request, follow_redirects: Any
) -> Iterator[None]:
    """Around one send of ``client``: the scheme of the request, the follow setting for the
    hook, with the number of redirects it may follow, the token of httpx's own refusal of the
    redirect past the cap, and the refusal of a Location httpx cannot build a request from."""
    if request.url.scheme not in _SCHEMES:
        raise _ssrf.SchemeRefusedError(request.url.scheme)
    token = _SEND.set(_Send(_follows(client, follow_redirects), client.max_redirects))
    try:
        yield
    except httpx.TooManyRedirects as exc:
        raise exc from _ssrf.redirect_refusal(f"more than {client.max_redirects} redirects")
    except httpx.InvalidURL as exc:
        # The request was built before the send, so httpx only meets a URL it cannot build
        # here when it builds a redirect's next hop from a Location the hook's parse
        # accepted (``https:<path>`` names no host, and httpx then cannot set one).
        raise _malformed_location(request, exc) from _ssrf.malformed_url(exc)
    finally:
        _SEND.reset(token)


class PolicyClient(httpx.Client):
    """An ``httpx.Client`` with the redirect policy of the module docstring."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**_hooked(kwargs, vet_answer))

    def send(
        self,
        request: httpx.Request,
        *,
        follow_redirects: Any = httpx.USE_CLIENT_DEFAULT,
        **kwargs: Any,
    ) -> httpx.Response:
        with _policy(self, request, follow_redirects):
            return super().send(request, follow_redirects=follow_redirects, **kwargs)


class AsyncPolicyClient(httpx.AsyncClient):
    """The async twin of :class:`PolicyClient`."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**_hooked(kwargs, _vet_answer_async))

    async def send(
        self,
        request: httpx.Request,
        *,
        follow_redirects: Any = httpx.USE_CLIENT_DEFAULT,
        **kwargs: Any,
    ) -> httpx.Response:
        with _policy(self, request, follow_redirects):
            return await super().send(request, follow_redirects=follow_redirects, **kwargs)
