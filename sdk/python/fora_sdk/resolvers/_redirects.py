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
- a ``Location`` that carries credentials is refused, when the send follows redirects, with
  an ``httpx.RequestError`` caused by the ``redirect_refused`` refusal. A send that does not
  follow gets the 3xx, as in Go and TypeScript. httpx does not pass its follow setting to the
  hook, so :class:`PolicyClient`'s ``send`` puts it in a context variable the hook reads; a
  context variable, so each thread and each asyncio task sees its own send's setting.

``send`` also gives httpx's refusal of the redirect past ``max_redirects`` (``TooManyRedirects``)
the ``redirect_refused`` refusal as its cause, and its refusal of a URL whose scheme it has no
transport for (``UnsupportedProtocol``) the ``scheme_refused`` refusal.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any

import httpx

from fora_sdk.resolvers import _ssrf

if TYPE_CHECKING:
    from collections.abc import Iterator

    from fora_sdk.refusal import RefusalError

#: Whether the send under way follows redirects. A hook that runs outside a send of these
#: clients refuses a credentialed ``Location``: the default fails closed.
_FOLLOWING: ContextVar[bool] = ContextVar("fora_sdk_resolvers_following", default=True)

_CREDENTIALS = "a redirect carrying credentials"


def vet_answer(response: httpx.Response) -> None:
    """The response hook: the three rules of the module docstring, on one answer."""
    if response.headers.get("Location") == "":
        del response.headers["Location"]
    if not response.has_redirect_location:
        return
    request = response.request
    try:
        target = request.url.join(response.headers["Location"])
    except httpx.InvalidURL as exc:
        message = f"invalid URL in a redirect's Location: {exc}"
        raise httpx.RemoteProtocolError(message, request=request) from _ssrf.malformed_url(exc)
    if target.userinfo and _FOLLOWING.get():
        raise httpx.RequestError(
            f"refusing {_CREDENTIALS}", request=request
        ) from _ssrf.redirect_refusal(_CREDENTIALS)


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


def _refusal(exc: httpx.HTTPError, cap: int) -> RefusalError | None:
    """The refusal that gives httpx's own refusal ``exc`` its token, or None."""
    if isinstance(exc, httpx.TooManyRedirects):
        return _ssrf.redirect_refusal(f"more than {cap} redirects")
    scheme = exc.request.url.scheme
    return _ssrf.scheme_refusal(scheme) if scheme else None


@contextmanager
def _policy(client: httpx.Client | httpx.AsyncClient, follow_redirects: Any) -> Iterator[None]:
    """Around one send of ``client``: the follow setting for the hook, and the token for
    httpx's own refusal of the send."""
    token = _FOLLOWING.set(_follows(client, follow_redirects))
    try:
        yield
    except (httpx.TooManyRedirects, httpx.UnsupportedProtocol) as exc:
        refusal = _refusal(exc, client.max_redirects)
        if refusal is None:
            raise
        raise exc from refusal
    finally:
        _FOLLOWING.reset(token)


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
        with _policy(self, follow_redirects):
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
        with _policy(self, follow_redirects):
            return await super().send(request, follow_redirects=follow_redirects, **kwargs)
