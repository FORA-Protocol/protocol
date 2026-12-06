"""The redirect policy of the clients the resolvers build.

Those are :func:`~fora_sdk.resolvers.guarded_client`,
:func:`~fora_sdk.resolvers.guarded_async_client` and the plain client of the well-known key
resolver.

httpx follows the redirects; this module adds what httpx does not do and gives its own
refusals their reason tokens, so the three SDKs report the same token for a redirect that
breaks one rule. The protocol says what is checked, not in what order, so a redirect that
breaks two rules may be refused by either. A response hook runs on every answer of a chain,
before httpx reads its ``Location`` (``event_hooks["response"]``, which httpx runs ahead of
its redirect step):

- an empty ``Location`` names no target, so it is removed and the 3xx is the answer, as Go's
  net/http and the TypeScript redirect step answer it (httpx would follow it to the same URL
  until its cap);
- a ``Location`` httpx cannot parse is refused with httpx's own ``RemoteProtocolError``,
  caused by the ``malformed_url`` refusal; httpx parses it whether or not it follows it, so
  so does the hook;
- a ``Location`` that carries credentials is refused, when the send follows redirects, with
  an ``httpx.RequestError`` caused by the ``redirect_refused`` refusal;
- a ``Location`` whose scheme is not https is refused, when the send follows redirects, with
  the scheme refusal, ``scheme_refused``, as Go's ``SSRFCheckRedirect`` and the TypeScript
  redirect step refuse it. httpx alone would follow ``http``, ``ws`` and ``wss``.

The document reads (:mod:`fora_sdk.resolvers._fetch`) send with ``follow_redirects=False``
and take every hop through the same two checks, :func:`parse_location` and
:func:`vet_target`, so a client the caller supplies gets the verdicts these clients give.

A send that does not follow gets the 3xx, as in Go and TypeScript. httpx does not pass its
follow setting to the hook, so :class:`PolicyClient`'s ``send`` puts it in a context variable
the hook reads; a context variable, so each thread and each asyncio task sees its own send's
setting.

``send`` refuses a request whose scheme is not https with the scheme refusal, as the
TypeScript reads refuse one, and gives httpx's refusal of the redirect past ``max_redirects``
(``TooManyRedirects``) the ``redirect_refused`` refusal as its cause. ``max_redirects`` is
the shared cap, :data:`~fora_sdk.resolvers._ssrf.MAX_REDIRECTS`, or less: a client refuses a
larger value, at construction and when one is assigned later.

The hook stays first however a client's hooks are set: when it is built with
``event_hooks``, and when a new mapping is assigned to its ``event_hooks`` later. A change
made in place to the lists the client returns is the caller's own.
"""

from __future__ import annotations

import inspect
from contextlib import contextmanager
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any, cast

import httpx

from fora_sdk.resolvers import _ssrf

if TYPE_CHECKING:
    from collections.abc import Callable, Generator

#: Whether the send under way follows redirects. A hook that runs outside a send of these
#: clients applies every rule to every redirect: the default fails closed.
_FOLLOWING: ContextVar[bool] = ContextVar("fora_sdk_resolvers_following", default=True)

_CREDENTIALS = "a redirect carrying credentials"


def _malformed_location(request: httpx.Request, exc: httpx.InvalidURL) -> httpx.RemoteProtocolError:
    """The error of a redirect whose ``Location`` gives no request: one the hook cannot
    parse, or one httpx cannot build the next hop from. The caller raises it from the
    ``malformed_url`` refusal of ``exc``."""
    return httpx.RemoteProtocolError(
        f"invalid URL in a redirect's Location: {exc}", request=request
    )


def parse_location(request: httpx.Request, location: str) -> httpx.URL:
    """The URL a redirect's ``Location`` names, joined to the URL of ``request``, or the
    ``malformed_url`` refusal, caused by httpx's own, raised as httpx's error."""
    try:
        return request.url.join(location)
    except httpx.InvalidURL as exc:
        raise _malformed_location(request, exc) from _ssrf.malformed_url(exc)


def vet_target(request: httpx.Request, target: httpx.URL) -> None:
    """Refuse a redirect ``target`` that carries credentials (``redirect_refused``) or is
    not https (``scheme_refused``). A redirect that leaves https is refused with the rest."""
    if target.userinfo:
        raise httpx.RequestError(
            f"refusing {_CREDENTIALS}", request=request
        ) from _ssrf.redirect_refusal(_CREDENTIALS)
    _ssrf.require_https(target.scheme)


def vet_answer(response: httpx.Response) -> None:
    """The response hook: the rules of the module docstring, on one answer."""
    if response.headers.get("Location") == "":
        del response.headers["Location"]
    if not response.has_redirect_location:
        return
    request = response.request
    target = parse_location(request, response.headers["Location"])
    if _FOLLOWING.get():
        vet_target(request, target)


async def _vet_answer_async(response: httpx.Response) -> None:
    """:func:`vet_answer` as the async client awaits a hook."""
    vet_answer(response)


#: httpx's own ``event_hooks`` property, whose setter the two clients wrap. The sync and the
#: async client inherit the one property from httpx's base client.
_EVENT_HOOKS = inspect.getattr_static(httpx.Client, "event_hooks")


def _policy_first(hooks: dict[str, list[Any]], hook: Any) -> dict[str, list[Any]]:
    """``hooks`` with ``hook`` first among the response hooks, ahead of the caller's own, and
    nowhere else, so assigning a client's own hooks back adds no second copy."""
    rest = [h for h in hooks.get("response", []) if h is not hook]
    return {**hooks, "response": [hook, *rest]}


def _hooked(kwargs: dict[str, Any], hook: Any) -> dict[str, Any]:
    """``kwargs`` with ``hook`` first among the response hooks, ahead of the caller's own."""
    hooks = dict(kwargs.pop("event_hooks", None) or {})
    return {**kwargs, "event_hooks": _policy_first(hooks, hook)}


def _follows(client: httpx.Client | httpx.AsyncClient, follow_redirects: Any) -> bool:
    """Whether a send with ``follow_redirects`` follows: the client's own setting by default."""
    if follow_redirects is httpx.USE_CLIENT_DEFAULT:
        return client.follow_redirects
    return bool(follow_redirects)


@contextmanager
def _policy(
    client: httpx.Client | httpx.AsyncClient, request: httpx.Request, follow_redirects: Any
) -> Generator[None]:
    """Around one send of ``client``: the scheme of the request, the follow setting for the
    hook, the token of httpx's own refusal of the redirect past the cap, and the refusal of
    a Location httpx cannot build a request from."""
    _ssrf.require_https(request.url.scheme)
    token = _FOLLOWING.set(_follows(client, follow_redirects))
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
        _FOLLOWING.reset(token)


class _PolicyHooks:
    """What both policy clients share: their ``event_hooks`` is httpx's own, except that
    assigning a new mapping keeps the client's policy hook first, and their
    ``max_redirects`` can be lowered but never raised above the shared cap."""

    _max_redirects: int

    def _policy_hook(self) -> Callable[..., Any]:
        """The hook the client keeps first: :func:`vet_answer`, or its async twin."""
        raise NotImplementedError

    @property
    def event_hooks(self) -> dict[str, list[Callable[..., Any]]]:
        hooks: dict[str, list[Callable[..., Any]]] = _EVENT_HOOKS.fget(cast("httpx.Client", self))
        return hooks

    @event_hooks.setter
    def event_hooks(self, event_hooks: dict[str, list[Callable[..., Any]]]) -> None:
        _EVENT_HOOKS.fset(
            cast("httpx.Client", self), _policy_first(event_hooks, self._policy_hook())
        )

    @property
    def max_redirects(self) -> int:
        return self._max_redirects

    @max_redirects.setter
    def max_redirects(self, value: int) -> None:
        """Set the redirect cap, refusing a value above the shared cap: ``TypeError`` for
        one that is not an integer (a ``nan`` would never trip), ``ValueError`` above it."""
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"max_redirects must be an int, not {type(value).__name__}")
        if value > _ssrf.MAX_REDIRECTS:
            raise ValueError(
                f"max_redirects {value} is above the cap of {_ssrf.MAX_REDIRECTS} redirects"
            )
        self._max_redirects = value


class PolicyClient(_PolicyHooks, httpx.Client):
    """An ``httpx.Client`` with the redirect policy of the module docstring."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**_hooked(kwargs, self._policy_hook()))

    def _policy_hook(self) -> Callable[..., Any]:
        return vet_answer

    def send(
        self,
        request: httpx.Request,
        *,
        follow_redirects: Any = httpx.USE_CLIENT_DEFAULT,
        **kwargs: Any,
    ) -> httpx.Response:
        with _policy(self, request, follow_redirects):
            return super().send(request, follow_redirects=follow_redirects, **kwargs)


class AsyncPolicyClient(_PolicyHooks, httpx.AsyncClient):
    """The async twin of :class:`PolicyClient`."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**_hooked(kwargs, self._policy_hook()))

    def _policy_hook(self) -> Callable[..., Any]:
        return _vet_answer_async

    async def send(
        self,
        request: httpx.Request,
        *,
        follow_redirects: Any = httpx.USE_CLIENT_DEFAULT,
        **kwargs: Any,
    ) -> httpx.Response:
        with _policy(self, request, follow_redirects):
            return await super().send(request, follow_redirects=follow_redirects, **kwargs)
