"""The guarded clients have no switch (mirror of sdk/go/resolvers/guardedclient_test.go).

``SKIP_SSRF`` and ``ALLOW_INSECURE`` once turned the two checks off for a whole process;
they are set here to prove nothing reads them any more. Through the public
``guarded_client`` and ``guarded_async_client``, every refused row of the shared address
corpus is refused with the token the row records and a plaintext URL with
``scheme_refused``, and a loopback origin standing in for the target records that no
connection was made. This is the replay of the corpus's refused rows through the guarded
clients; its accepted rows are public addresses, which a guarded client would dial, so
they are replayed at the classifier (``test_resolvers_wba_ssrf.py``). Nothing here needs a
network: a refusal for the wrong reason fails offline.

No argument to a guarded factory is a switch either. Each factory refuses, with a
``TypeError`` that names it, every keyword argument that is not a request setting: a proxy
or a mount, which httpx would dial instead of the guarded transport, a transport of its
own, the redirect cap and the environment policy the factory sets, and the settings of a
transport httpx would build itself. A client built with every request setting carries
them and still refuses a reserved address and a plaintext URL by their tokens.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from harness.corpus import REDIRECT_CAP, RESERVED_ROWS, refusal_outcome, url_host
from harness.origin import Origin
from harness.ssrf_env import NO_ADDRESS, NO_ANSWER, SSRF_ENV, answer_dns
from harness.trust_legs import FACTORIES, GETS

from fora_sdk.resolvers import SsrfError

if TYPE_CHECKING:
    from collections.abc import Iterator

    from harness.trust_legs import Get

#: The environment variables that used to relax the guard.
RETIRED_SWITCHES = ("SKIP_SSRF", "ALLOW_INSECURE")

_RESERVED = [v["addr"] for v in RESERVED_ROWS]


@pytest.fixture
def listener(monkeypatch: pytest.MonkeyPatch) -> Iterator[Origin]:
    for name in RETIRED_SWITCHES:
        monkeypatch.setenv(name, "true")
    with Origin() as served:
        yield served


def _assert_refused(exc: BaseException, outcome: str) -> None:
    """``exc`` is the refusal ``outcome`` (``refused:<token>``) names, by its token."""
    assert refusal_outcome(exc) == outcome, f"want {outcome}, got {exc!r}"


@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_each_factory_relaxes_nothing(get: Get, listener: Origin) -> None:
    """Every reserved row is refused for its address and a plaintext URL for its scheme.
    The plaintext URL names an address the address check also refuses, so only the token
    tells the two checks apart, and no case needs a network."""
    assert _RESERVED, "the address corpus has no reserved row"

    def refuse() -> None:
        for row in RESERVED_ROWS:
            with pytest.raises(SsrfError) as caught:
                get(f"https://{url_host(row['addr'])}:{listener.port}/")
            _assert_refused(caught.value, row["outcome"])
        with pytest.raises(SsrfError) as caught:
            get(f"{listener.url}/")
        _assert_refused(caught.value, "refused:scheme_refused")
        assert str(caught.value) == 'refusing to dial disallowed scheme "http"'

    assert listener.counting(refuse).connections == 0, "a refused target is never dialed"


@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_every_reserved_row_as_a_resolver_answer_is_refused(
    get: Get, listener: Origin, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every reserved row, the zoned ones included, is refused when the resolver answers
    a name with it, by each factory.

    The resolver answers, so only the address check can refuse: a check that let a zoned
    address through would hand it to the dial, and the request would fail with a
    connection error rather than the guard's refusal.
    """
    # The resolver's answer carries each row exactly as the corpus writes it, the zone
    # included, which is what the guard sees on a platform whose resolver keeps the zone.
    names = [f"row-{i}.peer.example" for i in range(len(_RESERVED))]
    asked = answer_dns(monkeypatch, dict(zip(names, _RESERVED, strict=True)))
    assert any("%" in addr for addr in _RESERVED), "the corpus has no zoned row"

    def refuse() -> None:
        for name in names:
            with pytest.raises(SsrfError) as caught:
                get(f"https://{name}:{listener.port}/")
            _assert_refused(caught.value, "refused:address_refused")

    assert listener.counting(refuse).connections == 0, "a refused target is never dialed"
    assert asked == names, "each name is asked once"


@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_a_reserved_answer_no_address_and_no_answer_are_one_refusal(
    get: Get, listener: Origin, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The address refusal tells nothing about the resolver's answer: one name answered
    with a reserved address, with no address and not at all is refused with the same
    token, the same message and no cause chained to it, so not even the chain tells which.

    The reserved answer is the listener's own address, so a guard that let it through
    would dial the listener, and the connection count would say so.
    """
    refusals: list[BaseException] = []

    def refuse() -> None:
        for answer in ("127.0.0.1", NO_ADDRESS, NO_ANSWER):
            asked = answer_dns(monkeypatch, {"peer.example": answer})
            with pytest.raises(SsrfError) as caught:
                get(f"https://peer.example:{listener.port}/")
            assert asked == ["peer.example"], answer
            refusals.append(caught.value)

    assert listener.counting(refuse).connections == 0, "a refused target is never dialed"
    for exc in refusals:
        _assert_refused(exc, "refused:address_refused")
        assert (exc.__cause__, exc.__context__) == (None, None), repr(exc)
    assert len({(type(exc), str(exc)) for exc in refusals}) == 1, refusals


@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_a_name_too_long_to_resolve_is_refused_as_one_that_does_not(
    get: Get, listener: Origin
) -> None:
    """A label over 63 characters fails inside ``getaddrinfo``, which IDNA-encodes the name
    before it resolves anything, with a codec error rather than an ``OSError``. Both
    factories refuse it as a name the guard cannot resolve, with no cause chained."""

    def refuse() -> BaseException:
        with pytest.raises(SsrfError) as caught:
            get(f"https://{'a' * 64}.example:{listener.port}/")
        return caught.value

    refused = listener.counting(refuse)
    assert refused.connections == 0, "a refused target is never dialed"
    _assert_refused(refused.result, "refused:address_refused")
    assert refused.result.__cause__ is None, repr(refused.result.__cause__)


@pytest.mark.parametrize("get", GETS.values(), ids=GETS.keys())
def test_proxy_env_does_not_tunnel_past_guard(get: Get, monkeypatch: pytest.MonkeyPatch) -> None:
    """With every proxy variable of ``SSRF_ENV`` naming a loopback proxy, each guarded
    factory's client still refuses the target itself, naming 10.0.0.1: it took no proxy
    from the environment.

    httpx reads no environment proxy for a client built with its own transport, which each
    guarded client is, so the test pins that the factories keep building them that way. A
    client that took the proxy some other way, such as a mount built from the variables,
    fails differently: refused naming the proxy's address if the guarded dial reaches it,
    or a connection error if an unguarded transport does. Neither names the target. The
    proxy needs no listener.
    """
    for name in SSRF_ENV:
        monkeypatch.setenv(name, "http://127.0.0.1:3128")

    with pytest.raises(SsrfError, match=re.escape("refusing to dial '10.0.0.1'")):
        get("https://10.0.0.1/")


def _answer(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(200)


#: Each keyword argument a guarded factory refuses, with a value httpx itself takes, so a
#: factory that passed it on would build a client. ``proxies`` and ``app`` are httpx 0.27's.
_NOT_REQUEST_SETTINGS: dict[str, Any] = {
    "proxy": "http://proxy.example:3128",
    "proxies": {"all://": "http://proxy.example:3128"},
    "mounts": {"all://": httpx.MockTransport(_answer)},
    "transport": httpx.MockTransport(_answer),
    "trust_env": True,
    "max_redirects": 50,
    "limits": httpx.Limits(max_connections=1),
    "cert": "client.pem",
    "http1": False,
    "http2": True,
    "app": _answer,
}

#: A value for each request setting a guarded factory passes on to httpx. The event hooks
#: are empty lists, because the async client awaits each hook.
_REQUEST_SETTINGS: dict[str, Any] = {
    "auth": ("user", "secret"),
    "params": {"q": "1"},
    "headers": {"x-probe": "1"},
    "cookies": {"c": "1"},
    "timeout": 3.0,
    "follow_redirects": False,
    "event_hooks": {"request": [], "response": []},
    "base_url": "https://base.example",
    "default_encoding": "utf-8",
}


@pytest.mark.parametrize("key", _NOT_REQUEST_SETTINGS)
@pytest.mark.parametrize("name", FACTORIES)
def test_each_factory_refuses_an_argument_that_is_not_a_request_setting(
    name: str, key: str
) -> None:
    """Each guarded factory refuses each argument that is not a request setting with a
    ``TypeError`` that names the factory and the argument."""
    _face, factory = FACTORIES[name]
    with pytest.raises(TypeError, match=re.escape(f"{name}() takes no {key}:")):
        factory(**{key: _NOT_REQUEST_SETTINGS[key]})


def _carries_the_settings(client: Any) -> Any:
    """``client``, once it is shown to carry the request settings and the factory's own."""
    assert client.headers["x-probe"] == "1"
    assert client.timeout == httpx.Timeout(3.0)
    settings = (client.follow_redirects, client.max_redirects, client.trust_env)
    assert settings == (False, REDIRECT_CAP, False), settings
    return client


@pytest.mark.parametrize("name", FACTORIES)
def test_the_request_settings_a_factory_takes_leave_its_guard_on(
    name: str, listener: Origin
) -> None:
    """A client a factory builds with every request setting carries them, keeps the
    redirect cap and the environment policy the factory sets, and still refuses a reserved
    address and a plaintext URL, each by its token, with no connection made."""
    face, factory = FACTORIES[name]

    def get(url: str) -> Any:
        client = factory(**_REQUEST_SETTINGS)
        return face.closing(client, lambda c: _carries_the_settings(c).get(url))

    def refuse() -> list[BaseException]:
        refusals: list[BaseException] = []
        for url in (f"https://127.0.0.1:{listener.port}/", f"{listener.url}/"):
            with pytest.raises(SsrfError) as caught:
                get(url)
            refusals.append(caught.value)
        return refusals

    refused = listener.counting(refuse)
    assert refused.connections == 0, "a refused target is never dialed"
    _assert_refused(refused.result[0], "refused:address_refused")
    _assert_refused(refused.result[1], "refused:scheme_refused")
