"""The pytest plugin that declares every fixture of the Python SDK suites.

``conftest.py`` loads it with ``pytest_plugins``. A test takes a concept of ADR-005 by naming
it as an argument and never declares a fixture of its own.

A fixture that serves or dials a peer fails outside the peer network, naming
``scripts/peer-suites.sh python``, which runs the whole suite there. A test that sends
nothing runs anywhere.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import time
from typing import TYPE_CHECKING, Any

import httpx
import pytest

from fora_sdk.resolvers import guarded_async_client, guarded_client
from fora_sdk.resolvers._http import ssrf_guard

from .agent import Agent, the_agent
from .blocked import Blocked
from .clients import ROLES, RoutedToPeer, role_config
from .clocks import Clock
from .corpus import corpus_params
from .exchange import Exchange
from .faces import FACE_NAMES, Face
from .keys import Keys
from .origin import Origin
from .peers import OUTSIDE, RESERVED_NAMES, Peer, ReservedName, resolves_to
from .proxy import proxy_listener
from .refusals import RefusedMatcher
from .refusals import refused as refused_matcher
from .wba01_pending import Wba01Observer, check_marked_items_request_the_fixture

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from fora_sdk.client import ClientConfig

#: The flags of the SDK's guarded clients that a developer's shell may set. No test sets
#: them: the guard is on in every test that sends a request.
_SWITCHES = ("SKIP_SSRF", "ALLOW_INSECURE")


@pytest.fixture(autouse=True)
def _guard_on() -> Iterator[None]:
    """Start every test with the SDK's guard flags unset, whatever the shell that runs it
    sets, and give the shell's values back afterwards."""
    saved = {name: os.environ.pop(name) for name in _SWITCHES if name in os.environ}
    yield
    os.environ.update(saved)


@pytest.fixture
def peers() -> Iterator[Callable[..., Peer]]:
    """The peers of the cast: ``peers("exchange-a")`` serves a started peer under that
    name, closed at the end of the test. Its own check at the end: no leg of the SDK
    connected to the proxy the run's environment names, because no transport the SDK builds
    takes a proxy from the environment."""
    proxy = proxy_listener()
    before = proxy.connections()
    started: list[Peer] = []

    def start(name: str = "peer", cls: type[Peer] = Peer, *args: Any) -> Any:
        served = cls(name, *args)
        started.append(served)
        return served

    yield start
    with contextlib.ExitStack() as closing:
        for served in started:
            closing.callback(served.close)
    assert proxy.connections() == before, (
        f"a leg used the proxy at {proxy.address}, which {proxy.variables} name"
    )
    for served in started:
        if served.failures:
            raise AssertionError(
                f"a route or answer function of {served.name} raised"
            ) from served.failures[0]


@pytest.fixture
def peer(peers: Callable[..., Peer]) -> Peer:
    """A peer at ``peer.fora.test``."""
    return peers("peer")


@pytest.fixture
def blocked() -> Iterator[Blocked]:
    """A reserved address (loopback) that the guard refuses. The test fails at its end if
    the listener saw a connection."""
    target = Blocked()
    yield target
    target.close()
    assert target.connections == 0, f"the guard let a connection through to {target.host}"


@pytest.fixture(params=RESERVED_NAMES, ids=[r.label for r in RESERVED_NAMES])
def reserved_name(request: pytest.FixtureRequest) -> ReservedName:
    """Each name of the run's hosts file that maps to a reserved address, with no peer
    there: the test runs once per name. The fixture shows first that the name resolves to
    its address, so a refusal is the guard's answer to that address and not to a name that
    does not resolve."""
    reserved = request.param
    assert isinstance(reserved, ReservedName)
    try:
        addresses = resolves_to(reserved.name)
    except OSError:
        addresses = []
    if reserved.address not in addresses:
        pytest.fail(f"{reserved.name} must resolve to {reserved.address}: {OUTSIDE}")
    return reserved


@pytest.fixture(scope="session")
def keys() -> Keys:
    """The key pairs of the cast: ``keys("exchange-a")``, ``keys.from_seed(hex)``."""
    return Keys()


@pytest.fixture(scope="session")
def agent() -> Agent:
    """The fixture agent."""
    return the_agent()


@pytest.fixture
def clock() -> Clock:
    """A clock at 2026-05-01T12:00:00Z."""
    return Clock()


@pytest.fixture
def host_timezone() -> Iterator[Callable[[str], None]]:
    """``host_timezone("America/New_York")`` sets the process's local time zone for the rest
    of the test, for the test of code that must not depend on it, and restores the zone at
    the end."""
    saved = os.environ.get("TZ")

    def zone(name: str) -> None:
        os.environ["TZ"] = name
        time.tzset()

    yield zone
    if saved is None:
        os.environ.pop("TZ", None)
    else:
        os.environ["TZ"] = saved
    time.tzset()


@pytest.fixture
def exchange(peers: Callable[..., Peer], agent: Agent) -> Exchange:
    """An Exchange: a peer with the exchange service's routes, signing under its own keys
    and verifying every call with the fixture agent."""
    served = peers("exchange", Exchange, agent)
    assert isinstance(served, Exchange)
    return served


@pytest.fixture
def origin(peers: Callable[..., Peer]) -> Origin:
    """A peer that serves the well-known documents."""
    served = peers("peer", Origin)
    assert isinstance(served, Origin)
    return served


@pytest.fixture
def origins(peers: Callable[..., Peer]) -> Callable[..., Origin]:
    """More than one origin in a test: ``origins()`` starts another, on a port of its own,
    and ``origins(PlainOrigin)`` one that answers plain http."""

    def start(cls: type[Origin] = Origin) -> Origin:
        served = peers("peer", cls)
        assert isinstance(served, Origin)
        return served

    return start


@pytest.fixture(params=FACE_NAMES)
def face(request: pytest.FixtureRequest) -> Iterator[Face]:
    """Each test that takes it runs once per face of the client: ``async`` and ``sync``."""
    served = Face(request.param)
    yield served
    served.close()


@pytest.fixture
def async_face() -> Iterator[Face]:
    """The async face alone, for a test of something only that face has (an ``async with``)."""
    served = Face("async")
    yield served
    served.close()


@pytest.fixture
def client(face: Face, agent: Agent) -> Iterator[Callable[..., Any]]:
    """The SDK's client for a peer, on the test's face: ``client(peer, role="agent",
    **config)``, built with the peer's trust and the agent's identity. ``role`` is one of
    ``harness.clients.ROLES``; ``config`` replaces any field of the SDK's config."""
    built: list[Any] = []

    def build(target: Peer, role: str = "agent", **config: Any) -> Any:
        cfg: ClientConfig = role_config(role, target, agent, **config)
        made = face.client_class(ROLES[role].face_class)(cfg, verify=target.trust)
        built.append(made)
        return made

    yield build
    with contextlib.ExitStack() as closing:
        for made in built:
            closing.callback(face.close_client, made)


def _close(asynchronous: bool, made: Any) -> None:
    """Close an httpx client, the async one on a loop of its own."""
    if asynchronous:
        asyncio.run(made.aclose())
    else:
        made.close()


@pytest.fixture
def own_client() -> Iterator[Callable[..., Any]]:
    """The client a user supplies to the SDK's options: the SDK's guarded httpx client,
    trusting the peer's test CA, which ``own_client(peer)`` builds (``asynchronous=True`` for
    the async one). ``guarded=False`` gives a plain httpx client with the same trust and no
    guard of the SDK's: what a user supplies who wants the SDK's own checks to be the only
    ones. ``anywhere=True`` gives a plain client that dials ``peer`` for any host its URL
    names, as a user's own client does that routes by its own rules. A plain client reads no
    proxy from the environment."""
    built: list[Any] = []

    def build(
        target: Peer,
        *,
        asynchronous: bool = False,
        guarded: bool = True,
        anywhere: bool = False,
        **options: Any,
    ) -> Any:
        made: Any
        if anywhere or not guarded:
            # A plain client takes no proxy from the run's environment, which the peer run
            # points at a listener that forwards nothing: the dial must reach the peer.
            options.setdefault("trust_env", False)
        if anywhere:
            made = httpx.Client(transport=RoutedToPeer(target), **options)
            built.append((False, made))
            return made
        factory: Callable[..., Any]
        if guarded:
            factory = guarded_async_client if asynchronous else guarded_client
        else:
            factory = httpx.AsyncClient if asynchronous else httpx.Client
        made = factory(verify=target.trust, **options)
        built.append((asynchronous, made))
        return made

    yield build
    with contextlib.ExitStack() as closing:
        for asynchronous, made in built:
            closing.callback(_close, asynchronous, made)


@pytest.fixture
def guard_client() -> Iterator[Callable[..., httpx.Client]]:
    """A client over the SDK's SSRF-guarded transport (``ssrf_guard``) alone, with none of
    the scheme gate the SDK's guarded client adds, trusting the peer's test CA:
    ``guard_client(peer)``. For the suites of the guard itself, which test what the
    transport does with a redirect and with an address."""
    built: list[httpx.Client] = []

    def build(target: Peer, **options: Any) -> httpx.Client:
        options.setdefault("follow_redirects", True)
        made = httpx.Client(transport=ssrf_guard(verify=target.trust), **options)
        built.append(made)
        return made

    yield build
    with contextlib.ExitStack() as closing:
        for made in built:
            closing.callback(made.close)


@pytest.fixture
def refused() -> RefusedMatcher:
    """``refused("reason")``: a ``pytest.raises`` for a refusal that carries that reason."""
    return refused_matcher


@pytest.fixture
def wba01(request: pytest.FixtureRequest) -> Iterator[Wba01Observer]:
    """The observer a test over a Web Bot Auth -01 row reports its outcome to."""
    observer = Wba01Observer.for_node(request.node)
    yield observer
    observer.check_observed()


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "wba01(key): a test over a pending Web Bot Auth -01 row")
    config.addinivalue_line(
        "markers",
        "corpus(id, where=None): run the test once per row of the registry's corpus `id`, "
        "with the row's pointer as its id; take `row` as an argument",
    )


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    marker = metafunc.definition.get_closest_marker("corpus")
    if marker is not None:
        corpus_params(metafunc, marker)


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    check_marked_items_request_the_fixture(items)
