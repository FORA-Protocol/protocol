"""What a client test builds its client from: the role configs, and the fixed endpoint and
requirements readers a config names."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import httpx

from fora_sdk.client import ClientConfig
from fora_sdk.resolvers import RegistrationRequirements

from .exchange import EXCHANGE_HOST

if TYPE_CHECKING:
    from .agent import Agent
    from .peers import Peer, Target


@dataclass(frozen=True)
class Role:
    """What a role of the ``client`` fixture builds: the SDK's client class by name."""

    face_class: str
    #: Whether the verbs route by their request's ``exchange``: every exchange then resolves
    #: to the peer, and the registration requirements are the config's.
    routed: bool = False


#: The roles of the ``client`` fixture. ``agent`` is the default.
ROLES: dict[str, Role] = {
    "agent": Role("Client"),
    "broker": Role("BrokerClient"),
    "admin": Role("AdminClient"),
    "catalog": Role("CatalogClient"),
    "account": Role("Client", routed=True),
}


class FixedEndpoint:
    """An endpoint resolver that answers ``endpoint`` for every host, and records each
    host it is asked for in ``asked``."""

    def __init__(self, endpoint: str) -> None:
        self._endpoint = endpoint
        self.asked: list[str] = []

    def resolve_endpoint(self, host: str) -> str:
        self.asked.append(host)
        return self._endpoint


class ApiSubdomain:
    """An endpoint resolver that answers ``https://api.<host>``."""

    def resolve_endpoint(self, host: str) -> str:
        return f"https://api.{host}"


class FixedRequirements:
    """A requirements reader that answers ``reqs``, or raises it, and counts its calls.

    With no argument it answers an Exchange that publishes neither a terms digest nor a
    registration schema.
    """

    def __init__(self, reqs: RegistrationRequirements | Exception | None = None) -> None:
        self._reqs = RegistrationRequirements() if reqs is None else reqs
        self.calls = 0

    def resolve_registration_requirements(self, exchange: str) -> RegistrationRequirements:
        del exchange  # the test decides the requirements
        self.calls += 1
        if isinstance(self._reqs, Exception):
            raise self._reqs
        return self._reqs


#: What the ``client`` fixture gives: ``client(peer, role="agent", **config)``.
ClientFactory = Callable[..., Any]


def client_config(agent: Agent, base_url: str, **overrides: Any) -> ClientConfig:
    """A config for ``base_url`` that sends as the agent's requester and signs as the
    agent; ``overrides`` replace any of its fields."""
    base: dict[str, Any] = {
        "base_url": base_url,
        "requester": agent.requester,
        "signer": agent.signer(),
    }
    base.update(overrides)
    return ClientConfig(**base)


def role_config(role: str, peer: Target, agent: Agent, **overrides: Any) -> ClientConfig:
    """The config of ``role`` for ``peer``: it sends as the agent's requester and signs as
    the agent, and ``overrides`` replace any of its fields. The ``account`` role names
    ``peer`` as every exchange's endpoint, and ``registration_requirements`` (by default none
    published) as what each publishes. ``base_url`` is one of the overridable fields."""
    routed: dict[str, Any] = {}
    if ROLES[role].routed:
        routed = {
            "endpoint_resolver": FixedEndpoint(peer.url),
            "registration_requirements": FixedRequirements(),
        }
    config = {**routed, **overrides}
    return client_config(agent, config.pop("base_url", peer.url), **config)


def discover_query() -> dict[str, Any]:
    """A query to ``EXCHANGE_HOST`` about one URI."""
    return {"exchange": EXCHANGE_HOST, "uris": ["https://site.test/a"]}


class RoutedToPeer(httpx.BaseTransport):
    """The dial of a client that routes by its own rules, as a user's does: every request,
    whatever host its URL names, goes to ``peer`` over TLS under the peer's own name, which
    is the name the certificate is checked against. The request's path and query are kept.
    A test vector names hosts (``exchange.example``, with or without a port) that no peer of
    the run's network is served under, and this is how a resolver reads them from one."""

    def __init__(self, peer: Peer, **options: Any) -> None:
        self._target = httpx.URL(peer.url)
        self._dial = httpx.HTTPTransport(verify=peer.trust, **options)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        request.url = request.url.copy_with(
            scheme=self._target.scheme, host=self._target.host, port=self._target.port
        )
        request.headers["host"] = self._target.netloc.decode()
        return self._dial.handle_request(request)

    def close(self) -> None:
        self._dial.close()
