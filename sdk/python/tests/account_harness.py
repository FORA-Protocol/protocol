"""A client configuration whose account verbs route: an endpoint resolver whose answer the
test writes, and a registration-requirements reader the test controls.

The account verbs route like a usage report: the destination is read off the request's own
``exchange`` field and resolved through that Exchange's manifest, and a registration reads
the Exchange's published requirements before it signs. ``account_config`` stubs both.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from exchange_harness import client_config

from fora_sdk.resolvers import RegistrationRequirements

if TYPE_CHECKING:
    from fora_sdk.client import ClientConfig

#: The endpoint every Exchange resolves to unless a test names another.
ENDPOINT = "https://exchange.test"
#: An endpoint on each Exchange's own ``api`` host, for a test that checks the destination
#: came from the Exchange a message names.
API_ENDPOINT = "https://api.{host}"


class FixedEndpoint:
    """An endpoint resolver that resolves every Exchange to ``endpoint``, with ``{host}``
    replaced by the Exchange it was asked for, and keeps each Exchange it was asked for in
    ``asked``."""

    def __init__(self, endpoint: str = ENDPOINT) -> None:
        self.endpoint = endpoint
        self.asked: list[str] = []

    def resolve_endpoint(self, host: str) -> str:
        self.asked.append(host)
        return self.endpoint.format(host=host)


class Requirements:
    """A reader that answers a fixed set of requirements, or raises."""

    def __init__(self, reqs: RegistrationRequirements | Exception) -> None:
        self._reqs = reqs
        self.calls = 0

    def resolve_registration_requirements(self, _exchange: str) -> RegistrationRequirements:
        self.calls += 1
        if isinstance(self._reqs, Exception):
            raise self._reqs
        return self._reqs


def account_config(reqs: Any = None, **overrides: Any) -> ClientConfig:
    """The test agent's configuration with ``reqs`` as its requirements reader (by default,
    an Exchange that publishes no requirements) and, unless ``overrides`` names another
    ``endpoint_resolver``, a ``FixedEndpoint()``."""
    return client_config(
        **{
            "endpoint_resolver": FixedEndpoint(),
            "registration_requirements": reqs
            if reqs is not None
            else Requirements(RegistrationRequirements()),
            **overrides,
        }
    )
