"""The fixture agent: the party every client test signs as."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, NoReturn

from fora_sdk.keyresolver import StaticKeyResolver
from fora_sdk.resolvers import WBA_DIRECTORY_PATH
from fora_sdk.signing_transport import SigningTransport, SigningTransportOptions

from .answers import Answer
from .corpus import peer_network
from .keys import KeyPair, key_named, sign_listed_directory

if TYPE_CHECKING:
    from .peers import Peer

#: The cast name the agent's key is seeded from.
AGENT_NAME = "agent"

_IDENTITY = peer_network()["agent"]
#: The agent's host: what names it as a requester and publishes its key directory.
AGENT_HOST = str(_IDENTITY["host"])
#: The keyid the agent signs under when a test does not sign under a thumbprint.
AGENT_KEY_ID = str(_IDENTITY["keyid"])
#: The id the agent sends as a requester.
AGENT_REQUESTER_ID = str(_IDENTITY["requester_id"])


class _DecliningCustody(SigningTransport):
    """A signing transport whose custody declines every signature it is asked for."""

    def sign_outbound(self, **_kwargs: Any) -> NoReturn:
        raise RuntimeError("custody declined")

    def sign_agent_binding(self, **_kwargs: Any) -> NoReturn:
        raise RuntimeError("custody declined")

    def sign_offer_acceptance(self, **_kwargs: Any) -> NoReturn:
        raise RuntimeError("custody declined")

    def sign_request_acceptance(self, **_kwargs: Any) -> NoReturn:
        raise RuntimeError("custody declined")


@dataclass(frozen=True)
class Agent:
    """The fixture agent: its key pair, the keyid it names, the directory its key is
    published in and the requester record a client sends as it."""

    keys: KeyPair
    key_id: str = AGENT_KEY_ID
    directory_url: str = f"https://{AGENT_HOST}"

    @property
    def requester(self) -> dict[str, str]:
        """The requester a client sends as: the agent, named by its directory's host. Its
        keys are in the model's field order, so a message carrying it renders as its model
        does."""
        return {
            "domain": self.directory_url.removeprefix("https://"),
            "id": AGENT_REQUESTER_ID,
            "type": "REQUESTER_TYPE_AGENT",
        }

    def signer(
        self,
        directory: str | None = None,
        cls: type[SigningTransport] = SigningTransport,
        **options: Any,
    ) -> SigningTransport:
        """A ``cls`` transport that signs as the agent from ``directory`` (``""`` names
        none; by default, ``directory_url``), built with ``options`` beside; a ``keyid``
        option replaces ``key_id``."""
        arguments: dict[str, Any] = {
            "signer_seed": self.keys.seed,
            "keyid": self.key_id,
            "signature_agent": self.directory_url if directory is None else directory,
            **options,
        }
        return cls(SigningTransportOptions(**arguments))

    def declining_signer(self) -> SigningTransport:
        """A transport that signs as the agent but whose custody declines every signature,
        so no request signature, acceptance or delivery proof can be produced with it."""
        return self.signer(cls=_DecliningCustody)

    def resolver(self) -> StaticKeyResolver:
        """A key resolver that finds the agent's public key under ``key_id``, in any
        directory."""
        return StaticKeyResolver({self.key_id: self.keys.public})

    def directory_on(self, peer: Peer) -> str:
        """Make ``peer`` serve the agent's signed WBA directory, and return the https
        origin a Signature-Agent member names for it."""
        document = {"keys": [self.keys.jwk]}

        def serve(request: Any) -> Answer:
            body = Answer.json(document).body
            signed = sign_listed_directory(request.header("host") or peer.host, body)
            return Answer.bytes(
                body,
                headers={
                    "content-type": "application/http-message-signatures-directory+json",
                    **signed,
                },
            )

        peer.route(WBA_DIRECTORY_PATH, serve)
        return peer.url


def the_agent() -> Agent:
    """The fixture agent."""
    return Agent(keys=key_named(AGENT_NAME))
