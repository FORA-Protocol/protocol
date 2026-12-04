"""The two faces of the Python client, driven synchronously so both read the same in a test."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any, TypeVar

import fora_sdk.client as async_client
import fora_sdk.sync as sync_client

if TYPE_CHECKING:
    from collections.abc import Callable, Coroutine

_T = TypeVar("_T")

#: Each client class the SDK exports, by name, as its async class and its sync class.
CLIENT_CLASSES: dict[str, tuple[Any, Any]] = {
    name: (getattr(async_client, name), getattr(sync_client, name))
    for name in async_client.__all__
    if name.endswith("Client")
}

#: The faces, by name: the ids of the ``face`` fixture's parameters.
FACE_NAMES = ["async", "sync"]


class Face:
    """One client face. ``run`` is the only place that runs a coroutine: the async face
    runs every call of a test in one event loop, which it closes with the test, so a client
    keeps the connections it opened between calls."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.is_async = name == "async"
        self._runner = asyncio.Runner() if self.is_async else None

    def client_class(self, face_class: str = "Client") -> Any:
        """This face's class of the client ``face_class``."""
        return CLIENT_CLASSES[face_class][0 if self.is_async else 1]

    def run(self, call: Any) -> Any:
        """The result of ``call``: on the async face the coroutine run to completion, on
        the sync face the value itself."""
        return self._runner.run(call) if self._runner is not None else call

    def closing(self, client: Any, call: Callable[[Any], Any]) -> Any:
        """``call(client)`` run on this face, with ``client`` closed when it returns or
        raises."""
        if self._runner is None:
            with client:
                return call(client)

        async def go() -> Any:
            async with client:
                return await call(client)

        return self._runner.run(go())

    def close_client(self, client: Any) -> None:
        """Close ``client`` as this face closes a client."""
        if self._runner is None:
            client.close()
        else:
            self._runner.run(client.aclose())

    def close(self) -> None:
        """End the face: close its event loop."""
        if self._runner is not None:
            self._runner.close()


def run_async(call: Coroutine[Any, Any, _T]) -> _T:
    """Run ``call`` to completion in a fresh event loop: for a test of an async function
    that has no sync face (a resolver's ``prefetch``), so it is not run once per face."""
    return asyncio.run(call)
