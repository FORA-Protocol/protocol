"""Hex decoding of a peer's signature: an offer signature or an acceptance signature."""

from __future__ import annotations

import re

#: The shape a hex-encoded signature may have. Checked BEFORE ``bytes.fromhex``, which
#: skips ASCII whitespace BETWEEN bytes — CPython has done so since 3.7 — and would read
#: ``"00 ff"`` as two bytes where Go's ``hex.DecodeString`` and the TypeScript decoder both
#: refuse it. The value is a peer's and carries no proto pattern constraint, so the three
#: languages have to agree on what is a signature and what is garbage.
_HEX = re.compile(r"\A(?:[0-9a-fA-F]{2})*\Z")


def hex_bytes(value: str) -> bytes | None:
    """Decode a hex signature, or ``None`` when it is not one."""
    if not _HEX.match(value):
        return None
    return bytes.fromhex(value)
