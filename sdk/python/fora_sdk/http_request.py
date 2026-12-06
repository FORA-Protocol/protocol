"""The HTTP request a signature is made over or verified on."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping


@dataclass(frozen=True)
class HttpRequest:
    """One HTTP request: the request line, the exact body bytes and the header fields.

    The signing functions read ``authorization``, and the signatures already on the
    request, from ``headers``; the verifying functions read every covered header there.
    A name is matched case-insensitively, and repeated spellings of one name are joined
    with ", ".
    """

    method: str
    url: str
    body: bytes
    headers: Mapping[str, str] = field(default_factory=dict)
