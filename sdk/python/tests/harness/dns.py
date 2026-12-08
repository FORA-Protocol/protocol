"""Names the run's DNS server answers (``scripts/peer-dns.py``): each name spells its
answer, and the SDK resolves it through the platform's resolver, as it resolves any name.
Only the peer network has that server."""

from __future__ import annotations

import uuid

import pytest

from .corpus import peer_network
from .peers import OUTSIDE, resolves_to

#: An answer with no address: the name exists and holds no address record.
NO_ADDRESS = "nodata"

#: No such name.
NO_ANSWER = "nxdomain"


def dns_name(*answers: str) -> str:
    """A name of its own that the run's DNS server answers with ``answers``: addresses, or
    one of :data:`NO_ADDRESS` and :data:`NO_ANSWER`. A zoned address is refused, because a
    DNS record holds no zone."""
    labels = []
    for answer in answers:
        if answer in (NO_ADDRESS, NO_ANSWER):
            labels.append(answer)
            continue
        assert "%" not in answer, f"a DNS record holds no zone: {answer}"
        labels.append(f"a{answer.replace(':', '-').replace('.', 'o')}z")
    return ".".join([f"n{uuid.uuid4().hex}", *labels, str(peer_network()["dns_zone"])])


def times_asked(name: str) -> int:
    """How many times the DNS server was asked for the address of ``name``."""
    try:
        (counted,) = resolves_to(f"asked.{name}")
    except OSError as exc:
        pytest.fail(f"no DNS server answers for {name} ({exc}); {OUTSIDE}")
    return int(counted.rpartition(".")[2])
