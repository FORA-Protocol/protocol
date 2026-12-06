#!/usr/bin/env python3
"""The DNS server of the peer network: ``peer-dns.py ZONE ADDRESS``, listening on UDP port 53 of
ADDRESS.

``scripts/peer-suites.sh`` runs it in a container of its own and makes it the nameserver of a
suite's container, so the SDK resolves a name of ``ZONE`` through the platform's resolver, as
it resolves any name, and gets the answer the name spells. The server keeps no table: the
name is ``<nonce>.<answer>[.<answer>...].ZONE``, where the nonce makes the name a test's own
and each answer label is one of:

- ``a<address>z``, an address record: the address with ``:`` written ``-`` and ``.`` written
  ``o`` (``a10o0o0o1z`` is 10.0.0.1, ``a--1z`` is ::1). A DNS record holds no IPv6 zone.
- ``nodata``: the name exists and has no address.
- ``nxdomain``: the name does not exist.

``asked.<name>`` answers 0.0.0.N, where N is how many A queries the server received for
``<name>``, so a test shows that the resolver was asked. Every other name does not exist.
"""

from __future__ import annotations

import collections
import ipaddress
import socket
import struct
import sys

_A, _AAAA = 1, 28
_NOERROR, _NXDOMAIN = 0, 3

_Address = ipaddress.IPv4Address | ipaddress.IPv6Address


def _question(query: bytes) -> tuple[str, int, bytes]:
    """The name and type ``query`` asks, and the question section to echo."""
    labels: list[str] = []
    at = 12
    while query[at]:
        labels.append(query[at + 1 : at + 1 + query[at]].decode("ascii"))
        at += 1 + query[at]
    qtype = int.from_bytes(query[at + 1 : at + 3], "big")
    return ".".join(labels).lower(), qtype, query[12 : at + 5]


def _address(label: str) -> _Address | None:
    """The address an ``a<address>z`` label spells, or None for any other label."""
    if not (label.startswith("a") and label.endswith("z")):
        return None
    try:
        return ipaddress.ip_address(label[1:-1].replace("-", ":").replace("o", "."))
    except ValueError:
        return None


def _answer(name: str, zone: str, asked: collections.Counter[str]) -> tuple[int, list[_Address]]:
    """The response code and the addresses of ``name``."""
    if not name.endswith("." + zone):
        return _NXDOMAIN, []
    if name.startswith("asked."):
        count = min(asked[name.removeprefix("asked.")], 255)
        return _NOERROR, [ipaddress.IPv4Address(count)]
    answers = name.removesuffix("." + zone).split(".")[1:]
    if answers == ["nodata"]:
        return _NOERROR, []
    addresses = [a for a in map(_address, answers) if a is not None]
    if not addresses or len(addresses) != len(answers):
        return _NXDOMAIN, []
    return _NOERROR, addresses


def _respond(query: bytes, zone: str, asked: collections.Counter[str]) -> bytes:
    """The response to ``query``, counting an A query for a name that is not a count's."""
    name, qtype, question = _question(query)
    if qtype == _A and not name.startswith("asked."):
        asked[name] += 1
    code, addresses = _answer(name, zone, asked)
    wanted = {_A: 4, _AAAA: 6}.get(qtype)
    records = [
        # The owner is a pointer to the question's name; class IN, and nothing is cached.
        struct.pack("!HHHIH", 0xC00C, qtype, 1, 0, len(a.packed)) + a.packed
        for a in addresses
        if a.version == wanted
    ]
    # A response, authoritative, recursion desired and available.
    header = query[:2] + struct.pack("!HHHHH", 0x8580 | code, 1, len(records), 0, 0)
    return header + question + b"".join(records)


def main() -> None:
    zone = sys.argv[1].lower()
    asked: collections.Counter[str] = collections.Counter()
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind((sys.argv[2], 53))
    print("ready", flush=True)
    while True:
        query, client = server.recvfrom(4096)
        server.sendto(_respond(query, zone, asked), client)


if __name__ == "__main__":
    main()
