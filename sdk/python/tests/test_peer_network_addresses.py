"""Every address the peer network can hand out passes the SDK's SSRF guard.

The peer suites (``scripts/peer-suites.sh``) run a test peer and the SDK under test
on a Docker network whose subnet comes from ``STACK_BLOCK`` in ``scripts/peer-net.sh``,
a /16 of public address space, because the guard refuses every private, shared,
loopback, documentation and benchmarking range. This test reads the layout from the
two scripts (the block, the subnet and the automatic range ``network-up`` passes to
Docker, and the static host of each suite and of the DNS server) and asks the SDK itself:
it puts every host of every subnet the block holds through ``fora_sdk.resolvers.blocked_address``,
the classifier the guarded clients dial through. A change of block, or a new blocked
range in the Python SDK, then fails here instead of turning every peer suite into a
refusal. Each peer harness checks the /16 of its own address through its own SDK's
address check (the classifier in Python and TypeScript, the guard's dialer in Go),
which covers Go and TypeScript in the peer run. A layout line this test
cannot read fails it, rather than leaving an address out.

It also checks that the Python suite's image runs the uv the repository pins once,
in ``.github/actions/setup-uv``.

Pure file reading: no network, no Docker.
"""

from __future__ import annotations

import ipaddress
import re
from typing import TYPE_CHECKING

from harness.paths import REPO_ROOT

from fora_sdk.resolvers import blocked_address

if TYPE_CHECKING:
    import pathlib

_PEER_NET = REPO_ROOT / "scripts" / "peer-net.sh"
_PEER_SUITES = REPO_ROOT / "scripts" / "peer-suites.sh"
_SETUP_UV = REPO_ROOT / ".github" / "actions" / "setup-uv" / "action.yml"


def _one(pattern: str, path: pathlib.Path) -> re.Match[str]:
    """The one match of ``pattern`` (multi-line) in ``path``; anything else fails."""
    matches = list(re.finditer(pattern, path.read_text(), re.MULTILINE))
    assert len(matches) == 1, f"{path.name}: want exactly one line matching {pattern!r}"
    return matches[0]


def _block() -> ipaddress.IPv4Network:
    """The /16 ``STACK_BLOCK`` names."""
    two = _one(r'^STACK_BLOCK="(\d{1,3}\.\d{1,3})"$', _PEER_NET).group(1)
    return ipaddress.IPv4Network(f"{two}.0.0/16")


def _prefix_length(flag: str) -> int:
    """The prefix length ``network-up`` gives Docker with ``flag``, on ``"$base.0/N"``."""
    return int(_one(rf'\s--{flag} "\$base\.0/(\d+)"', _PEER_NET).group(1))


def _subnets() -> list[ipaddress.IPv4Network]:
    """Every subnet ``network-up`` can create: the block, cut at ``--subnet``."""
    return list(_block().subnets(new_prefix=_prefix_length("subnet")))


def _automatic(subnet: ipaddress.IPv4Network) -> ipaddress.IPv4Network:
    """The part of ``subnet`` Docker assigns from, for a container that names no address."""
    return ipaddress.IPv4Network(f"{subnet.network_address}/{_prefix_length('ip-range')}")


def _static_hosts() -> dict[str, int]:
    """Each suite's static host number, from ``host_of`` in peer-suites.sh, and the DNS
    server's, from ``DNS_HOST``. Every arm of its
    ``case`` but the ``*)`` fallback must read ``<suite>) echo <host> ;;``, and the arms must
    name exactly the default suites."""
    body = _one(r"(?s)^host_of\(\) \{\n(?P<body>.*?)\n\}$", _PEER_SUITES).group("body")
    arms = [line.strip() for line in body.splitlines() if line.rstrip().endswith(";;")]
    hosts: dict[str, int] = {}
    for arm in arms:
        if arm.startswith("*)"):
            continue
        parsed = re.fullmatch(r"(\w+)\) echo (\d{1,3}) ;;", arm)
        assert parsed, f"peer-suites.sh host_of: cannot read the arm {arm!r}"
        hosts[parsed.group(1)] = int(parsed.group(2))
    default = _one(r"^\s*\[ .* \] \|\| suites=\((?P<names>[\w ]+)\)$", _PEER_SUITES)
    assert sorted(hosts) == sorted(default.group("names").split()), hosts
    # The DNS server's container takes a static host too.
    hosts["dns"] = int(_one(r"^DNS_HOST=(\d{1,3})$", _PEER_SUITES).group(1))
    assert len(set(hosts.values())) == len(hosts), hosts
    return hosts


def test_every_static_host_is_outside_the_automatic_range() -> None:
    # A static address inside the range Docker assigns from could be handed to another
    # container first.
    for subnet in _subnets():
        automatic = _automatic(subnet)
        for suite, host in _static_hosts().items():
            address = subnet.network_address + host
            assert subnet.network_address < address < subnet.broadcast_address, (suite, address)
            assert address not in automatic, (suite, address, automatic)


def test_every_peer_network_address_passes_the_guard() -> None:
    refused = [a for subnet in _subnets() for a in subnet.hosts() if blocked_address(a)]
    assert not refused, f"the SDK's guard refuses {len(refused)} addresses, first {refused[:3]}"


def test_the_python_image_runs_the_pinned_uv() -> None:
    pinned = _one(r"^\s+version: (\S+)$", _SETUP_UV).group(1)
    image = _one(r'^PYTHON_IMAGE="ghcr\.io/astral-sh/uv:(?P<uv>[^-"]+)-', _PEER_SUITES).group("uv")
    assert image == pinned, (
        f"peer-suites.sh runs uv {image}; .github/actions/setup-uv pins {pinned}"
    )
