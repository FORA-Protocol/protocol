"""Every address the peer network can hand out passes the SDK's SSRF guard.

The peer suites (``scripts/peer-suites.sh``) run a test peer and the SDK under test
on a Docker network whose /24 comes from ``STACK_BLOCK`` in ``scripts/peer-net.sh``,
a /16 of public address space, because the guard refuses every private, shared,
loopback, documentation and benchmarking range. This test asks the SDK itself: for
every /24 the script can create, it puts each static address ``peer-suites.sh``
gives a suite container and both ends of Docker's automatic range (.1 and .127)
through ``fora_sdk.resolvers.blocked_address``, the classifier the guarded clients
dial through. A change of block, or a new blocked range in the SDK, then fails here
instead of turning every peer suite into a refusal.

It also checks that the Python suite's image runs the uv the repository pins once,
in ``.github/actions/setup-uv``.

Pure file reading: no network, no Docker.
"""

from __future__ import annotations

import pathlib
import re

from fora_sdk.resolvers import blocked_address

_ROOT = pathlib.Path(__file__).resolve().parents[3]
_SCRIPTS = _ROOT / "scripts"
_SETUP_UV = _ROOT / ".github" / "actions" / "setup-uv" / "action.yml"

# The assignment peer-net.sh reads its block from: two octets, a /16.
_BLOCK_LINE = re.compile(r'^STACK_BLOCK="(?P<block>\d{1,3}\.\d{1,3})"$', re.MULTILINE)

# A suite's static host number in peer-suites.sh's host_of: `go) echo 200 ;;`.
_HOST_LINE = re.compile(r"^\s+\w+\) echo (?P<host>\d{1,3}) ;;$", re.MULTILINE)

# Both ends of the lower half of the /24, which peer-net.sh leaves to Docker
# (--ip-range .0/25) for a container that names no address of its own.
_AUTOMATIC_ENDS = (1, 127)


def _block() -> str:
    match = _BLOCK_LINE.search((_SCRIPTS / "peer-net.sh").read_text())
    assert match, "scripts/peer-net.sh sets no STACK_BLOCK of two octets"
    return match.group("block")


def _static_hosts() -> set[int]:
    hosts = {int(h) for h in _HOST_LINE.findall((_SCRIPTS / "peer-suites.sh").read_text())}
    assert hosts, "scripts/peer-suites.sh's host_of names no static host number"
    return hosts


def test_every_static_host_is_in_the_upper_half() -> None:
    # peer-net.sh confines Docker's automatic assignment to .0/25, so a static
    # address in it could be handed to another container first.
    assert all(128 <= host <= 254 for host in _static_hosts()), sorted(_static_hosts())


def test_every_peer_network_address_passes_the_guard() -> None:
    block = _block()
    hosts = sorted(_static_hosts() | set(_AUTOMATIC_ENDS))
    refused = [
        f"{block}.{third}.{host}"
        for third in range(256)
        for host in hosts
        if blocked_address(f"{block}.{third}.{host}")
    ]
    assert not refused, f"the SDK's guard refuses {len(refused)} addresses, first {refused[:3]}"


def test_the_python_image_runs_the_pinned_uv() -> None:
    pinned = re.findall(r"^\s+version: (\S+)$", _SETUP_UV.read_text(), re.MULTILINE)
    images = re.findall(
        r'^PYTHON_IMAGE="ghcr\.io/astral-sh/uv:([^-"]+)-',
        (_SCRIPTS / "peer-suites.sh").read_text(),
        re.MULTILINE,
    )
    assert len(pinned) == 1, "want one uv version in .github/actions/setup-uv"
    assert images == pinned, f"peer-suites.sh runs uv {images}; setup-uv pins {pinned}"
