"""The release the SDK API gates compare against, and the one change they allow.

The last release is the newest final release tag (vX.Y.Z, as scripts/release/version.py
reads a tag) merged into HEAD, other than a tag on HEAD itself: on the run of the
release, HEAD carries the tag being released, which is compared with the release
before it. A tag is what integrators installed, so a break is measured from it, and a
break that several merges made together is still one break against it. Without a tag
nothing can be compared, so the gate fails and says how to fetch the tags.

A major release is not compared. When the major of the version in an SDK's release
manifest is above the major of the last release, the change goes into a release that
may break anything, and the gate compares nothing, as Go treats a module of a new
major version as a new module, with no earlier version. The manifests are the ones the
release tooling holds to the tag (scripts/release/check-versions.py): the repository's
package.json for the Go module, which has no manifest of its own,
sdk/python/pyproject.toml and sdk/ts/package.json.

Within a major version an incompatible change fails, with one exception: a new value,
with the same major and not empty, of a protocol or manifest version constant
(SDKS). kept() is the one place that exception is decided.

The module needs only the Python standard library.
"""

from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from scope import REPO_ROOT, run

if TYPE_CHECKING:
    from types import ModuleType

    from formats import Reported
    from version import Spellings

FETCH_TAGS = "git fetch --tags REMOTE (the remote of the FORA-Protocol/protocol repository)"


@dataclass(frozen=True)
class Sdk:
    """What the API gates know of one SDK: the manifest its release version is written
    in, and its protocol and manifest version constants, each spelled as its gate
    prints it."""

    manifest: str
    version_constants: frozenset[str] = field(default_factory=frozenset)


# The SDKs. In Go the version constants are in sdk/go/helpers/constants.go, which
# re-exports those of the generated gen/go/fora/v1, a package the Go gate does not
# compare; a Go package is named by its directory in the module. In TypeScript they
# are in sdk/ts/src/wire.ts.
# ProtocolVersion is the version of the protocol the SDK speaks, stamped on every
# message's `ver`, and WellKnownManifestVersion is the version of the
# /.well-known/fora.json layout, whose MAJOR a manifest reader gates on (fora.proto,
# "Protocol version"). A minor release of the protocol moves either one within its
# major, and a party reads the value rather than depending on an old one. Any other
# change to one of them (a removal, a retype, a new major, an empty value) and any
# change to another constant still fails. Python lists none: the pinned griffe
# compares no attribute values.
SDKS = {
    "go": Sdk(
        "package.json",
        frozenset({"sdk/go/helpers.ProtocolVersion", "sdk/go/helpers.WellKnownManifestVersion"}),
    ),
    "python": Sdk("sdk/python/pyproject.toml"),
    "ts": Sdk(
        "sdk/ts/package.json",
        frozenset({"./wire.ProtocolVersion", "./wire.WellKnownManifestVersion"}),
    ),
}


class ReleaseError(Exception):
    """The last release cannot be told, so no comparison can be made."""


def _release_version() -> ModuleType:
    """Return scripts/release/version.py, the parser of a release tag, as a module."""
    path = REPO_ROOT / "scripts/release/version.py"
    spec = importlib.util.spec_from_file_location("release_version", path)
    if spec is None or spec.loader is None:
        raise ReleaseError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def parse_version(version: str) -> Spellings:
    """Return a release version, spelled as a tag, npm or PEP 440 spell it, as
    scripts/release/version.py reads it; raise ValueError for any other text."""
    spellings: Spellings = _release_version().parse(version)
    return spellings


def last_release() -> str:
    """Return the newest final release tag merged into HEAD and not on HEAD, or raise."""
    proc = run(["git", "tag", "--merged", "HEAD", "--no-contains", "HEAD", "--sort=-v:refname"])
    for tag in proc.stdout.split():
        try:
            spellings = parse_version(tag)
        except ValueError:
            continue
        if tag.startswith("v") and not spellings.prerelease:
            return str(tag)
    raise ReleaseError(
        "no release tag (vX.Y.Z) is merged into HEAD, so the public API has no release "
        f"to be compared against; fetch the tags: {FETCH_TAGS}"
    )


def major(version: str) -> int:
    """Return the major of a release version, spelled as a tag, npm or PEP 440 spell it."""
    try:
        found: int = _release_version().major(version)
    except ValueError as exc:
        raise ReleaseError(str(exc)) from exc
    return found


def manifest_version(sdk: str) -> str:
    """Return the release version in the SDK's manifest in the tree."""
    manifest = SDKS[sdk].manifest
    try:
        version: str = _release_version().manifest_version(REPO_ROOT / manifest)
    except (OSError, KeyError, ValueError) as exc:
        raise ReleaseError(f"cannot read the release version in {manifest}: {exc}") from exc
    return version


def major_release(sdk: str, last: str) -> bool:
    """Return whether the SDK's next release, after `last`, is a major version, and say so."""
    version = manifest_version(sdk)
    if major(version) <= major(last):
        return False
    sys.stderr.write(
        f"api: {SDKS[sdk].manifest} is at {version}, a major release after {last}, "
        "so its API is not compared\n"
    )
    return True


def protocol_major(version: str) -> str | None:
    """Return the major of a protocol or manifest version (MAJOR.MINOR), or None if it
    has none."""
    head = version.partition(".")[0]
    return head if head.isdigit() else None


def kept(sdk: str, finding: Reported) -> bool:
    """Return whether an API gate keeps `finding`: all but a version constant's new value."""
    if finding.symbol not in SDKS[sdk].version_constants or finding.values is None:
        return True
    old, new = finding.values
    if protocol_major(old) is not None and protocol_major(old) == protocol_major(new):
        sys.stderr.write(
            f"api: {finding.symbol} is a version constant, so a new value within its major "
            "is allowed\n"
        )
        return False
    return True
