"""The release tag the SDK API gates compare against, and the changes they allow.
(api_diff.report_base picks the commit whose TypeScript reports stand for that tag.)

The last release is the newest final release tag (vX.Y.Z, as scripts/release/version.py
reads a tag) merged into HEAD, other than a tag on HEAD itself: on the run of the
release, HEAD carries the tag being released, which is compared with the release
before it. A tag is what integrators installed, so a break is measured from it, and a
break that several merges made together is still one break against it. Without a tag
nothing can be compared, so the gate fails and says how to fetch the tags.

A major release is not compared. When the major of the version in an SDK's release
manifest (api_diff.SDKS names each one) is above the major of the last release, the
change goes into a release that may break anything, and the gate compares nothing, as
Go treats a module of a new major version as a new module, with no earlier version.

Within a major version an incompatible change fails, with two exceptions, both decided
in kept(): a new value, with the same major and not empty, of a protocol or manifest
version constant (VERSION_CONSTANTS), and a change whose symbol the SDK's changelog
(sdk/<sdk>/CHANGELOG.md) names, as a code span, under `### Breaking` of a section that
is not released yet (listed()).

The module needs only the Python standard library.
"""

from __future__ import annotations

import functools
import importlib.util
import re
import sys
from typing import TYPE_CHECKING, NoReturn, cast

from history import release_tags
from scope import REPO_ROOT

if TYPE_CHECKING:
    from types import ModuleType

    from format_model import Reported
    from version import Spellings

FETCH_TAGS = "git fetch --tags REMOTE (the remote of the FORA-Protocol/protocol repository)"


# The protocol and manifest version constants, each spelled as its gate prints it: in
# Go, sdk/go/helpers/constants.go, which re-exports those of the generated
# gen/go/fora/v1, a package the Go gate does not compare (a Go package is named by its
# directory in the module); in TypeScript, sdk/ts/src/wire.ts, by its entry point.
# Python has none: the pinned griffe compares no attribute values.
# ProtocolVersion is the version of the protocol the SDK speaks, stamped on every
# message's `ver`, and WellKnownManifestVersion is the version of the
# /.well-known/fora.json layout, whose MAJOR a manifest reader gates on (fora.proto,
# "Protocol version"). A minor release of the protocol moves either one within its
# major, and a party reads the value rather than depending on an old one. Any other
# change to one of them (a removal, a retype, a new major, an empty value) and any
# change to another constant still fails.
VERSION_CONSTANTS = frozenset(
    {
        "sdk/go/helpers.ProtocolVersion",
        "sdk/go/helpers.WellKnownManifestVersion",
        "./wire.ProtocolVersion",
        "./wire.WellKnownManifestVersion",
    }
)


class ReleaseError(Exception):
    """The last release cannot be told, so no comparison can be made."""


def _refuse(message: str) -> NoReturn:
    raise ReleaseError(message)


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
    """Return a release version spelled as a tag, or as npm spells it, as
    scripts/release/version.py reads it; raise ValueError for any other text. major()
    reads the PEP 440 spelling too."""
    return cast("Spellings", _release_version().parse(version))


def last_release() -> str:
    """Return the newest final release tag merged into HEAD and not on HEAD, or raise."""
    for tag in release_tags(_refuse):
        try:
            spellings = parse_version(tag)
        except ValueError:
            continue
        if tag.startswith("v") and not spellings.prerelease:
            return tag
    raise ReleaseError(
        "no release tag (vX.Y.Z) is merged into HEAD, so the public API has no release "
        f"to be compared against; fetch the tags: {FETCH_TAGS}"
    )


def major(version: str) -> int:
    """Return the major of a release version, spelled as a tag, npm or PEP 440 spell it."""
    try:
        found = cast("int", _release_version().major(version))
    except ValueError as exc:
        raise ReleaseError(str(exc)) from exc
    return found


def manifest_version(manifest: str) -> str:
    """Return the release version in the release manifest `manifest` in the tree."""
    try:
        version = cast("str", _release_version().manifest_version(REPO_ROOT / manifest))
    except (OSError, KeyError, ValueError) as exc:
        raise ReleaseError(f"cannot read the release version in {manifest}: {exc}") from exc
    return version


def major_release(manifest: str, last: str) -> bool:
    """Return whether the next release of the SDK whose release manifest is `manifest`,
    after `last`, is a major version, and say so."""
    version = manifest_version(manifest)
    if major(version) <= major(last):
        return False
    sys.stderr.write(
        f"api: {manifest} is at {version}, a major release after {last}, "
        "so its API is not compared\n"
    )
    return True


def protocol_major(version: str) -> str | None:
    """Return the major of a protocol or manifest version (MAJOR.MINOR), or None if it
    has none."""
    head = version.partition(".")[0]
    return head if head.isdigit() else None


# A Markdown code span on one line.
CODE_SPAN = re.compile(r"`([^`]+)`")


def breaking_names(changelog: str, sections: frozenset[str]) -> frozenset[str]:
    """Return the code spans under `### Breaking` of the `## ` sections `sections` names."""
    names: set[str] = set()
    unreleased = breaking = False
    for line in changelog.splitlines():
        if line.startswith("## "):
            unreleased, breaking = line[3:].strip() in sections, False
        elif line.startswith("### "):
            breaking = line.strip() == "### Breaking"
        elif unreleased and breaking:
            names.update(CODE_SPAN.findall(line))
    return frozenset(names)


@functools.cache
def listed(sdk: str, manifest: str) -> frozenset[str]:
    """Return the symbols the changelog of `sdk` accepts as broken since the last release.

    A section is not released yet when its heading is `## Unreleased`, or names the
    version in the SDK's release `manifest` while that version is not the last
    release's: a release-preparation change gives the section its version, and the
    run of that release still compares with the release before it. Without a changelog
    nothing is listed.
    """
    changelog = REPO_ROOT / f"sdk/{sdk}/CHANGELOG.md"
    if not changelog.is_file():
        return frozenset()
    sections = {"Unreleased"}
    version = manifest_version(manifest)
    if version != last_release().removeprefix("v"):
        sections |= {version, f"v{version}"}
    return breaking_names(changelog.read_text(encoding="utf-8"), frozenset(sections))


def new_version_value(finding: Reported) -> bool:
    """Return whether `finding` is a version constant's new value within its major."""
    if finding.symbol not in VERSION_CONSTANTS or finding.values is None:
        return False
    old, new = finding.values
    return protocol_major(old) is not None and protocol_major(old) == protocol_major(new)


def kept(sdk: str, manifest: str, finding: Reported) -> bool:
    """Return whether the API gate of `sdk` keeps `finding`: all but a version constant's
    new value and a change the SDK's changelog lists. A finding with no symbol, such as
    a committed report that differs from the code, is always kept."""
    if finding.symbol is None:
        return True
    if new_version_value(finding):
        sys.stderr.write(
            f"api: {finding.symbol} is a version constant, so a new value within its major "
            "is allowed\n"
        )
        return False
    changelog = f"sdk/{sdk}/CHANGELOG.md"
    if finding.symbol in listed(sdk, manifest):
        sys.stderr.write(f"api: {changelog} lists the break of {finding.symbol}\n")
        return False
    sys.stderr.write(
        f"api: to accept the break within this major, name `{finding.symbol}` under "
        f"`### Breaking` of the unreleased section of {changelog}\n"
    )
    return True
