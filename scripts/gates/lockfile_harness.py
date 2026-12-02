"""Lockfile builders for the gate tests that read lockfiles (test_lockfiles.py and
test_ratchet_lock_tools.py)."""

from __future__ import annotations

import json

# Small lockfiles, in the formats npm and uv write, of a project `proj` that requires
# `app` and the tool `lint`. lint and app both need `shared`, and lint brings packages
# of its own: two platform binaries (npm), or `lint-util` (uv).


def npm_entry(version: str = "1.0.0", **fields: dict[str, str]) -> dict[str, object]:
    """Return an npm package entry at `version`; `fields` are its dependency maps."""
    return {"version": version, **fields}


def npm_lock(lint: str = "2.0.0", /, **extra: dict[str, object]) -> dict[str, dict[str, object]]:
    """Return the packages of proj's npm lockfile, with lint and its binaries at `lint`.

    `extra` adds or replaces packages by install path, in which `~` is `node_modules/`.
    """
    binaries = {"lint-x64": lint, "lint-arm64": lint}
    project: dict[str, object] = {
        "name": "proj",
        "dependencies": {"app": "^1"},
        "devDependencies": {"lint": lint},
    }
    packages: dict[str, dict[str, object]] = {
        "": project,
        "node_modules/lint": npm_entry(
            lint, optionalDependencies=binaries, dependencies={"shared": "^1"}
        ),
        **{f"node_modules/{name}": npm_entry(lint) for name in binaries},
        "node_modules/app": npm_entry(dependencies={"shared": "^1"}),
        "node_modules/shared": npm_entry(),
    }
    return {**packages, **{path.replace("~", "node_modules/"): e for path, e in extra.items()}}


def npm_text(packages: dict[str, dict[str, object]]) -> str:
    """Return the text of an npm lockfile (lockfileVersion 3) holding `packages`."""
    return json.dumps({"name": "proj", "lockfileVersion": 3, "packages": packages}, indent=2)


UV_REGISTRY = 'registry = "https://pypi.org/simple"'


def uv_entry(name: str, version: str, *deps: str, source: str = UV_REGISTRY) -> str:
    """Return a uv.lock package entry; each of `deps` is the body of a dependency's table."""
    needed = ", ".join(f"{{ {d} }}" for d in deps)
    return (
        f'[[package]]\nname = "{name}"\nversion = "{version}"\n'
        f"source = {{ {source} }}\ndependencies = [{needed}]\n"
    )


def uv_lock(*entries: str, tail: str = "", **versions: str) -> str:
    """Return proj's uv.lock, with `entries` after its packages and `tail` at its end.

    `versions` sets the version of proj, app, lint, lint_util (lint-util) or shared.
    proj requires lint in its `gates` group; the lockfile records that twice.
    """
    v = {"proj": "1.0.0", "app": "1.0.0", "lint": "2.0.0", "lint_util": "1.0.0", **versions}
    project = (
        f'[[package]]\nname = "proj"\nversion = "{v["proj"]}"\nsource = {{ editable = "." }}\n'
        'dependencies = [{ name = "app" }]\n\n'
        '[package.dev-dependencies]\ngates = [{ name = "lint" }]\n\n'
        '[package.metadata]\nrequires-dist = [{ name = "app", specifier = ">=1" }]\n\n'
        "[package.metadata.requires-dev]\n"
        f'gates = [{{ name = "lint", specifier = "=={v["lint"]}" }}]\n'
    )
    base = (
        project,
        uv_entry("app", v["app"], 'name = "shared"'),
        uv_entry("lint", v["lint"], 'name = "lint-util"', 'name = "shared"'),
        uv_entry("lint-util", v["lint_util"]),
        uv_entry("shared", v.get("shared", "1.0.0")),
    )
    return "version = 1\nrevision = 3\n\n" + "\n".join((*base, *entries)) + tail
