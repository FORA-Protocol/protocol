#!/usr/bin/env python3
"""Check that every gate reads exactly the hand-written files of its languages.

scope.py defines the hand-written code and, in GATES, which gates read each
language. This script asks each gate's tool which files it reads, the way the
gate runs it, and prints one problem per line:

- a hand-written file that a gate of its language does not read;
- a generated file, or a file outside the scope, that a gate reads as one of its
  own files;
- an entry of scope.GENERATED that matches no tracked file, a listed file with no
  generated header, and a file with a generated header that GENERATED does not
  list.

How each tool's files are found:
- go-lint and go-format: golangci-lint reads the packages of `./...` in each Go
  module that `go-tools.sh modules` lists, which `go list` names there with every
  file of each package (built under the `run.build-tags` of .golangci.yml, as the
  linters build it), minus the paths that the
  `exclusions` of the linters and of the formatters in .golangci.yml remove.
  golangci-lint has no file listing, so this is derived from its config.
- python-lint: `ruff check --show-files` over the files the Python gates pass,
  which are `scope.py files --language python`. python-format: `ruff format`
  has no listing; it reads the same files, because ruff.toml has no format-only
  exclusion (checked here).
- python-types: the sources `mypy -v` reports it found among the same files.
- python-ty: the files `ty check -vv` reports it checked among the same files.
- ts-format and ts-lint: the files biome reports processing (`--verbose`), run
  with the command the gate runs.
- ts-types: the root files of each tsc project gate-ts-types.sh passes to
  tsc-projects.sh, from `tsc --showConfig`. A file a project imports is read for
  its types and is not counted, so a generated module an SDK file imports is not
  a problem.
- astro-types: the .astro files website/scripts/astro-check.mjs reports it
  checked, run as the gate runs it.
- duplication: the files of jscpd's report (statistics.formats.*.sources), run
  through scripts/gates/jscpd-report.sh as the gate runs it.
  jscpd leaves a one-line file out of its report; a file shorter than the
  smallest clone .jscpd.json reports (minLines) cannot hold one, so such a file
  is not required there.
- make-lint: checkmake has no listing; it reads the files `go-tools.sh
  ratchet-make` appends to its command, which are `scope.py files --language
  make`, when gate-make-lint.sh runs that step (checked here).
- file-length and inline-suppressions: their scanners read scope.sources(), so
  they read exactly the scope by construction and are not asked.

Usage:  scope_coverage.py   (prints the problems; exits 1 when there is one)
"""

from __future__ import annotations

import json
import re
import sys
import tomllib
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, NoReturn

import scope
from scope import (
    GATES,
    REPO_ROOT,
    check_generated,
    gated_files,
    generated_by,
    hand_written,
    language_of,
    read,
)
from toolfiles import tool_args, words

if TYPE_CHECKING:
    import subprocess
    from pathlib import Path

VENV = "sdk/python/.venv/bin"
NODE = "sdk/ts/node_modules/.bin"
JSCPD = "scripts/gates/node_modules/.bin/jscpd"


def run(argv: list[str], *, ok: tuple[int, ...] = (0, 1)) -> subprocess.CompletedProcess[str]:
    """Run a tool the way its gate does; exit with the reason when it fails."""
    try:
        return scope.run(argv, ok=ok)
    except scope.ToolError as exc:
        raise SystemExit(f"scope_coverage: {exc}") from exc


def rel(path: str, base: Path = REPO_ROOT) -> str:
    p = (base / path).resolve()
    try:
        return p.relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return p.as_posix()


GOLANGCI = REPO_ROOT / ".golangci.yml"
# `key:` and its value, on a line indented under a top-level section.
_YAML_KEY = re.compile(r"^\s+([\w-]+):(.*)$")
# A block-list item this reader can read whole: plain, 'single' or "double" quoted, with no
# comment after it, no escape inside double quotes and no anchor, tag, flow or mapping.
_YAML_ITEM = re.compile(r"""^\s+- (?:'([^']*)'|"([^"\\]*)"|([^\s'"#&*!|>\[{][^\s#]*))\s*$""")
_YAML_SKIP = re.compile(r"^\s*(#|$)")


@dataclass
class _YamlKey:
    """An indented key of a YAML file, and the other lines up to the next key (its list
    items, when it has a block list), by line number."""

    number: int
    section: str
    name: str
    value: str
    items: list[tuple[int, str]] = field(default_factory=list)


def _yaml_keys(config: Path) -> list[_YamlKey]:
    """Every indented key of `config`, with the lines that follow it up to the next key."""
    keys: list[_YamlKey] = []
    section, last = "", None
    for number, line in enumerate(config.read_text().splitlines(), 1):
        if _YAML_SKIP.match(line):
            continue
        if re.match(r"^\w", line):
            section, last = line.split(":")[0], None
        elif m := _YAML_KEY.match(line):
            last = _YamlKey(number, section, m[1], m[2].strip())
            keys.append(last)
        elif last is not None:
            last.items.append((number, line))
    return keys


def golangci_list(section: str, key: str, config: Path = GOLANGCI) -> list[str]:
    """Return the items of the block list at `key` under the top-level `section` of a
    golangci-lint config, or [] when the section has no such key.

    The config is read line by line, in the forms .golangci.yml uses: `key:` followed by
    `- item` lines, each plain, 'single' or "double" quoted; `key: &name`, which also
    anchors that list; and `key: *name`, which reads a list anchored before it. Every
    other form of that key exits with the line and the reason: a flow list (`[a]`), a
    scalar, an item with a comment after it, an item this reader cannot unquote or that
    is not a scalar, an alias of no anchored list, a key with no items, and the key
    written twice. So a config this reader misreads fails the gate at the config line,
    instead of handing the gate a wrong list that it would then blame on the files.
    """

    def refuse(number: int, reason: str) -> NoReturn:
        raise SystemExit(f"scope_coverage: {config.name}:{number}: {reason}; cannot read it")

    keys = _yaml_keys(config)
    found = [k for k in keys if k.section == section and k.name == key]
    if not found:
        return []
    if len(found) > 1:
        refuse(found[1].number, f"`{key}:` is written twice under `{section}:`")
    target = found[0]
    if alias := re.fullmatch(r"\*(\S+)", target.value):
        anchored = [k for k in keys[: keys.index(target)] if k.value == f"&{alias[1]}"]
        if not anchored:
            refuse(target.number, f"`*{alias[1]}` aliases no list anchored before it")
        target = anchored[-1]
    elif target.value and not re.fullmatch(r"&\S+", target.value):
        refuse(target.number, f"`{key}: {target.value}` is not a block list")
    if not target.items:
        refuse(target.number, f"`{target.name}:` has no list items")
    items: list[str] = []
    for number, line in target.items:
        item = _YAML_ITEM.match(line)
        if item is None:
            refuse(number, f"the list item `{line.strip()}`")
        items.append(next(g for g in item.groups() if g is not None))
    return items


def golangci_exclusions(config: Path = GOLANGCI) -> dict[str, list[re.Pattern[str]]]:
    """Return the `exclusions.paths` regexes of the linters and of the formatters."""
    return {
        section: [re.compile(p) for p in golangci_list(section, "paths", config)]
        for section in ("linters", "formatters")
    }


def golangci_build_tags(config: Path = GOLANGCI) -> list[str]:
    """Return the `run.build-tags` of a golangci-lint config, the tags its build selects."""
    return golangci_list("run", "build-tags", config)


def go_files() -> dict[str, set[str]]:
    """Return the files the linters and the formatters read.

    The linters type-check packages, so they read the files the build selects
    under the build tags .golangci.yml gives them (`run.build-tags`). The
    formatters read every Go file of a package directory, those a build
    constraint leaves out (IgnoredGoFiles) too.
    """
    built = "{{.GoFiles}}{{.CgoFiles}}{{.TestGoFiles}}{{.XTestGoFiles}}"
    tags = golangci_build_tags()
    listing = [
        "list",
        *(["-tags", ",".join(tags)] if tags else []),
        "-f",
        "{{.Dir}}\t" + built + "\t{{.IgnoredGoFiles}}",
        "./...",
    ]
    modules = run(["scripts/gates/go-tools.sh", "modules"], ok=(0,)).stdout.split()
    # The lint gate reads every module only when its command runs golangci-lint in
    # each (go-tools.sh each-module); otherwise only the root's `./...`.
    gate = (REPO_ROOT / "scripts/gates/gate-go-lint.sh").read_text()
    each = tool_args(gate, "scripts/gates/go-tools.sh")[:1] == ["each-module"]
    linted, formatted = set(), set()
    for module in modules:
        listed = run(["go", "-C", module, *listing], ok=(0,)).stdout.splitlines()
        for directory, names, ignored in (line.split("\t") for line in listed):
            files = {rel(f"{directory}/{n}") for n in re.findall(r"[^\[\] ]+\.go", names)}
            if each or module == ".":
                linted |= files
            formatted |= files | {
                rel(f"{directory}/{n}") for n in re.findall(r"[^\[\] ]+\.go", ignored)
            }
    excluded = golangci_exclusions()
    return {
        "go-lint": {f for f in linted if not any(p.search(f) for p in excluded["linters"])},
        "go-format": {f for f in formatted if not any(p.search(f) for p in excluded["formatters"])},
    }


def python_files() -> dict[str, set[str]]:
    helper = (REPO_ROOT / "scripts/gates/python-tools.sh").read_text()
    if "scope.py files --language python" not in helper:
        raise SystemExit(
            "scope_coverage: python-tools.sh does not pass `scope.py files --language python`, "
            "so the files the Python gates read are not known"
        )
    ruff_toml = tomllib.loads((REPO_ROOT / "ruff.toml").read_text())
    if {"exclude", "extend-exclude"} & set(ruff_toml.get("format", {})):
        raise SystemExit("scope_coverage: ruff.toml excludes files from ruff format alone")
    given = hand_written(["python"])
    shown = run([f"{VENV}/ruff", "check", "--show-files", *given]).stdout
    ruff = {rel(line.strip()) for line in shown.splitlines() if line.strip()}
    log = run([f"{VENV}/mypy", "--config-file", "mypy.ini", "-v", *given]).stderr
    mypy = {rel(p) for p in re.findall(r"Found source:\s+BuildSource\(path='([^']+)'", log)}
    log = run([f"{VENV}/ty", "check", "--config-file", "ty.toml", "-vv", *given]).stderr
    ty = {rel(p) for p in re.findall(r"DEBUG Checking file '([^']+)'", log)}
    return {"python-lint": ruff, "python-format": ruff, "python-types": mypy, "python-ty": ty}


def make_files() -> set[str]:
    helper = (REPO_ROOT / "scripts/gates/go-tools.sh").read_text()
    gate = (REPO_ROOT / "scripts/gates/gate-make-lint.sh").read_text()
    if "scope.py files --language make" not in helper or "ratchet-make" not in words(gate):
        raise SystemExit(
            "scope_coverage: gate-make-lint.sh does not run `go-tools.sh ratchet-make`, or that "
            "does not pass `scope.py files --language make`, so what checkmake reads is not known"
        )
    return set(hand_written(["make"]))


def biome_files(argv: list[str]) -> set[str]:
    out = run([f"{NODE}/biome", *argv, "--verbose", "--max-diagnostics=0"]).stdout
    block = out.split("Files processed:", 1)[-1] if "Files processed:" in out else ""
    return {rel(m) for m in re.findall(r"^\s+- (\S+)$", block, re.MULTILINE)}


def tsc_files() -> set[str]:
    gate = (REPO_ROOT / "scripts/gates/gate-ts-types.sh").read_text()
    # The words after tsc-projects.sh: the path of tsc, then the projects. A tsconfig
    # the gate passes only as a --tool-file, such as one the projects extend, has no
    # files of its own to check.
    projects = sorted(set(tool_args(gate, "scripts/gates/tsc-projects.sh")[1:]))
    files = set()
    for project in projects:
        config = json.loads(run([f"{NODE}/tsc", "-p", project, "--showConfig"], ok=(0,)).stdout)
        base = (REPO_ROOT / project).parent
        files |= {rel(f, base) for f in config.get("files", [])}
    return files


def astro_files() -> set[str]:
    """Return the components the Astro type gate's runner reports it checked."""
    report = json.loads(run(["node", "website/scripts/astro-check.mjs"]).stdout)
    return {rel(path) for path in report["checked"]}


def jscpd_files() -> set[str]:
    """Return the files jscpd reads, with every hand-written file too short for a clone."""
    min_lines = int(json.loads((REPO_ROOT / ".jscpd.json").read_text())["minLines"])
    short = {p for p in hand_written([]) if read(p).count("\n") < min_lines}
    # The gate's own runner, so this reads what the gate reads.
    report = json.loads(run(["bash", "scripts/gates/jscpd-report.sh", JSCPD]).stdout)
    formats = report["statistics"]["formats"].values()
    return short | {rel(source) for f in formats for source in f["sources"]}


def gate_files() -> dict[str, set[str]]:
    files = {**go_files(), **python_files()}
    files["ts-format"] = biome_files(["format"])
    files["ts-lint"] = biome_files(
        ["check", "--formatter-enabled=false", "--html-formatter-enabled=false"]
    )
    files["ts-types"] = tsc_files()
    files["astro-types"] = astro_files()
    files["duplication"] = jscpd_files()
    files["make-lint"] = make_files()
    return files


def problems(read: dict[str, set[str]]) -> list[str]:
    """Return each file a gate misses or reads that it should not, against the scope."""
    out: list[str] = []
    languages = dict(gated_files())
    for path, language in sorted(languages.items()):
        listed = generated_by(path)
        for gate in sorted(read):
            if listed is not None and path in read[gate]:
                out.append(f"{path}: generated ({listed}), but {gate} reads it")
            elif listed is None and gate in GATES[language] and path not in read[gate]:
                out.append(f"{path}: hand-written {language}, but {gate} does not read it")
    for gate, files in sorted(read.items()):
        out += [
            f"{path}: {gate} reads it, but it is not a tracked file in scope"
            for path in sorted(files - languages.keys())
            # jscpd reads only the formats .jscpd.json maps, a file with no suffix as Make.
            if gate == "duplication" or language_of(path)
        ]
    return out


def main() -> int:
    found = check_generated() + problems(gate_files())
    for line in found:
        print(line)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
