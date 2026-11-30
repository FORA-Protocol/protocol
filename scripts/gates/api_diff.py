#!/usr/bin/env python3
"""Run one SDK's API tool against the last release, and print what the tool reports.

Each API gate (scripts/gates/gate-api-*.sh) runs this through ratchet.py, which reads
the output with the gate's Format (api_formats.py). The last release, what a major
release is and the one change allowed within a major are api_rules.py's. When the last
release cannot be told or a tool cannot run, the script prints why and exits 3
(REFUSED), a code no API gate's Format counts as a run.

  go: scripts/gates/goapi, which calls golang.org/x/exp/apidiff on the module's
      packages and prints each incompatible change as a JSON line. Within a major
      it compares the tree with the last release, which git archive writes into a
      temporary directory; the internal and main packages and the generated ones
      (scope.GENERATED, on either side) are not compared. It also checks the
      manifest's version against the module path's major, so a major release needs
      the /vN path, and compares nothing else.
  python: griffe check, over fora_sdk under sdk/python, against the last release,
      which griffe checks out itself. Its breakages, written on stderr beside its
      log, are printed on stdout, and its exit code, 1 when it reports one, is this
      script's; a griffe that fails with a traceback refuses the comparison. A major
      release is not compared.
  ts: API Extractor, over every entry point of the published package written by hand
      (api-extractor.mjs): the export map of sdk/ts/package.json, and the entries of
      gen/ts/package.json's map that scope.GENERATED does not list. It checks each
      entry point's report against the one committed under sdk/ts/api, and reports
      each forgotten export the driver finds outside the generated code. Within a
      major, each line of the committed reports at the last release that the tree's
      reports no longer have, in the same declaration, is printed too; until a
      release carries the reports, those of the commit `report_base` reads from
      --base-ref, which only the TypeScript gate passes, stand for the release's. One
      JSON line per report and check, and one per report that lost declaration lines.

Usage:  api_diff.py go|python|ts [--base-ref REF]
        api_diff.py ts --update    rewrite sdk/ts/api from the tree
"""

from __future__ import annotations

import json
import posixpath
import re
import sys
import tarfile
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import history
from api_rules import ReleaseError, last_release, major_release, manifest_version
from scope import REPO_ROOT, ToolError, generated_by, run, tracked_paths

if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import Any, NoReturn

# The exit code of a comparison that could not be made: no release tag, or a tool that
# failed. ratchet.py fails a gate on it without reading the output.
REFUSED = 3

# A log line of griffe, which writes it beside its breakages: `LEVEL     message`.
GRIFFE_LOG = re.compile(r"^(?:DEBUG|INFO|WARNING|ERROR|CRITICAL)\s")

# The Go API gate's command, a Go module of its own (scripts/gates/go-tools.sh).
GOAPI = "scripts/gates/goapi"
REPORTS = "sdk/ts/api"
# The SDK's own tsconfig, which the analysis config of the TypeScript gate extends.
SDK_TSCONFIG = "sdk/ts/tsconfig.json"


def go(tag: str, _base_ref: str | None, manifest: str) -> tuple[str, int]:
    """Return goapi's rows and its exit code, 1 when it printed one."""
    with tempfile.TemporaryDirectory() as tmp:
        command = str(Path(tmp) / "goapi")
        # goapi is a module of its own, built as such, whatever go.work is around.
        run(["go", "-C", GOAPI, "build", "-o", command, "."], env={"GOWORK": "off"})
        argv = [command, "-version", manifest_version(manifest)]
        paths = tracked_paths("*.go")
        if not major_release(manifest, tag):
            release = Path(tmp) / "release"
            archive = Path(tmp) / "release.tar"
            history.archive(tag, archive, refuse)
            with tarfile.open(archive) as tar:
                paths += tar.getnames()
                tar.extractall(release, filter="data")
            argv += ["-base", str(release)]
        for directory in sorted(generated_packages(paths)):
            argv += ["-skip", directory]
        proc = run(argv, ok=(0, 1))
    sys.stderr.write(proc.stderr)
    return proc.stdout, proc.returncode


def generated_packages(paths: list[str]) -> set[str]:
    """Return the directories of `paths` whose Go files, tests aside, are all generated."""
    generated: dict[str, bool] = {}
    for path in paths:
        if path.endswith(".go") and not path.endswith("_test.go"):
            directory = posixpath.dirname(path) or "."
            generated[directory] = generated.get(directory, True) and bool(generated_by(path))
    return {directory for directory, all_generated in generated.items() if all_generated}


def python(tag: str, _base_ref: str | None, manifest: str) -> tuple[str, int]:
    """Return griffe's breakages and its exit code; nothing for a major release."""
    if major_release(manifest, tag):
        return "", 0
    argv = ["griffe", "check", "fora_sdk", "-s", "sdk/python", "-a", tag, "-f", "oneline"]
    proc = run([*argv, "--no-color"], ok=(0, 1))
    if "Traceback (most recent call last):" in proc.stderr:
        raise ToolError(f"griffe failed:\n{proc.stderr}")
    lines = proc.stderr.splitlines(keepends=True)
    sys.stderr.write(proc.stdout + "".join(line for line in lines if GRIFFE_LOG.match(line)))
    return "".join(line for line in lines if not GRIFFE_LOG.match(line)), proc.returncode


def entry_points(manifest: str) -> list[dict[str, str]]:
    """Return the published package's entry points written by hand: subpath and source.

    The published export map is composed of the maps the SDK's `manifest` lists in
    config.exportMaps, which sdk/ts/scripts/build.mjs reads too.
    """
    found = []
    sdk = json.loads((REPO_ROOT / manifest).read_text(encoding="utf-8"))
    for root in sdk["config"]["exportMaps"]:
        exports = json.loads((REPO_ROOT / root / "package.json").read_text(encoding="utf-8"))
        for subpath, target in exports["exports"].items():
            prefix, star, suffix = target.removeprefix("./").partition("*")
            for path in sorted((REPO_ROOT / root).glob(f"{prefix}*{suffix}" if star else prefix)):
                source = path.relative_to(REPO_ROOT).as_posix()
                name = path.name.removesuffix(suffix) if star else ""
                if generated_by(source) is None:
                    found.append({"subpath": subpath.replace("*", name), "source": source})
    return found


def extracted(work: Path, manifest: str) -> list[dict[str, Any]]:
    """Return the line api-extractor.mjs prints for each entry point of the tree, with
    its report's `path` from the repository root.

    tsc writes the declarations of the entry points, and the driver reads them, both
    under one analysis config: the tree's own sdk/ts/tsconfig.json, the Node types
    of sdk/ts/node_modules, and its packages for the declarations' imports.
    """
    entries = entry_points(manifest)
    dts, analysis = work / "dts", work / "analysis.tsconfig.json"
    modules = (REPO_ROOT / manifest).parent / "node_modules"
    shared = {
        "allowJs": False,
        "checkJs": False,
        "types": ["node"],
        "typeRoots": [str(modules / "@types")],
        "paths": {"*": [str(modules / "*")]},
    }
    analysis.write_text(
        json.dumps(
            {
                "extends": str(REPO_ROOT / SDK_TSCONFIG),
                "compilerOptions": shared,
                "include": [],
            }
        ),
        encoding="utf-8",
    )
    emit = {"noEmit": False, "declaration": True, "emitDeclarationOnly": True}
    declarations = {
        "extends": str(analysis),
        "compilerOptions": {**emit, "rootDir": str(REPO_ROOT), "outDir": str(dts)},
        "files": [str(REPO_ROOT / e["source"]) for e in entries],
    }
    config = work / "declarations.tsconfig.json"
    config.write_text(json.dumps(declarations), encoding="utf-8")
    sys.stderr.write(run([str(modules / ".bin/tsc"), "-p", str(config)]).stderr)
    setup = {
        "root": str(REPO_ROOT),
        "dts": str(dts),
        "tsconfig": str(analysis),
        "packageJson": str(REPO_ROOT / manifest),
        "entries": entries,
    }
    driver = run(["node", "scripts/gates/api-extractor.mjs", json.dumps(setup)])
    sys.stderr.write(driver.stderr)
    try:
        rows = [json.loads(line) for line in driver.stdout.splitlines() if line]
    except ValueError as exc:
        raise ToolError(f"api-extractor.mjs printed a line that is not JSON: {exc}") from exc
    return [{**row, "path": f"{REPORTS}/{row['report']}"} for row in rows]


def is_report(path: str) -> bool:
    """Say whether `path`, from the repository root, is a committed API report."""
    return path.startswith(f"{REPORTS}/") and path.endswith(".api.md")


def committed_reports() -> set[str]:
    """Return the API reports in the tree."""
    paths = (p.relative_to(REPO_ROOT).as_posix() for p in (REPO_ROOT / REPORTS).rglob("*"))
    return {p for p in paths if is_report(p)}


# The lines of a report that declare nothing: a comment, an import, and a line that
# only closes a declaration.
NOT_DECLARED = re.compile(r"^\s*(?://|import |[})\];,\s]*$)")


# The first line of a top-level declaration in a report, and the name it declares.
DECLARATION = re.compile(
    r"^(?:export )?(?:declare )?(?:abstract )?"
    r"(?:class|const enum|const|enum|function|interface|let|namespace|type|var) ([\w$]+)"
)
# API Extractor's export of a declaration it renamed: `export { Window_2 as Window }`.
RENAMED = re.compile(r"^export \{ ([\w$]+) as ([\w$]+) \}")
REPORT_BLOCK = re.compile(r"^```ts\n(.*?)^```", re.MULTILINE | re.DOTALL)


def parse_report(report: str) -> tuple[Counter[tuple[str, str]], set[str]]:
    """Return each declaration line of a report's ```ts block, keyed by the name the entry
    point exports its declaration as, and the names read from a declaration line.

    A top-level declaration starts at the start of a line (DECLARATION); API Extractor
    writes one it renamed (`interface Document_2<T> {`) without `export`, and exports it
    under its own name on a line of its own. Each line is paired with that name, so a
    member that moves to another declaration reads as removed from the first, and a
    line occurring more than once in a declaration is counted. `unparsed()` checks the
    names read from declaration lines against the type checker's exports.
    """
    block = REPORT_BLOCK.search(report)
    lines = block[1].splitlines() if block else []
    renamed = {m[1]: m[2] for line in lines if (m := RENAMED.match(line))}
    found: Counter[tuple[str, str]] = Counter()
    heads: set[str] = set()
    name = ""
    for line in lines:
        if NOT_DECLARED.match(line):
            continue
        if m := DECLARATION.match(line):
            name = renamed.get(m[1], m[1])
            heads.add(name)
        elif m := RENAMED.match(line):
            name = m[2]
        found[name, line.rstrip()] += 1
    return found, heads


def declared(report: str) -> Counter[tuple[str, str]]:
    """Return each declaration line of a report, keyed by its declaration (parse_report)."""
    return parse_report(report)[0]


def unparsed(row: dict[str, Any]) -> list[dict[str, str]]:
    """Return a message when the declarations read from a report, each from its own
    declaration line, are not the ones the type checker lists as the entry point's
    exports: the comparison would pair lines wrongly."""
    names = parse_report(row["text"])[1]
    exports = set(row["exports"])
    if names == exports:
        return []
    text = (
        f"the comparison reads declarations API Extractor does not export, "
        f"{sorted(names - exports)}, and misses some it does, {sorted(exports - names)}"
    )
    return [{"id": "report-unparsed", "text": text}]


def refuse(message: str) -> NoReturn:
    raise ToolError(message)


def reports_at(commit: str) -> list[str]:
    """Return the paths of the API reports in `commit`, sorted."""
    return sorted(p for p in history.paths_at(commit, refuse) if is_report(p))


def report_base(tag: str, base_ref: str | None) -> str | None:
    """Return the commit whose committed reports stand for the release `tag`, or None.

    That is the tag when it carries reports. Until a release does, it is the commit
    where HEAD's history left `base_ref`, the gate's --base-ref. When that is HEAD
    itself, as on the run of a release tagged on main, its reports are HEAD's own, so
    the first commit that changed sdk/ts/api on `base_ref`'s first-parent history
    stands for the release instead. None when there are no such reports.
    """
    if reports_at(tag):
        return tag
    if base_ref is None:
        refuse(
            f"{tag} carries no API reports, so the reports are compared with those of the "
            "branch this change goes into: pass it as --base-ref"
        )
    left = history.merge_base(base_ref, refuse)
    if left == history.head(refuse):
        base = history.first_change(base_ref, REPORTS, refuse)
        why = f"no commit on the first-parent history of {base_ref} changed {REPORTS}"
    else:
        base = left if reports_at(left) else None
        why = f"{left[:12]}, where HEAD left {base_ref}, carries no API reports"
    if base is None:
        sys.stderr.write(f"api_diff: {why}, so the reports are not compared\n")
    else:
        sys.stderr.write(f"api_diff: comparing the reports with those of {base[:12]}\n")
    return base


def removed(base: str, reports: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Return, for each report at `base`, the declaration lines the tree's report lacks."""
    rows = []
    for path in reports_at(base):
        at_base = history.git_show(base, path)
        if at_base is None or not REPORT_BLOCK.search(at_base):
            refuse(f"{path} at {base[:12]} cannot be read as an API report")
        old = declared(at_base)
        new = declared(reports[path]["text"] if path in reports else "")
        if old - new:
            gone, added = sorted((old - new).elements()), sorted((new - old).elements())
            entry = reports[path]["entry"] if path in reports else None
            row = {"report": path, "entry": entry, "messages": [], "removed": gone, "added": added}
            rows.append(row)
    return rows


def differs(row: dict[str, Any]) -> list[dict[str, str]]:
    """Return a message when the committed report is missing or is not, byte for byte,
    the one API Extractor generated: the removal check reads the committed text as
    API Extractor writes it, and API Extractor's own check ignores whitespace."""
    committed = REPO_ROOT / row["path"]
    if committed.is_file() and committed.read_bytes() == row["text"].encode():
        return []
    text = (
        f"the committed API report is missing or differs from the code: run "
        f"`python3 scripts/gates/api_diff.py ts --update` and commit {REPORTS}"
    )
    return [{"id": "report-differs", "text": text}]


def forgotten(row: dict[str, Any]) -> list[dict[str, str]]:
    """Return a message for each forgotten export of an entry point that is not generated."""
    return [
        {
            "id": "forgotten-export",
            "text": f"{f['name']} ({f['source']}) is named by this entry point's API, and no "
            "entry point exports it",
        }
        for f in row["forgotten"]
        if generated_by(f["source"]) is None
    ]


def ts(tag: str, base_ref: str | None, manifest: str) -> tuple[str, int]:
    with tempfile.TemporaryDirectory() as tmp:
        reports = {row["path"]: row for row in extracted(Path(tmp), manifest)}
    rows = [
        {
            "report": path,
            "messages": [*row["messages"], *differs(row), *unparsed(row), *forgotten(row)],
        }
        for path, row in reports.items()
    ]
    orphaned = {"id": "orphaned-report", "text": "no entry point has this report"}
    rows += [
        {"report": p, "messages": [orphaned]} for p in sorted(committed_reports() - reports.keys())
    ]
    base = None if major_release(manifest, tag) else report_base(tag, base_ref)
    if base is not None:
        rows += removed(base, reports)
    return "".join(json.dumps(r) + "\n" for r in rows), 0


def update() -> None:
    """Write the report of every entry point of the tree into sdk/ts/api, and remove the rest.

    The pinned tools are checked first, as the gate checks them, so a report is never
    written by another API Extractor or TypeScript.
    """
    sys.stderr.write(run(["scripts/gates/node-tools.sh", "check"]).stderr)
    with tempfile.TemporaryDirectory() as tmp:
        rows = extracted(Path(tmp), SDKS["ts"].manifest)
    for row in rows:
        report = REPO_ROOT / row["path"]
        report.parent.mkdir(parents=True, exist_ok=True)
        report.write_bytes(row["text"].encode())
    written = {row["path"] for row in rows}
    for orphan in committed_reports() - written:
        (REPO_ROOT / orphan).unlink()
    sys.stderr.write(f"api_diff: wrote {len(rows)} API reports into {REPORTS}\n")


@dataclass(frozen=True)
class Sdk:
    """One SDK's API gate: its comparison, and the release manifest that holds its
    version, which the release tooling holds to the tag (check-versions.py). The Go
    module has no manifest of its own; the repository's package.json holds its version."""

    compare: Callable[[str, str | None, str], tuple[str, int]]
    manifest: str


SDKS = {
    "go": Sdk(go, "package.json"),
    "python": Sdk(python, "sdk/python/pyproject.toml"),
    "ts": Sdk(ts, "sdk/ts/package.json"),
}


USAGE = "usage: api_diff.py go|python|ts [--base-ref REF], or api_diff.py ts --update\n"


def main(argv: list[str]) -> int:
    try:
        if argv == ["ts", "--update"]:
            update()
            return 0
        sdk, *rest = argv or [""]
        base_ref = rest[1] if rest[:1] == ["--base-ref"] and rest[1:] and not rest[2:] else None
        if sdk not in SDKS or (rest and base_ref is None):
            sys.stderr.write(USAGE)
            return 2
        tag = last_release()
        sys.stderr.write(f"api_diff: comparing the {sdk} SDK's public API against {tag}\n")
        out, code = SDKS[sdk].compare(tag, base_ref, SDKS[sdk].manifest)
    except (ReleaseError, ToolError) as exc:
        sys.stderr.write(f"api_diff: {exc}\n")
        return REFUSED
    sys.stdout.write(out)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
