#!/usr/bin/env python3
"""Run one SDK's API tool against the last release, and print what the tool reports.

Each API gate (scripts/gates/gate-api-*.sh) runs this through ratchet.py, which reads
the output with the gate's Format (api_formats.py). The last release, what a major
release is and the one change allowed within a major are api_rules.py's. When the last
release cannot be told or a tool cannot run, the script prints why and exits 3
(REFUSED), a code no API gate's Format counts as a run.

  go: gorelease, over every package of the module but the internal and main ones,
      run on a copy of the files git tracks or would add (gorelease zips the module,
      at most 500 MB, and the installed node_modules are above that). Within a major
      it runs with -base set to the last release, which it downloads from the module
      proxy, and reports each incompatible change. For a major release it runs with
      -version set to the manifest's version instead: it then compares nothing, and
      refuses a module path without that major's suffix.
  python: griffe check, over fora_sdk under sdk/python, against the last release,
      which griffe checks out itself. Its breakages, written on stderr beside its
      log, are printed on stdout, and its exit code, 1 when it reports one, is this
      script's. A major release is not compared.
  ts: API Extractor, over every entry point of the published package written by hand
      (api-extractor.mjs): the export map of sdk/ts/package.json, and the entries of
      gen/ts/package.json's map that scope.GENERATED does not list. It checks each
      entry point's report against the one committed under sdk/ts/api. Within a
      major, each line of the committed reports at the last release that the tree's
      reports no longer have is printed too; until a release carries the reports,
      the reports as first committed stand for it. One JSON line per report.

Usage:  api_diff.py go|python|ts
        api_diff.py ts --update    rewrite sdk/ts/api from the tree
"""

from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING

from api_rules import ReleaseError, last_release, major_release, manifest_version
from history import git_show, paths_at
from scope import REPO_ROOT, generated_by, run

if TYPE_CHECKING:
    import subprocess
    from typing import Any, NoReturn

# The exit code of a comparison that could not be made: no release tag, or a tool that
# failed. ratchet.py fails a gate on it without reading the output.
REFUSED = 3

# A log line of griffe, which writes it beside its breakages: `LEVEL     message`.
GRIFFE_LOG = re.compile(r"^(?:DEBUG|INFO|WARNING|ERROR|CRITICAL)\s")

REPORTS = "sdk/ts/api"
TS_MODULES = "sdk/ts/node_modules"


class ToolError(Exception):
    """A tool the comparison runs could not run, or failed; the message says which."""


def tool(argv: list[str], cwd: Path = REPO_ROOT, ok: tuple[int, ...] = (0,)) -> str:
    """Run `argv` in `cwd` and return its stdout; raise ToolError on any other exit code."""
    try:
        proc: subprocess.CompletedProcess[str] = run(argv, cwd)
    except OSError as exc:
        raise ToolError(f"cannot run {argv[0]}: {exc}") from exc
    if proc.returncode not in ok:
        raise ToolError(
            f"{' '.join(argv[:3])} exited {proc.returncode}:\n{proc.stdout}{proc.stderr}"
        )
    sys.stderr.write(proc.stderr)
    return proc.stdout


def go(tag: str) -> tuple[str, int]:
    """Return gorelease's report and its exit code, 1 when the release is not valid."""
    files = tool(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"])
    with tempfile.TemporaryDirectory() as tmp:
        for rel in filter(None, files.split("\0")):
            source = REPO_ROOT / rel
            if source.is_file():
                (Path(tmp) / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, Path(tmp) / rel)
        version = manifest_version("go")
        flags = [f"-base={tag}"]
        if major_release("go", tag):
            flags = ["-base=none", f"-version=v{version}"]
        try:
            proc = run(["gorelease", *flags], Path(tmp))
        except OSError as exc:
            raise ToolError(f"cannot run gorelease: {exc}") from exc
    sys.stderr.write(proc.stderr)
    if proc.returncode not in (0, 1):
        raise ToolError(f"gorelease exited {proc.returncode}:\n{proc.stdout}{proc.stderr}")
    return proc.stdout, proc.returncode


def python(tag: str) -> tuple[str, int]:
    """Return griffe's breakages and its exit code; nothing for a major release."""
    if major_release("python", tag):
        return "", 0
    argv = ["griffe", "check", "fora_sdk", "-s", "sdk/python", "-a", tag, "-f", "oneline"]
    try:
        proc = run([*argv, "--no-color"])
    except OSError as exc:
        raise ToolError(f"cannot run griffe: {exc}") from exc
    if proc.returncode not in (0, 1):
        raise ToolError(f"griffe exited {proc.returncode}:\n{proc.stdout}{proc.stderr}")
    lines = proc.stderr.splitlines(keepends=True)
    sys.stderr.write(proc.stdout + "".join(line for line in lines if GRIFFE_LOG.match(line)))
    return "".join(line for line in lines if not GRIFFE_LOG.match(line)), proc.returncode


def entry_points() -> list[dict[str, str]]:
    """Return the published package's entry points written by hand: subpath and source."""
    found = []
    for root in ("sdk/ts", "gen/ts"):
        exports = json.loads((REPO_ROOT / root / "package.json").read_text(encoding="utf-8"))
        for subpath, target in exports["exports"].items():
            prefix, _, suffix = target.removeprefix("./").partition("*")
            for path in sorted((REPO_ROOT / root).glob(f"{prefix}*{suffix}" if _ else prefix)):
                source = path.relative_to(REPO_ROOT).as_posix()
                name = path.name.removesuffix(suffix) if _ else ""
                if generated_by(source) is None:
                    found.append({"subpath": subpath.replace("*", name), "source": source})
    return found


def extracted(mode: str, work: Path) -> list[dict[str, Any]]:
    """Return the line api-extractor.mjs prints for each entry point of the tree.

    tsc writes the declarations of the entry points, with the tree's own
    sdk/ts/tsconfig.json and the Node types of sdk/ts/node_modules, and the driver
    reads them.
    """
    entries = entry_points()
    dts, config = work / "dts", work / "declarations.tsconfig.json"
    options = {
        "noEmit": False,
        "declaration": True,
        "emitDeclarationOnly": True,
        "allowJs": False,
        "checkJs": False,
        "types": ["node"],
        "typeRoots": [str(REPO_ROOT / TS_MODULES / "@types")],
        "rootDir": str(REPO_ROOT),
        "outDir": str(dts),
    }
    tsconfig = {
        "extends": str(REPO_ROOT / "sdk/ts/tsconfig.json"),
        "compilerOptions": options,
        "include": [],
        "files": [str(REPO_ROOT / e["source"]) for e in entries],
    }
    config.write_text(json.dumps(tsconfig), encoding="utf-8")
    tool([str(REPO_ROOT / TS_MODULES / ".bin/tsc"), "-p", str(config)])
    driver = ["node", "scripts/gates/api-extractor.mjs", mode, str(dts), json.dumps(entries)]
    try:
        return [json.loads(line) for line in tool(driver).splitlines() if line]
    except ValueError as exc:
        raise ToolError(f"api-extractor.mjs printed a line that is not JSON: {exc}") from exc


def committed_reports() -> set[str]:
    return {p.relative_to(REPO_ROOT).as_posix() for p in (REPO_ROOT / REPORTS).rglob("*.api.md")}


# The lines of a report that declare nothing: a comment, an import, and a line that
# only closes a declaration.
NOT_DECLARED = re.compile(r"^\s*(?://|import |[})\];,\s]*$)")


def declared(report: str | None) -> Counter[str]:
    """Return each declaration line of a report's ```ts block, with its count."""
    block = re.search(r"^```ts\n(.*?)^```", report or "", re.MULTILINE | re.DOTALL)
    lines = block[1].splitlines() if block else []
    return Counter(line.rstrip() for line in lines if not NOT_DECLARED.match(line))


def refuse(message: str) -> NoReturn:
    raise ToolError(message)


def report_base(tag: str) -> str | None:
    """Return the commit whose committed reports stand for the release `tag`, or None.

    That is the tag when it carries reports, and otherwise the commit that first
    added sdk/ts/api.
    """
    if any(p.startswith(f"{REPORTS}/") for p in paths_at(tag, refuse)):
        return tag
    added = tool(["git", "log", "--diff-filter=A", "--format=%H", "--reverse", "--", REPORTS])
    return added.split()[0] if added.split() else None


def removed(base: str, reports: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Return, for each report at `base`, the declaration lines the tree's report lacks."""
    rows = []
    for path in sorted(p for p in paths_at(base, refuse) if p.startswith(f"{REPORTS}/")):
        old = declared(git_show(base, path))
        new = declared(reports[path]["text"] if path in reports else None)
        if old - new:
            gone, added = sorted((old - new).elements()), sorted((new - old).elements())
            rows.append({"report": path, "messages": [], "removed": gone, "added": added})
    return rows


def ts(tag: str) -> tuple[str, int]:
    with tempfile.TemporaryDirectory() as tmp:
        reports = {f"{REPORTS}/{row['report']}": row for row in extracted("check", Path(tmp))}
    rows = [{"report": path, "messages": row["messages"]} for path, row in reports.items()]
    orphaned = {"id": "orphaned-report", "text": "no entry point has this report"}
    rows += [
        {"report": p, "messages": [orphaned]} for p in sorted(committed_reports() - reports.keys())
    ]
    base = None if major_release("ts", tag) else report_base(tag)
    if base is not None:
        rows += removed(base, reports)
    return "".join(json.dumps(r) + "\n" for r in rows), 0


def update() -> None:
    """Write the report of every entry point of the tree into sdk/ts/api, and remove the rest."""
    with tempfile.TemporaryDirectory() as tmp:
        rows = extracted("write", Path(tmp))
    written = {f"{REPORTS}/{row['report']}" for row in rows}
    for stale in committed_reports() - written:
        (REPO_ROOT / stale).unlink()
    sys.stderr.write(f"api_diff: wrote {len(rows)} API reports into {REPORTS}\n")


SDKS = {"go": go, "python": python, "ts": ts}


def main(argv: list[str]) -> int:
    try:
        if argv == ["ts", "--update"]:
            update()
            return 0
        if len(argv) != 1 or argv[0] not in SDKS:
            sys.stderr.write(f"usage: api_diff.py {'|'.join(SDKS)}, or api_diff.py ts --update\n")
            return 2
        tag = last_release()
        sys.stderr.write(f"api_diff: comparing the {argv[0]} SDK's public API against {tag}\n")
        out, code = SDKS[argv[0]](tag)
    except (ReleaseError, ToolError) as exc:
        sys.stderr.write(f"api_diff: {exc}\n")
        return REFUSED
    sys.stdout.write(out)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
