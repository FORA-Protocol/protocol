"""What a gate test needs of this checkout's tools: the files a gate declares, and the
installed tools linked into a throwaway repository.

Each gate script declares its tool files (toolfiles.py); a test copies exactly those
into its repository, so a tool file the gate gains is copied without a test edit.
Installed environments, such as npm's node_modules, are linked, not copied, and kept
out of the repository's commits.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from scope import REPO_ROOT
from toolfiles import declare, path_of

if TYPE_CHECKING:
    from ratchet_harness import GateRepo

# What node-tools.sh check runs besides itself, to compare node_modules with its lock.
NPM_CHECK = ("tool-helper.sh", "npm_installed.py")


def gate_tool_files(name: str, *, parts: bool = False) -> list[str]:
    """Return the files gate-`name`.sh and its helper pass as tool files: the whole files
    only, or with `parts` also each file the gate names only a part of."""
    script = f"scripts/gates/gate-{name}.sh"
    found = declare((REPO_ROOT / script).read_text(), script, lambda p: (REPO_ROOT / p).read_text())
    files = {path_of(t) for t in found.tool_files if parts or path_of(t) == t}
    return sorted(files)


def link(repo: GateRepo, *paths: str) -> None:
    """Link each of `paths`, from the repository root, to this checkout's, and keep it out
    of the repository's commits through its staged .gitignore."""
    for path in paths:
        target = repo.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.symlink_to(REPO_ROOT / path)
    with (repo.root / ".gitignore").open("a") as ignore:
        ignore.write("".join(f"/{path}\n" for path in paths))
    repo.git("add", ".gitignore")
