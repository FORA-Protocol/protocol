"""The gates' reads of the git history, the one place they run git rev-list, show,
merge-base, tag and archive: ratchet.py's --base-ref check, api_rules.py and api_diff.py.

The --base-ref check reads where HEAD's history left the ref (`merge_base`), what git
sees renamed, copied and changed since that commit (`changes_since`), the paths of
the files at it (`paths_at`), and a file as it was there (`git_show`). The API gates
read the release tags (`release_tags`) and a release's files (`archive`, `paths_at`,
`git_show`); the TypeScript gate also reads HEAD (`head`), where its history left the
ref (`merge_base`), and the first commit that changed a path on a first-parent history
(`first_change`). Each runs git through scope.run. A git failure that leaves nothing
to compare goes to the `fail` the caller passes, which does not return; `git_show`
returns None when git cannot show the file, which includes a file that does not
exist at the commit. The module needs only the Python standard library.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, NoReturn

from carry import Changes
from scope import ToolError, run

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def git(fail: Callable[[str], NoReturn], *args: str, ok: tuple[int, ...] = (0,)) -> str:
    """Return the output of git `args`; a git that cannot start or exits with a code not
    in `ok` goes to `fail`, with the command and its output."""
    try:
        return run(["git", *args], ok=ok).stdout
    except ToolError as exc:
        fail(str(exc))


def git_show(commit: str, rel: str) -> str | None:
    """Return the file `rel` as of `commit`, or None if git cannot show it (it does not
    exist there, or git failed)."""
    proc = run(["git", "show", f"{commit}:{rel}"], ok=None)
    return proc.stdout if proc.returncode == 0 else None


def paths_at(commit: str, fail: Callable[[str], NoReturn]) -> frozenset[str]:
    """Return the paths of the files in `commit`."""
    return frozenset(
        p for p in git(fail, "ls-tree", "-r", "-z", "--name-only", commit).split("\0") if p
    )


def changes_since(commit: str, fail: Callable[[str], NoReturn]) -> Changes:
    """Return what git sees renamed, copied and changed between `commit` and the tree now.

    The tree includes uncommitted edits to tracked files; a new file counts once
    it is staged.
    """
    fields = git(
        fail, "diff", "--name-status", "-z", "-M", "-C", "--no-color", "--no-ext-diff", commit
    ).split("\0")
    renames: dict[str, str] = {}
    copies: list[tuple[str, str]] = []
    changed: set[str] = set()
    i = 0
    while i + 1 < len(fields):
        status, path = fields[i], fields[i + 1]
        if status[:1] not in ("R", "C"):
            changed.add(path)
            i += 2
            continue
        new = fields[i + 2]
        if status[0] == "R":
            renames[path] = new
            changed.add(path)
        else:
            copies.append((path, new))
        changed.add(new)
        i += 3
    return Changes(renames, tuple(copies), frozenset(changed))


def merge_base(ref: str, fail: Callable[[str], NoReturn]) -> str:
    """Return the commit where HEAD's history left `ref`'s: their merge base.

    Comparing there, rather than with the tip of `ref`, holds a change to what it
    added: a branch behind `ref` is not failed for an entry that `ref` dropped
    after the branch left it. The caller names the commit on stderr.
    """
    # Both exit 1, with nothing on stdout, for what the messages below say.
    commit = git(fail, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", ok=(0, 1)).strip()
    if not commit:
        fail(f"--base-ref {ref} does not name a commit here (fetch it, or check its spelling)")
    base = git(fail, "merge-base", commit, "HEAD", ok=(0, 1)).strip()
    if not base:
        fail(f"--base-ref {ref} has no history in common with HEAD here (fetch the full history)")
    return base


def head(fail: Callable[[str], NoReturn]) -> str:
    """Return the commit HEAD names."""
    return git(fail, "rev-parse", "--verify", "HEAD").strip()


def first_change(commit: str, path: str, fail: Callable[[str], NoReturn]) -> str | None:
    """Return the first commit on `commit`'s first-parent history that changed `path`, or
    None if none did.

    On that history a merged branch is its merge, so the branch's own commits are not
    read.
    """
    changed = git(fail, "rev-list", "--first-parent", commit, "--", path).split()
    return changed[-1] if changed else None


def release_tags(fail: Callable[[str], NoReturn]) -> list[str]:
    """Return the tags merged into HEAD and not on it, newest version first."""
    return git(
        fail, "tag", "--merged", "HEAD", "--no-contains", "HEAD", "--sort=-v:refname"
    ).split()


def archive(commit: str, out: Path, fail: Callable[[str], NoReturn]) -> None:
    """Write the files of `commit` into the tar file `out`."""
    git(fail, "archive", "--format=tar", "-o", str(out), commit)
