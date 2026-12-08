#!/usr/bin/env bash
#
# The Python gates' tools, and the step the Python gates (gate-python-format.sh,
# gate-python-lint.sh, gate-python-types.sh, gate-python-ty.sh and gate-api-python.sh) share.
#
# The tools are ruff, mypy, ty and griffe, which the Python SDK API gate
# (gate-api-python.sh) runs. Their versions are pinned in one place, the `gates`
# dependency group of sdk/python/pyproject.toml, and locked in sdk/python/uv.lock.
# They are installed into the SDK's own environment, sdk/python/.venv, because mypy and ty
# read the types of the SDK's dependencies from the environment it runs in; so the
# whole environment, not only the tools, has to match the lock.
#
# Usage:
#   scripts/gates/python-tools.sh venv
#       Print the environment the tools run from, sdk/python/.venv.
#   scripts/gates/python-tools.sh check
#       Exit 1 and print the install command unless sdk/python/.venv holds exactly
#       what sdk/python/uv.lock pins for the SDK, its test extra and the gates group.
#   scripts/gates/python-tools.sh install
#       Create or update sdk/python/.venv from the lock (.github/workflows/gates.yml
#       runs this).
#   scripts/gates/python-tools.sh ratchet GATE FORMAT BASELINE [record] [ARG...] -- CMD...
#       Run `check`, then CMD through ratchet.py for the gate script GATE, with
#       FORMAT and BASELINE and the toolchain's TOOL_FILES, with sdk/python/.venv/bin
#       first on PATH and the hand-written Python files appended to CMD. A first ARG
#       of `record` shrinks the baseline; the other ARGs, such as --base-ref REF and
#       the gate's own --tool-file FILE, go to ratchet.py.
#   scripts/gates/python-tools.sh ratchet-package GATE FORMAT BASELINE [record] [ARG...] -- CMD...
#       The same, with no file list appended: for a gate whose tool reads a package,
#       as griffe does for the Python SDK API gate.

set -euo pipefail
cd "$(dirname "$0")/../.."
source scripts/gates/tool-helper.sh

VENV=sdk/python/.venv
# The tool files of the Python toolchain, which gate_ratchet passes for every Python
# gate: this script, the gates group's pins in the SDK's manifest, and the packages
# of ruff, mypy and ty (with the protobuf stubs mypy reads) in its lock, with the
# dependencies only they bring. griffe's package is passed by gate-api-python.sh,
# the one gate that runs it. The rest of the
# manifest and the lock, such as the SDK's own version and its dependencies, is not
# the tool: an edit to it re-keys nothing.
TOOL_FILES=(
  --tool-file scripts/gates/python-tools.sh
  --tool-file sdk/python/pyproject.toml#dependency-groups.gates
  --tool-file sdk/python/uv.lock#package.ruff
  --tool-file sdk/python/uv.lock#package.mypy
  --tool-file sdk/python/uv.lock#package.ty
  --tool-file sdk/python/uv.lock#package.types-protobuf
  --tool-file sdk/python/uv.lock#package.types-protobuf
)
SYNC=(uv sync --project sdk/python --locked --extra test --group gates)

check() {
  local out
  if ! command -v uv >/dev/null 2>&1; then
    gate_refuse python-tools.sh "uv is not installed" \
      "the uv installer, https://docs.astral.sh/uv/getting-started/installation/"
  fi
  if ! out=$("${SYNC[@]}" --check 2>&1); then
    printf '%s\n' "$out" >&2
    gate_refuse python-tools.sh "$VENV does not match sdk/python/uv.lock"
  fi
}

usage="usage: $0 venv|check|install|ratchet|ratchet-package GATE FORMAT BASELINE [record] [ARG...] -- CMD..."
case "${1:-}" in
  venv)
    echo "$VENV"
    ;;
  check)
    check
    ;;
  install)
    command -v uv >/dev/null 2>&1 || check
    "${SYNC[@]}"
    ;;
  ratchet | ratchet-package)
    [ "$#" -ge 4 ] || { echo "$usage" >&2; exit 2; }
    check
    files=()
    if [ "$1" = ratchet ]; then
      # The hand-written Python files, as scripts/gates/scope.py defines them. Read
      # line by line rather than with mapfile, which the bash 3.2 of macOS lacks.
      listed=$(python3 scripts/gates/scope.py files --language python)
      while IFS= read -r f; do files+=("$f"); done <<<"$listed"
      [ -n "$listed" ] || { echo "python-tools.sh: scope.py listed no Python file" >&2; exit 1; }
    fi
    export PATH="$PWD/$VENV/bin:$PATH"
    shift
    gate_ratchet "$@" ${files[@]+"${files[@]}"}
    ;;
  *)
    echo "$usage" >&2
    exit 2
    ;;
esac
