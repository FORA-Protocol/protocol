#!/usr/bin/env bash
# Read the Python release back from PyPI, the way a consumer installs it.
# The release workflow's verify job runs this after publication; it can be run by
# hand too. Takes the tag and installs its PEP 440 spelling
# (scripts/release/version.py): v1.3.0-beta.1 is 1.3.0b1.
#   1. both release wheels (scripts/release/files.sh) show up on PyPI's index, in the
#      form uv resolves against: the same URL, the same Accept header and a compressed
#      answer (see below). PyPI's CDN keeps that page for up to a day. An upload marks
#      every cached copy stale, and for 5 minutes after that the CDN can still answer a
#      request for a copy with the old page while it fetches the new one
#      (stale-while-revalidate, RFC 5861 section 3), so this waits, up to 30 lookups
#      30 seconds apart;
#   2. the SDK wheel installs and imports, with fora-protocol resolved from PyPI
#      through the SDK's exact pin, the resolution a consumer's install performs
#      and the one no pre-publish check can make (both files are handed to it). It
#      runs once, so a real failure fails at once instead of being retried for the
#      whole wait;
#   3. both sdists download from PyPI and rebuild into working wheels.
# fora-protocol is always named as a constraint, never as a request: the SDK's pin
# still has to pull it in, and a uv before 0.12.0 then takes the prerelease too
# (smoke-python.sh says why). For a final release, and under the uv the workflow
# pins, the constraint changes nothing; one command serves both.
#   scripts/release/verify-pypi.sh v1.2.3
#   scripts/release/verify-pypi.sh v1.3.0-beta.1
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
v=$(python3 "$here/version.py" "$1" python)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
# The Accept header uv 0.12.11 sends for an index page (MediaType::pypi in its
# registry client). PyPI varies the page on Accept and Accept-Encoding, and its CDN
# caches a separate copy for each format and each encoding: uv asks for a compressed
# page (Accept-Encoding: gzip, deflate, zstd), so the wait asks for one too
# (--compressed), and both requests select the same copy.
accept='application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.2, text/html;q=0.01'
files=$("$here/files.sh" "$1")
wheels=(); while read -r f; do case "$f" in *.whl) wheels+=("$f") ;; esac; done <<<"$files"

indexed() { # indexed: each wheel is listed on its project's index page
  local w p
  for w in "${wheels[@]}"; do
    p=${w%%-*}; p=${p//_/-}
    curl -sf --compressed -H "Accept: $accept" "https://pypi.org/simple/$p/" \
      | jq -e --arg f "$w" 'any(.files[]; .filename == $f)' >/dev/null || return 1
  done
}
for i in $(seq 1 30); do
  indexed && break
  [ "$i" = 30 ] && { echo "::error::PyPI's index does not list ${wheels[*]} after 15 minutes"; exit 1; }
  sleep 30
done
"$here/smoke-python.sh" --constraint "fora-protocol==$v" "fora-protocol-sdk==$v" \
  || { echo "::error::fora-protocol-sdk $v is on PyPI's index but does not install and import"; exit 1; }

# The wheel install proves the release is on PyPI, but the per-version JSON page
# behind the CDN can still answer 404 for a short while after that, so the lookup
# retries, 6 times 30 seconds apart. jq -e fails when the page lists no sdist, so
# that is retried as well.
for n in fora-protocol fora-protocol-sdk; do
  for i in 1 2 3 4 5 6; do
    url=$(curl -sSf "https://pypi.org/pypi/$n/$v/json" | jq -er '.urls[] | select(.packagetype == "sdist") | .url') && break
    [ "$i" = 6 ] && { echo "::error::$n $v sdist not visible on PyPI after 3 minutes"; exit 1; }
    sleep 30
  done
  curl -sSfL -o "$work/$(basename "$url")" "$url" || { echo "::error::cannot download $url"; exit 1; }
done
"$here/smoke-python.sh" "$work"/*.tar.gz
echo "verify-pypi ok: $v"
