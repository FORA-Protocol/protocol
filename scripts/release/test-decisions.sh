#!/usr/bin/env bash
# The release scripts' decisions, against stub registries.
# Drives version.py, check-versions.py, out-dir.sh, npm-view.sh, the publish
# scripts, build.sh, smoke-python.sh and the verify scripts unchanged. curl, uv,
# npm, gh and sleep are stubs on PATH: each registry is a directory the stubs read
# and write, as is uv's cache, and every stub call is appended to $LOG.
# The npm stub refuses a prerelease published without --tag, as npm 11 does, and
# applies that rule to a dry run too, so a dry run cannot pass a command the real
# publish would have refused. It answers a range lookup (npm view <pkg>@>X
# version) with the final versions above X, or E404 when there is none, as npm 10
# and 11 do. The uv stub refuses a prerelease pin the install
# does not name, as uv before 0.12.0 does (see smoke-python.sh). It answers an
# install from the package list it last read, as uv answers from its cache, unless
# the install passes --refresh (smoke-python.sh says why), and it refuses an option
# it does not model.
# A uv, npm or gh stub that fails exits 3, a status no release script uses for
# its own refusals. A case that expects 1 or 2 therefore shows that the script
# decided the status itself rather than passing a tool's status through, which
# differs between tools and platforms (GNU tar exits 2 for a missing file where
# bsdtar exits 1).
# build.sh is copied next to a stub build-artifacts.sh, so nothing is really
# built; check-versions.py is copied into fixture trees of manifests. The verify
# scripts (verify-pypi.sh, verify-npm.sh, verify-github-release.sh) read back
# what the publish cases left on the stub registries; smoke-python.sh runs
# against the uv stub, and verify-npm.sh is copied next to a stub smoke-npm.sh.
# Each case asserts the exit status and the recorded commands. The tag run only
# ever takes the happy path, and its verify job is the first time the verify
# scripts meet the real registries, so this is where the refusals, the rerun path
# and the readbacks are exercised, for a final release and for a prerelease.
# Needs python3 (3.11+), jq, openssl, tar, sha256sum.
#   scripts/release/test-decisions.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
export LOG="$work/log" PYPI="$work/pypi" NPM="$work/npm" RELEASE="$work/release" UVCACHE="$work/uv-cache"
export STUB_PYPI_STATUS="" STUB_PYPI_UPLOAD_FAIL="" STUB_NPM_FAIL="" STUB_NPM_PUBLISH_FAIL="" STUB_GH_FAIL="" STUB_GH_UPLOAD_FAIL=""
export STUB_PYPI_LATE="" STUB_UV_INSTALL_FAIL=""
v=1.2.3; tag=v$v
# A prerelease: npm and Go spell it $b, Python (PEP 440) spells it $bpy.
b=1.3.0-beta.1; btag=v$b; bpy=1.3.0b1

# ---- stubs ----------------------------------------------------------------
mkdir -p "$work/bin"
cat > "$work/bin/stub-npm-versions" <<'STUB'
#!/usr/bin/env bash
# The versions on the stub npm registry, one per line (none when it is empty).
set -euo pipefail; shopt -s nullglob
for f in "$NPM"/fora-protocol-sdk-*.tgz; do f=${f##*/fora-protocol-sdk-}; echo "${f%.tgz}"; done
STUB
cat > "$work/bin/curl" <<'STUB'
#!/usr/bin/env bash
# PyPI JSON: curl -s -w '\n%{http_code}' <url> (the status on the last line)
#            curl -sSf <url> (an error status fails with 22, as -f does)
# index:     curl -sf --compressed -H <accept> https://pypi.org/simple/<name>/ (PEP 691 JSON)
# download:  curl -sSfL -o <file> https://files.example/<name>/<file>
# npm:       curl -sf -H <accept> https://registry.npmjs.org/@fora-protocol/sdk
set -euo pipefail; shopt -s nullglob; echo "curl $*" >> "$LOG"
url=${*: -1}; status=false; o=""; args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do case "${args[i]}" in -w) status=true ;; -o) o=${args[i+1]} ;; esac; done
answer() { # answer <http status> [body]
  if $status; then printf '%s\n%s' "${2:-}" "$1"; elif [ "$1" = 200 ]; then printf '%s\n' "$2"; else exit 22; fi
}
case "$url" in
  https://files.example/*) f="$PYPI/${url#https://files.example/}"; [ -e "$f" ] || exit 22; cp "$f" "$o" ;;
  https://registry.npmjs.org/*) # the packument: dist-tags and the versions on the registry
    [ -d "$NPM" ] || exit 22
    vs=$(stub-npm-versions | jq -R . | jq -s 'map({key: ., value: {}}) | from_entries')
    answer 200 "$(jq -n --argjson vs "$vs" --argjson t "$(cat "$NPM/dist-tags.json" 2>/dev/null || echo '{}')" \
      '{name: "@fora-protocol/sdk", "dist-tags": $t, versions: $vs}')" ;;
  https://pypi.org/simple/*) # the index page of <name>: every file the stub PyPI holds for it, else 404
    name=${url#https://pypi.org/simple/}; name=${name%/}
    body=$(for f in "$PYPI/$name"/*; do printf '%s\n' "${f##*/}"; done | jq -R '{filename: .}' | jq -s '{files: .}')
    if [ "$(jq '.files | length' <<<"$body")" = 0 ]; then answer 404; else answer 200 "$body"; fi ;;
  https://pypi.org/pypi/*) # https://pypi.org/pypi/<name>/<version>/json: that version's files, else 404
    [ -z "$STUB_PYPI_STATUS" ] || answer "$STUB_PYPI_STATUS"
    p=${url#https://pypi.org/pypi/}; name=${p%%/*}; ver=${p#*/}; ver=${ver%/json}
    body=$(for f in "$PYPI/$name"/*; do case "${f##*/}" in
        *-"$ver".tar.gz) t=sdist ;; *-"$ver"-py3-none-any.whl) t=bdist_wheel ;; *) continue ;; esac
      printf '{"filename":"%s","packagetype":"%s","url":"https://files.example/%s/%s","digests":{"sha256":"%s"}}\n' \
        "${f##*/}" "$t" "$name" "${f##*/}" "$(sha256sum "$f" | cut -d' ' -f1)"
    done | jq -s '{urls: .}')
    if [ "$(jq '.urls | length' <<<"$body")" = 0 ]; then answer 404; else answer 200 "$body"; fi ;;
  *) echo "curl stub: unexpected URL $url" >&2; exit 2 ;;
esac
STUB
cat > "$work/bin/uv" <<'STUB'
#!/usr/bin/env bash
# uv publish --trusted-publishing always <file>: the file lands on the stub PyPI
# uv venv <dir>: an interpreter that reads its script from stdin and succeeds
# uv build ...: builds nothing
# uv pip install [-q] [--refresh] [--python <venv>] [-c <file>] <requirement>...:
#   logs each constraint as "uv constraint <spec>". Answers each name==version from
#   the file list $UVCACHE keeps for the package, as uv answers from its cache; with
#   --refresh, or with no list yet, it first lists the stub PyPI into $UVCACHE and
#   logs "uv asked PyPI for <name>". Refuses a name==version the list does not hold,
#   any other option, every install while STUB_UV_INSTALL_FAIL is set, and, as uv
#   before 0.12.0 does, a fora-protocol-sdk prerelease whose exact fora-protocol pin
#   the install names neither as a requirement nor as a constraint.
set -euo pipefail; echo "uv $*" >> "$LOG"
case "$1" in
  publish) if [ -n "$STUB_PYPI_UPLOAD_FAIL" ]; then echo "error: upload refused" >&2; exit 3; fi
    f=${*: -1}; n=$(basename "$f"); n=${n%%-*}; n=${n//_/-}
    mkdir -p "$PYPI/$n"; cp "$f" "$PYPI/$n/" ;;
  venv) d=${*: -1}; mkdir -p "$d/bin"; printf '#!/bin/sh\ncat >/dev/null\n' > "$d/bin/python"; chmod +x "$d/bin/python" ;;
  pip) shift 2; named=(); reqs=(); refresh=false
    if [ -n "$STUB_UV_INSTALL_FAIL" ]; then echo "error: install refused" >&2; exit 3; fi
    while [ $# -gt 0 ]; do
      case "$1" in
        -q) ;;
        --refresh) refresh=true ;;
        --python) shift ;;
        -c) shift; while read -r c; do echo "uv constraint $c" >> "$LOG"; named+=("$c"); done < "$1" ;;
        -*) echo "uv stub: $1 is not modeled" >&2; exit 3 ;;
        *) reqs+=("$1"); named+=("$1") ;;
      esac; shift
    done
    for r in ${reqs[@]+"${reqs[@]}"}; do
      case "$r" in *==*) ;; *) continue ;; esac
      n=${r%%==*}; ver=${r#*==}; list="$UVCACHE/$n"
      if $refresh || [ ! -e "$list" ]; then
        mkdir -p "$UVCACHE"; ls "$PYPI/$n" > "$list" 2>/dev/null || true; echo "uv asked PyPI for $n" >> "$LOG"
      fi
      grep -qxF "${n//-/_}-$ver-py3-none-any.whl" "$list" || { echo "error: there is no version of $r" >&2; exit 3; }
      case "$n $ver" in "fora-protocol-sdk "*[a-z]*)
        [[ " ${named[*]} " == *" fora-protocol==$ver "* ]] \
          || { echo "error: fora-protocol==$ver is a prerelease and the install does not name fora-protocol" >&2; exit 3; } ;;
      esac
    done ;;
esac
STUB
cat > "$work/bin/npm" <<'STUB'
#!/usr/bin/env bash
# npm view @fora-protocol/sdk@<version> dist.integrity [--prefer-online]
# npm view @fora-protocol/sdk@>X version [--prefer-online]: the final versions
#   above X, one per line, or E404 when there is none
# npm publish <tarball> ...
set -euo pipefail; echo "npm $*" >> "$LOG"
case "$1" in
  view)
    if [ -n "$STUB_NPM_FAIL" ]; then echo "npm ERR! code E503" >&2; exit 3; fi
    case "${2##*@}" in
      '>'*)
        above=$(stub-npm-versions | jq -R . | jq -rs --arg x "${2##*@>}" \
          'map(select(test("-") | not) | select((split(".") | map(tonumber)) > ($x | split(".") | map(tonumber))))[]')
        [ -n "$above" ] || { echo "npm error code E404" >&2; exit 3; }
        echo "$above" ;;
      *)
        f="$NPM/fora-protocol-sdk-${2##*@}.tgz"
        if [ ! -e "$f" ]; then echo "npm ERR! code E404" >&2; exit 3; fi
        echo "sha512-$(openssl dgst -sha512 -binary "$f" | base64 | tr -d '\n')" ;;
    esac ;;
  publish) # npm publish [--dry-run] <tarball> ... [--tag <dist-tag>]: a dry run writes nothing
    dry=false; t=""; dt=latest; prev=""
    for a in "${@:2}"; do case "$a" in --dry-run) dry=true ;; *.tgz) t=$a ;; esac; [ "$prev" != --tag ] || dt=$a; prev=$a; done
    [[ "$t" = /* ]] || { echo "npm ERR! publish requires an absolute tarball path" >&2; exit 3; }
    if [ -n "$STUB_NPM_PUBLISH_FAIL" ]; then echo "npm error code E403" >&2; exit 3; fi
    ver=$(tar -xzOf "$t" package/package.json | jq -r .version)
    case "$ver" in *-*)
      [[ " $* " == *" --tag "* ]] || { echo "npm error You must specify a tag using --tag when publishing a prerelease version." >&2; exit 3; } ;;
    esac
    $dry && exit 0
    mkdir -p "$NPM"; cp "$t" "$NPM/"
    tags="$NPM/dist-tags.json"; [ -e "$tags" ] || echo '{}' > "$tags"
    jq --arg t "$dt" --arg v "$ver" '.[$t] = $v' "$tags" > "$tags.new"; mv "$tags.new" "$tags" ;;
esac
STUB
cat > "$work/bin/gh" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail; echo "gh $*" >> "$LOG"
case "$1 $2" in
  "api "*)
    if [ -n "$STUB_GH_FAIL" ]; then echo "HTTP 503: unavailable" >&2; exit 3; fi
    if [ ! -d "$RELEASE" ]; then echo "HTTP 404: Not Found" >&2; exit 3; fi
    ls "$RELEASE" ;;
  "release create") # the prerelease mark is kept next to the asset directory
    mkdir -p "$RELEASE"
    if [[ " $* " == *" --prerelease "* ]]; then echo true; else echo false; fi > "$RELEASE.prerelease" ;;
  "release view") # gh release view <tag> --json isPrerelease --jq .isPrerelease
    if [ -n "$STUB_GH_FAIL" ]; then echo "HTTP 503: unavailable" >&2; exit 3; fi
    if [ ! -e "$RELEASE.prerelease" ]; then echo "release not found" >&2; exit 3; fi
    cat "$RELEASE.prerelease" ;;
  "release download") # gh release download <tag> --pattern <name> --dir <dir>
    shift 3; while [ $# -gt 0 ]; do case "$1" in --pattern) p=$2 ;; --dir) d=$2 ;; esac; shift 2; done
    cp "$RELEASE/$p" "$d/" 2>/dev/null || { echo "no assets match the file pattern" >&2; exit 3; } ;;
  "release upload") # gh release upload <tag> [--clobber] <file>...
    shift 3
    for f in "$@"; do
      [ "$f" = --clobber ] && continue
      if [ -n "$STUB_GH_UPLOAD_FAIL" ]; then echo "upload failed" >&2; exit 3; fi
      cp "$f" "$RELEASE/"
    done ;;
esac
STUB
# The verify scripts wait between tries; the stub returns at once, so a case can
# run out every retry. While STUB_PYPI_LATE names a registry, it first copies that
# registry into the stub PyPI, so a release reaches PyPI between two tries.
cat > "$work/bin/sleep" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail; echo "sleep $*" >> "$LOG"
if [ -n "$STUB_PYPI_LATE" ]; then mkdir -p "$PYPI"; cp -R "$STUB_PYPI_LATE"/. "$PYPI"/; fi
STUB
# build.sh and verify-npm.sh resolve their siblings from their own directory: a
# copy of build.sh next to a stub build-artifacts.sh runs the real decisions over
# a fake build, and a copy of verify-npm.sh next to a stub smoke-npm.sh reads the
# stub registry without installing anything.
mkdir -p "$work/rel"
cp "$here/build.sh" "$here/files.sh" "$here/download.sh" "$here/out-dir.sh" "$here/version.py" "$here/verify-npm.sh" \
  "$work/rel/"
cat > "$work/rel/build-artifacts.sh" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail; echo "build-artifacts $*" >> "$LOG"
here=$(dirname "$0"); version=$1; out=$("$here/out-dir.sh" "$2")
for f in $("$here/files.sh" "$version"); do echo "built $f" > "$out/$f"; done
(cd "$out" && sha256sum $("$here/files.sh" "$version") > SHA256SUMS)
STUB
cat > "$work/rel/smoke-npm.sh" <<'STUB'
#!/usr/bin/env bash
echo "smoke-npm $*" >> "$LOG"
STUB
chmod +x "$work/bin"/* "$work/rel"/*
export PATH="$work/bin:$PATH"

# ---- fixtures: a release file set, with a real tarball for publish-npm.sh -----
make_dist() { # make_dist <dir> <version>: the release files, with a real npm tarball
  local d=$1 ver=$2 f; mkdir -p "$d" "$work/pkg-$ver/package"
  for f in $("$here/files.sh" "$ver"); do echo "release $f" > "$d/$f"; done
  echo "{\"name\":\"@fora-protocol/sdk\",\"version\":\"$ver\"}" > "$work/pkg-$ver/package/package.json"
  tar -czf "$d/fora-protocol-sdk-$ver.tgz" -C "$work/pkg-$ver" package
}
dist="$work/dist"; make_dist "$dist" "$v"
bdist="$work/bdist"; make_dist "$bdist" "$b"

# ---- assertions -----------------------------------------------------------
run() { # run <case> <expected exit status> <command>...
  : > "$LOG"; local name=$1 want=$2; shift 2; local got=0
  "$@" > "$work/out" 2>&1 || got=$?
  if [ "$got" != "$want" ]; then echo "FAIL $name: exit $got, expected $want"; cat "$work/out" "$LOG"; exit 1; fi
  echo "ok: $name (exit $got)"
}
called()     { grep -q -- "$1" "$LOG" || { echo "FAIL: expected a call matching: $1"; cat "$LOG"; exit 1; }; }
not_called() { ! grep -q -- "$1" "$LOG" || { echo "FAIL: unexpected call matching: $1"; cat "$LOG"; exit 1; }; }
said()       { grep -q -- "$1" "$work/out" || { echo "FAIL: expected output matching: $1"; cat "$work/out"; exit 1; }; }
one_error()  { [ "$(grep -c '::error::' "$work/out")" = 1 ] || { echo "FAIL: expected exactly one error"; cat "$work/out"; exit 1; }; }
spells() { # spells <tag> <npm> <python> <dist-tag> <prerelease>: version.py prints each field
  local t=$1 field want got; shift
  for field in npm python dist-tag prerelease; do
    want=$1; shift; got=$(python3 "$here/version.py" "$t" "$field")
    [ "$got" = "$want" ] || { echo "FAIL: version.py $t $field printed $got, expected $want"; exit 1; }
    echo "ok: version.py $t $field -> $want"
  done
}
usage_error() { # usage_error <case> <command>...: exit 2, a usage line, nothing on stdout
  local name=$1 got=0; shift
  "$@" > "$work/stdout" 2> "$work/stderr" || got=$?
  [ "$got" = 2 ] || { echo "FAIL $name: exit $got, expected 2"; cat "$work/stdout" "$work/stderr"; exit 1; }
  [ ! -s "$work/stdout" ] || { echo "FAIL $name: printed to stdout:"; cat "$work/stdout"; exit 1; }
  grep -q '^usage: ' "$work/stderr" || { echo "FAIL $name: no usage line"; cat "$work/stderr"; exit 1; }
  echo "ok: $name (exit 2, usage, empty stdout)"
}
uploaded_in_order() { # uploaded_in_order <tag> <python version> <npm version>: the last two calls in $LOG
  local t=$1 py=$2 npm=$3 files sums
  files=$(tail -2 "$LOG" | head -1); sums=$(tail -1 "$LOG")
  [ "$sums" = "gh release upload $t $out/SHA256SUMS" ] || { echo "FAIL: SHA256SUMS was not the last upload"; cat "$LOG"; exit 1; }
  grep -q "^gh release upload $t --clobber $out/fora_protocol-$py.tar.gz .* $out/fora-protocol-sdk-$npm.tgz$" <<<"$files" \
    || { echo "FAIL: the release files were not uploaded by name before SHA256SUMS"; cat "$LOG"; exit 1; }
  ! grep -q SHA256SUMS <<<"$files" || { echo "FAIL: SHA256SUMS uploaded with the release files"; cat "$LOG"; exit 1; }
}

# version.py: the tag in each ecosystem's spelling
spells "$tag" "$v" "$v" latest false
spells "$v" "$v" "$v" latest false
spells "$btag" "$b" "$bpy" next true
spells v2.0.0-rc.12 2.0.0-rc.12 2.0.0rc12 next true
usage_error "version: unknown field -> usage" python3 "$here/version.py" "$btag" pypi
usage_error "version: field missing -> usage" python3 "$here/version.py" "$btag"
usage_error "version: extra argument -> usage" python3 "$here/version.py" "$btag" npm extra
for t in v1.3.0-alpha.1 v1.3.0b1 1.3.0b1 v1.3.0-beta v1.3.0-beta1 v1.3.0-beta.01 v1.3 v01.3.0 vv1.3.0 \
         v1.3.0-beta.1+build.5 v1.3.0-BETA.1 V1.3.0 "v1.3.0 " ""; do
  run "version: unsupported tag '$t' -> refused" 1 python3 "$here/version.py" "$t" npm
  said "unsupported release version"
done

# check-versions.py, against fixture trees of the six versions it reads
tree() { # tree <dir> <gen/python> <sdk/python> <gen/ts> <sdk/ts> <package.json> <pin, or - for none>
  local d=$1 deps; mkdir -p "$d/scripts/release" "$d/gen/python" "$d/sdk/python" "$d/gen/ts" "$d/sdk/ts"
  cp "$here/check-versions.py" "$here/version.py" "$d/scripts/release/"
  printf '[project]\nversion = "%s"\n' "$2" > "$d/gen/python/pyproject.toml"
  deps='"pydantic>=2.9"'; [ "$7" = - ] || deps="\"fora-protocol==$7\", $deps"
  printf '[project]\nversion = "%s"\ndependencies = [%s]\n' "$3" "$deps" > "$d/sdk/python/pyproject.toml"
  printf '{"version": "%s"}\n' "$4" > "$d/gen/ts/package.json"
  printf '{"version": "%s"}\n' "$5" > "$d/sdk/ts/package.json"
  printf '{"version": "%s"}\n' "$6" > "$d/package.json"
}
gate() { python3 "$1/scripts/release/check-versions.py" "$2"; }
manifests=("gen/python/pyproject.toml" "sdk/python/pyproject.toml" "gen/ts/package.json"
           "sdk/ts/package.json" "package.json" "sdk/python/pyproject.toml fora-protocol pin")
tree "$work/t-final" "$v" "$v" "$v" "$v" "$v" "$v"
run "versions: consistent final tree -> pass" 0 gate "$work/t-final" "$tag"
run "versions: consistent final tree, the version without its v -> pass" 0 gate "$work/t-final" "$v"
tree "$work/t-beta" "$bpy" "$bpy" "$b" "$b" "$b" "$bpy"
run "versions: consistent beta tree -> pass" 0 gate "$work/t-beta" "$btag"
run "versions: final tree, beta tag -> failure" 1 gate "$work/t-final" "$btag"
run "versions: beta tree, final tag -> failure" 1 gate "$work/t-beta" "$tag"
run "versions: unsupported tag -> failure" 1 gate "$work/t-beta" "$bpy"
said "unsupported release version"
run "versions: tag with a doubled v -> failure" 1 gate "$work/t-final" "v$tag"
said "unsupported release version"; one_error
# The fora-protocol pin is the one value the gate reads with a default: a tree
# without the pin must fail on it, with every version otherwise right.
tree "$work/t-final-nopin" "$v" "$v" "$v" "$v" "$v" -
run "versions: final tree, no fora-protocol pin -> failure" 1 gate "$work/t-final-nopin" "$tag"
said "::error::sdk/python/pyproject.toml fora-protocol pin has version <missing>, release $v requires $v"; one_error
tree "$work/t-beta-nopin" "$bpy" "$bpy" "$b" "$b" "$b" -
run "versions: beta tree, no fora-protocol pin -> failure" 1 gate "$work/t-beta-nopin" "$btag"
said "::error::sdk/python/pyproject.toml fora-protocol pin has version <missing>, release $b requires $bpy"; one_error
# One manifest off at a time. In the beta tree the wrong value is the other
# ecosystem's spelling of the same version, the mistake a bump most likely makes.
for i in 0 1 2 3 4 5; do
  fin=("$v" "$v" "$v" "$v" "$v" "$v"); fin[i]=1.2.4
  tree "$work/t-final-$i" "${fin[@]}"
  run "versions: final tree, ${manifests[i]} differs -> failure" 1 gate "$work/t-final-$i" "$tag"
  said "::error::${manifests[i]} has version 1.2.4, release $v requires $v"; one_error
  bet=("$bpy" "$bpy" "$b" "$b" "$b" "$bpy")
  case $i in 0|1|5) bet[i]=$b; want=$bpy ;; *) bet[i]=$bpy; want=$b ;; esac
  tree "$work/t-beta-$i" "${bet[@]}"
  run "versions: beta tree, ${manifests[i]} misspelled -> failure" 1 gate "$work/t-beta-$i" "$btag"
  said "::error::${manifests[i]} has version ${bet[i]}, release $b requires $want"; one_error
done

# publish-pypi.sh
STUB_PYPI_UPLOAD_FAIL=1 run "pypi: upload refused -> failure 1, whatever uv returned" 1 "$here/publish-pypi.sh" "$dist" "$tag"
said "::error::uploading fora_protocol-$v.tar.gz to PyPI failed"; one_error
run "pypi: absent -> upload" 0 "$here/publish-pypi.sh" "$dist" "$tag"
[ "$(grep -c '^uv publish --trusted-publishing always ' "$LOG")" = 4 ] || { echo "FAIL: expected 4 uploads"; cat "$LOG"; exit 1; }
run "pypi: same digest -> success, no upload" 0 "$here/publish-pypi.sh" "$dist" "$tag"
not_called "uv publish"
echo tampered >> "$PYPI/fora-protocol-sdk/fora_protocol_sdk-$v-py3-none-any.whl"
run "pypi: different digest -> failure, no upload" 1 "$here/publish-pypi.sh" "$dist" "$tag"
not_called "uv publish"
STUB_PYPI_STATUS=503 run "pypi: lookup failed -> failure, no upload" 1 "$here/publish-pypi.sh" "$dist" "$tag"
not_called "uv publish"
run "pypi: prerelease absent -> upload under the PEP 440 spelling" 0 "$here/publish-pypi.sh" "$bdist" "$btag"
called "curl .*https://pypi.org/pypi/fora-protocol/$bpy/json"
called "curl .*https://pypi.org/pypi/fora-protocol-sdk/$bpy/json"
for f in "fora_protocol-$bpy.tar.gz" "fora_protocol-$bpy-py3-none-any.whl" \
         "fora_protocol_sdk-$bpy.tar.gz" "fora_protocol_sdk-$bpy-py3-none-any.whl"; do
  called "uv publish --trusted-publishing always $bdist/$f$"
done
[ "$(grep -c '^uv publish ' "$LOG")" = 4 ] || { echo "FAIL: expected 4 uploads"; cat "$LOG"; exit 1; }
run "pypi: prerelease same digest -> success, no upload" 0 "$here/publish-pypi.sh" "$bdist" "$btag"
not_called "uv publish"
run "pypi: unsupported version -> failure, no lookup" 1 "$here/publish-pypi.sh" "$bdist" "$bpy"
not_called "curl"; not_called "uv publish"

# smoke-python.sh and verify-pypi.sh, against what the cases above left on PyPI
installs_with_constraint() { # installs_with_constraint <version>: the SDK requested, fora-protocol a constraint only
  called "^uv pip install -q --refresh --python .venv -c [^ ]*/constraints.txt fora-protocol-sdk==$1$"
  called "^uv constraint fora-protocol==$1$"
  [ "$(grep -c '^uv constraint ' "$LOG")" = 1 ] || { echo "FAIL: expected exactly one constraint"; cat "$LOG"; exit 1; }
  not_called "^uv pip install .* fora-protocol==$1"
}
waits_once_then_installs() { # waits_once_then_installs: one 30-second wait, then the one install of the SDK
  local install="^uv pip install .* fora-protocol-sdk=="
  [ "$(grep -c '^sleep 30$' "$LOG")" = 1 ] && [ "$(grep -c "$install" "$LOG")" = 1 ] \
    && [ "$(grep -n '^sleep 30$' "$LOG" | cut -d: -f1)" -lt "$(grep -n "$install" "$LOG" | cut -d: -f1)" ] \
    || { echo "FAIL: expected one wait, then one install"; cat "$LOG"; exit 1; }
}
smoke="$here/smoke-python.sh"
run "smoke-python: --constraint -> a constraints file, not a requirement" 0 "$smoke" --constraint "fora-protocol==$bpy" "fora-protocol-sdk==$bpy"
installs_with_constraint "$bpy"
run "smoke-python: prerelease pin not named -> refused, as uv before 0.12.0 does" 1 "$smoke" "fora-protocol-sdk==$bpy"
said "the install does not name fora-protocol"; said "smoke-python: cannot install fora-protocol-sdk==$bpy"
run "smoke-python: --constraint without a spec -> usage, no install" 2 "$smoke" --constraint
said "::error::--constraint needs a requirement spec"; not_called "uv pip install"
# verify-pypi.sh asks for PyPI's index page as uv does: the same URL, the same Accept header, compressed.
index="^curl -sf --compressed -H Accept: application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.2,"
index="$index text/html;q=0.01 https://pypi.org/simple"
run "verify-pypi: final -> both wheels on the index, the wheel through the pin, sdists rebuilt" 0 \
  "$here/verify-pypi.sh" "$tag"
called "$index/fora-protocol/$"; called "$index/fora-protocol-sdk/$"
installs_with_constraint "$v"
for n in fora_protocol fora_protocol_sdk; do
  called "^curl -sSfL -o [^ ]*/$n-$v.tar.gz https://files.example/${n//_/-}/$n-$v.tar.gz$"
  called "^uv build -q --wheel --out-dir [^ ]* [^ ]*/$n-$v.tar.gz$"
done
not_called "^sleep"
run "verify-pypi: prerelease -> the PEP 440 spelling, fora-protocol a constraint" 0 "$here/verify-pypi.sh" "$btag"
installs_with_constraint "$bpy"
called "^curl -sSf https://pypi.org/pypi/fora-protocol-sdk/$bpy/json$"
called "^curl -sSfL -o [^ ]*/fora_protocol_sdk-$bpy.tar.gz "
run "verify-pypi: wheels never on PyPI's index -> failure after 30 lookups, nothing installed" 1 \
  "$here/verify-pypi.sh" v1.3.0-beta.2
said "::error::PyPI's index does not list fora_protocol-1.3.0b2-py3-none-any.whl fora_protocol_sdk-1.3.0b2-py3-none-any.whl"
one_error
[ "$(grep -c "$index/fora-protocol/$" "$LOG")" = 30 ] && [ "$(grep -c '^sleep 30$' "$LOG")" = 29 ] \
  || { echo "FAIL: expected 30 index lookups 30 seconds apart"; cat "$LOG"; exit 1; }
not_called "^uv "; not_called "^curl -sSf"
# A package list uv cached before the release reached PyPI, as a warm or a restored
# uv cache holds one: the install still asks PyPI.
stale="$work/uv-stale"; mkdir -p "$stale"; : > "$stale/fora-protocol-sdk"
[ -e "$PYPI/fora-protocol-sdk/fora_protocol_sdk-$v-py3-none-any.whl" ] \
  || { echo "FAIL: precondition: the release is on the stub PyPI"; exit 1; }
UVCACHE="$stale" run "verify-pypi: uv's cached list lacks the release -> the install asks PyPI again" 0 \
  "$here/verify-pypi.sh" "$tag"
called "^uv asked PyPI for fora-protocol-sdk$"; installs_with_constraint "$v"
# The release reaches PyPI's index between the first lookup and the second.
[ ! -e "$work/pypi-late" ] && [ -e "$PYPI/fora-protocol/fora_protocol-$v-py3-none-any.whl" ] \
  || { echo "FAIL: precondition: no late registry yet, the release on the stub PyPI"; exit 1; }
STUB_PYPI_LATE=$PYPI PYPI="$work/pypi-late" UVCACHE="$work/uv-late" run \
  "verify-pypi: the wheels reach the index after the first lookup -> installed once, after the wait" 0 \
  "$here/verify-pypi.sh" "$tag"
waits_once_then_installs
# One wheel on PyPI's index at the first lookup and the other only at the second, in
# either order: the wait asks for the missing page again, then installs once.
one_wheel_first() { # one_wheel_first <listed> <late>: only <listed>'s wheel on the index at the first lookup
  local part="$work/pypi-only-$1" listed="${1//-/_}-$v-py3-none-any.whl" late="${2//-/_}-$v-py3-none-any.whl"
  [ ! -e "$part" ] && [ -e "$PYPI/$1/$listed" ] && [ -e "$PYPI/$2/$late" ] \
    || { echo "FAIL: precondition: no partial registry yet, both wheels on the stub PyPI"; exit 1; }
  mkdir -p "$part"; cp -R "$PYPI/$1" "$part/"
  [ -e "$part/$1/$listed" ] && [ ! -e "$part/$2" ] || { echo "FAIL: precondition: only $1 on the partial registry"; exit 1; }
  STUB_PYPI_LATE=$PYPI PYPI="$part" UVCACHE="$work/uv-only-$1" run \
    "verify-pypi: only $1's wheel on the index at the first lookup -> the wait asks again, then installs once" 0 \
    "$here/verify-pypi.sh" "$tag"
  waits_once_then_installs
  [ "$(grep -c "$index/$2/$" "$LOG")" = 2 ] || { echo "FAIL: expected $2's index page asked at both lookups"; cat "$LOG"; exit 1; }
}
one_wheel_first fora-protocol fora-protocol-sdk
one_wheel_first fora-protocol-sdk fora-protocol
STUB_UV_INSTALL_FAIL=1 run "verify-pypi: on the index, the install fails -> failure at once, no retry" 1 \
  "$here/verify-pypi.sh" "$tag"
said "::error::fora-protocol-sdk $v is on PyPI's index but does not install and import"; one_error
[ "$(grep -c '^uv pip install ' "$LOG")" = 1 ] || { echo "FAIL: expected exactly one install"; cat "$LOG"; exit 1; }
not_called "^sleep"; not_called "^curl -sSf"
STUB_PYPI_STATUS=404 run "verify-pypi: sdist page never appears -> failure after 6 tries, nothing downloaded" 1 "$here/verify-pypi.sh" "$tag"
said "::error::fora-protocol $v sdist not visible on PyPI after 3 minutes"; one_error
[ "$(grep -c '^sleep 30$' "$LOG")" = 5 ] || { echo "FAIL: expected 6 lookups 30 seconds apart"; cat "$LOG"; exit 1; }
not_called "^curl -sSfL -o"
run "verify-pypi: unsupported tag -> failure, nothing installed" 1 "$here/verify-pypi.sh" v1.3.0-alpha.1
not_called "^uv "; not_called "^curl"

# publish-npm.sh
tgz="$dist/fora-protocol-sdk-$v.tgz"
run "npm: absent -> publish under the dist-tag latest" 0 "$here/publish-npm.sh" "$dist" "$tag"
called "npm view @fora-protocol/sdk@>$v version"
called "npm publish $tgz --access public --provenance --tag latest$"
run "npm: same integrity -> success, no publish" 0 "$here/publish-npm.sh" "$dist" "$tag"
not_called "npm publish"
echo tampered >> "$NPM/fora-protocol-sdk-$v.tgz"
run "npm: different integrity -> failure, no publish" 1 "$here/publish-npm.sh" "$dist" "$tag"
not_called "npm publish"
STUB_NPM_FAIL=1 run "npm: lookup failed -> failure, no publish" 1 "$here/publish-npm.sh" "$dist" "$tag"
said "::error::cannot ask npm for @fora-protocol/sdk@$v:"; one_error; not_called "npm publish"
usage_error "npm view: no field -> usage" "$here/npm-view.sh" "@fora-protocol/sdk@$v"
btgz="$bdist/fora-protocol-sdk-$b.tgz"
run "npm: prerelease absent -> publish under the dist-tag next" 0 "$here/publish-npm.sh" "$bdist" "$btag"
called "npm view @fora-protocol/sdk@$b dist.integrity"
called "npm publish $btgz --access public --provenance --tag next$"
run "npm: prerelease same integrity -> success, no publish" 0 "$here/publish-npm.sh" "$bdist" "$btag"
not_called "npm publish"
mkdir -p "$work/wrong" "$work/empty"; cp "$btgz" "$work/wrong/fora-protocol-sdk-1.3.0-beta.2.tgz"
run "npm: tarball version differs from the release -> failure, no publish" 1 "$here/publish-npm.sh" "$work/wrong" v1.3.0-beta.2
not_called "npm publish"
run "npm: no tarball for the version -> failure, npm not asked" 1 "$here/publish-npm.sh" "$work/empty" "$tag"
said "::error::no readable release tarball $work/empty/fora-protocol-sdk-$v.tgz"; one_error; not_called "npm "
run "npm: no release directory -> failure, npm not asked" 1 "$here/publish-npm.sh" "$work/absent" "$tag"
said "::error::no readable release tarball"; one_error; not_called "npm "
mkdir -p "$work/corrupt"; echo "not a tarball" > "$work/corrupt/fora-protocol-sdk-$v.tgz"
run "npm: tarball unreadable by tar -> failure 1, whatever tar returned" 1 "$here/publish-npm.sh" "$work/corrupt" "$tag"
said "::error::cannot read package/package.json from $work/corrupt/fora-protocol-sdk-$v.tgz"; not_called "npm "
run "npm: unsupported version -> failure, npm not asked" 1 "$here/publish-npm.sh" "$bdist" "$bpy"
not_called "npm "

# npm-publish-tarball.sh: the one publish command, for the dry run and for real
pub="$here/npm-publish-tarball.sh"; r=2.0.0-rc.12; rdist="$work/rdist"; make_dist "$rdist" "$r"
rtgz="$rdist/fora-protocol-sdk-$r.tgz"
run "npm publish command: --dry-run prerelease -> the real flags under next, nothing published" 0 "$pub" --dry-run "$rtgz" "$r"
called "npm publish --dry-run $rtgz --access public --provenance --tag next$"
[ ! -e "$NPM/fora-protocol-sdk-$r.tgz" ] || { echo "FAIL: the dry run published"; exit 1; }
run "npm publish command: --dry-run final -> the real flags under latest" 0 "$pub" --dry-run "$tgz" "$v"
called "npm view @fora-protocol/sdk@>$v version"
called "npm publish --dry-run $tgz --access public --provenance --tag latest$"
usage_refused() { # usage_refused <case> <argument>...: exit 2 and no npm call
  run "npm publish command: $1 -> usage, npm not called" 2 "$pub" "${@:2}"
  not_called "npm "
}
usage_refused "no mode" "$rtgz" "$r"
usage_refused "unknown mode" --publsh "$rtgz" "$r"
usage_refused "no version" --dry-run "$rtgz"
usage_refused "extra argument" --publish "$rtgz" "$r" extra
run "npm publish command: unsupported version -> failure, npm not called" 1 "$pub" --publish "$rtgz" 2.0.0rc12
not_called "npm "
run "npm publish command: no tarball -> failure, npm not called" 1 "$pub" --dry-run "$work/empty/fora-protocol-sdk-$r.tgz" "$r"
said "::error::no readable tarball $work/empty/fora-protocol-sdk-$r.tgz"; not_called "npm "
STUB_NPM_PUBLISH_FAIL=1 run "npm publish command: npm refuses -> failure 1, whatever npm returned" 1 "$pub" --publish "$rtgz" "$r"
said "::error::npm publish $rtgz under the dist-tag next failed"; one_error
[ ! -e "$NPM/fora-protocol-sdk-$r.tgz" ] || { echo "FAIL: a refused publish reached the registry"; exit 1; }

# A final below a final already on npm is refused, in both modes, so latest never
# moves back. Each case reads its own registry, so the shared one keeps what the
# verify-npm cases below expect.
ahead="$work/npm-ahead"; mkdir -p "$ahead"; echo stub > "$ahead/fora-protocol-sdk-1.3.0.tgz"
NPM="$ahead" run "npm publish command: --dry-run final below a final on npm -> refused, nothing published" 1 \
  "$pub" --dry-run "$tgz" "$tag"
said "::error::npm has a final @fora-protocol/sdk newer than $v (1.3.0)"; one_error
called "npm view @fora-protocol/sdk@>$v version --prefer-online$"; not_called "npm publish"
NPM="$ahead" run "npm: final below a final on npm -> failure, nothing published" 1 "$here/publish-npm.sh" "$dist" "$tag"
said "::error::npm has a final @fora-protocol/sdk newer than $v (1.3.0)"; one_error; not_called "npm publish"
[ ! -e "$ahead/fora-protocol-sdk-$v.tgz" ] || { echo "FAIL: a refused final reached the registry"; exit 1; }
cp "$tgz" "$ahead/"
NPM="$ahead" run "npm: rerun, the final on npm with a newer final -> same integrity, no range lookup" 0 \
  "$here/publish-npm.sh" "$dist" "$tag"
said "already on npm with the same integrity"; not_called "npm publish"; not_called "npm view @fora-protocol/sdk@>"
NPM="$ahead" run "npm publish command: --dry-run prerelease below a final on npm -> under next, no range lookup" 0 \
  "$pub" --dry-run "$btgz" "$btag"
called "npm publish --dry-run $btgz --access public --provenance --tag next$"; not_called "npm view"
mkdir -p "$work/npm-pre"; echo stub > "$work/npm-pre/fora-protocol-sdk-1.3.0-beta.1.tgz"
NPM="$work/npm-pre" run "npm publish command: --dry-run final, only a newer prerelease on npm -> under latest" 0 \
  "$pub" --dry-run "$tgz" "$tag"
called "npm view @fora-protocol/sdk@>$v version"
called "npm publish --dry-run $tgz --access public --provenance --tag latest$"
STUB_NPM_FAIL=1 run "npm publish command: final, npm cannot be asked -> refused, nothing published" 1 \
  "$pub" --dry-run "$tgz" "$tag"
said "::error::cannot ask npm for @fora-protocol/sdk@>$v:"; one_error; not_called "npm publish"

# verify-npm.sh, against what the publish cases left on npm: 1.2.3 under latest,
# 1.3.0-beta.1 under next. Each refusal case then sets the dist-tags itself.
vnpm="$work/rel/verify-npm.sh"; tags="$NPM/dist-tags.json"
run "verify-npm: final under latest -> smoke test" 0 "$vnpm" "$tag"
called "^curl -sf -H Accept: application/vnd.npm.install-v1+json https://registry.npmjs.org/@fora-protocol/sdk$"
called "^smoke-npm @fora-protocol/sdk@$v$"; not_called "^sleep"
run "verify-npm: prerelease under next, latest elsewhere -> smoke test" 0 "$vnpm" "$btag"
called "^smoke-npm @fora-protocol/sdk@$b$"
echo "{\"latest\": \"$b\", \"next\": \"$b\"}" > "$tags"
run "verify-npm: prerelease also under latest -> failure, no smoke test" 1 "$vnpm" "$btag"
said "::error::the npm dist-tag latest points at the prerelease $b"; one_error; not_called "smoke-npm"
echo "{\"latest\": \"$b\", \"next\": \"1.3.0-beta.0\"}" > "$tags"
run "verify-npm: prerelease not under next -> failure, no smoke test" 1 "$vnpm" "$btag"
said "::error::the npm dist-tag next points at 1.3.0-beta.0, the release $btag requires $b"; one_error; not_called "smoke-npm"
run "verify-npm: final not under latest -> failure, no smoke test" 1 "$vnpm" "$tag"
said "::error::the npm dist-tag latest points at $b, the release $tag requires $v"; one_error; not_called "smoke-npm"
echo '{}' > "$tags"
run "verify-npm: no dist-tag -> failure, no smoke test" 1 "$vnpm" "$tag"
said "::error::the npm dist-tag latest points at nothing"; not_called "smoke-npm"
echo "{\"latest\": \"$v\", \"next\": \"$b\"}" > "$tags"
run "verify-npm: version never appears -> failure after 15 tries, no smoke test" 1 "$vnpm" v1.2.4
said "::error::@fora-protocol/sdk@1.2.4 not visible on npm after 5 minutes"; one_error
[ "$(grep -c '^curl ' "$LOG")" = 15 ] && [ "$(grep -c '^sleep 20$' "$LOG")" = 14 ] \
  || { echo "FAIL: expected 15 lookups 20 seconds apart"; cat "$LOG"; exit 1; }
not_called "smoke-npm"
run "verify-npm: unsupported tag -> failure, npm not asked" 1 "$vnpm" v1.3.0-alpha.1
not_called "^curl"; not_called "smoke-npm"

# out-dir.sh: a release script writes only into a new or empty directory
run "out-dir: absent -> created, its absolute path printed" 0 "$here/out-dir.sh" "$work/new-out"
[ -d "$work/new-out" ] && [ "$(cat "$work/out")" = "$work/new-out" ] \
  || { echo "FAIL: out-dir.sh did not create $work/new-out and print it"; cat "$work/out"; exit 1; }
run "out-dir: an empty directory -> accepted" 0 "$here/out-dir.sh" "$work/new-out"
usage_error "out-dir: no directory -> usage" "$here/out-dir.sh"
usage_error "out-dir: two directories -> usage" "$here/out-dir.sh" "$work/new-out" "$work/new-out"
full="$work/full"; mkdir -p "$full"; echo kept > "$full/sentinel"; ln -s "$full" "$work/full-link"
run "out-dir: a file -> failure" 1 "$here/out-dir.sh" "$full/sentinel"
said "::error::$full/sentinel is not a directory"; one_error
refuses_full() { # refuses_full <case> <command>...: exit 1, one error, the sentinel kept, no tool called
  run "$1 -> failure, nothing deleted" 1 "${@:2}"
  said "is not empty, or cannot be listed"; one_error
  [ "$(cat "$full/sentinel")" = kept ] || { echo "FAIL: $1: the directory's contents changed"; exit 1; }
  not_called "gh "; not_called "uv "; not_called "npm "
}
refuses_full "out-dir: a directory with a file in it" "$here/out-dir.sh" "$full"
refuses_full "out-dir: a link to a directory with a file in it" "$here/out-dir.sh" "$work/full-link"
refuses_full "build: an output directory with a file in it, before GitHub is asked" "$work/rel/build.sh" "$tag" "$full"
refuses_full "download: an output directory with a file in it" "$here/download.sh" "$tag" "$full"
refuses_full "build-artifacts: an output directory with a file in it" \
  env -u GH_TOKEN -u GITHUB_TOKEN "$here/build-artifacts.sh" "$v" "$full"
refuses_full "dry-run-release: an output directory with a file in it" "$here/dry-run-release.sh" "$btag" "$full"

# download.sh: the file list comes first, so a tag version.py refuses stops there
run "download: tag with a doubled v -> failure, GitHub not asked, nothing created" 1 "$here/download.sh" "v$tag" "$work/dl"
said "unsupported release version"; one_error; not_called "gh "
[ ! -e "$work/dl" ] || { echo "FAIL: download.sh created its directory for a refused tag"; exit 1; }

# build.sh. Each case starts from a new output directory, as each CI job does:
# build.sh refuses one that holds anything.
out="$work/out-dir"
build() { rm -rf "$out"; "$work/rel/build.sh" "$@"; }
run "build: no release -> build, upload files, then SHA256SUMS last" 0 build "$tag" "$out"
called "build-artifacts $v"
called "gh release create $tag --verify-tag --title $tag --generate-notes$"
uploaded_in_order "$tag" "$v" "$v"
vgh="$here/verify-github-release.sh"
run "verify-github-release: final, not marked prerelease -> pass" 0 "$vgh" "$tag"
called "^gh release view $tag --json isPrerelease --jq .isPrerelease$"
run "verify-github-release: prerelease tag, release not marked -> failure" 1 "$vgh" "$btag"
said "::error::GitHub Release $btag has isPrerelease false, the tag requires true"; one_error
run "build: SHA256SUMS on the release -> download and verify, no build, no upload" 0 build "$tag" "$out"
called "gh release download $tag --pattern SHA256SUMS"
not_called "build-artifacts"; not_called "release upload"
echo tampered >> "$RELEASE/fora_protocol-$v.tar.gz"
run "build: asset differs from SHA256SUMS -> failure, nothing replaced" 1 build "$tag" "$out"
said "::error::a release file on $tag differs from SHA256SUMS"
not_called "build-artifacts"; not_called "release upload"
grep -q tampered "$RELEASE/fora_protocol-$v.tar.gz" || { echo "FAIL: the release asset was replaced"; exit 1; }
mv "$RELEASE/fora_protocol-$v.tar.gz" "$work/held"
run "build: listed asset missing from the release -> failure 1, whatever gh returned" 1 build "$tag" "$out"
said "::error::cannot download fora_protocol-$v.tar.gz from release $tag"; one_error
not_called "build-artifacts"; not_called "release upload"
mv "$work/held" "$RELEASE/fora_protocol-$v.tar.gz"
STUB_GH_FAIL=1 run "build: release lookup failed -> failure, no build, no upload" 1 build "$tag" "$out"
not_called "build-artifacts"; not_called "release upload"; not_called "release download"
rm -rf "$RELEASE"
STUB_GH_UPLOAD_FAIL=1 run "build: file upload failed -> no SHA256SUMS upload" 1 build "$tag" "$out"
said "::error::uploading the release files to $tag failed"; one_error
called "build-artifacts $v"
not_called "release upload $tag $out/SHA256SUMS"
[ ! -e "$RELEASE/SHA256SUMS" ] || { echo "FAIL: SHA256SUMS reached the release"; exit 1; }
rm -rf "$RELEASE"
run "build: prerelease tag -> release marked prerelease, each file in its spelling" 0 build "$btag" "$out"
called "build-artifacts $b $out"
called "gh release create $btag --verify-tag --title $btag --generate-notes --prerelease$"
uploaded_in_order "$btag" "$bpy" "$b"
run "verify-github-release: prerelease, marked prerelease -> pass" 0 "$vgh" "$btag"
run "verify-github-release: final tag, release marked prerelease -> failure" 1 "$vgh" "$tag"
said "::error::GitHub Release $tag has isPrerelease true, the tag requires false"; one_error
STUB_GH_FAIL=1 run "verify-github-release: GitHub lookup failed -> failure" 1 "$vgh" "$btag"
said "::error::cannot read GitHub Release $btag"; one_error
run "verify-github-release: unsupported tag -> failure, GitHub not asked" 1 "$vgh" v1.3.0-alpha.1
not_called "gh "
run "build: prerelease SHA256SUMS on the release -> download and verify, no build" 0 build "$btag" "$out"
called "gh release download $btag --pattern fora_protocol_sdk-$bpy-py3-none-any.whl"
not_called "build-artifacts"; not_called "release upload"; not_called "release create"
run "build: unsupported tag -> failure, GitHub not asked" 1 build v1.3.0-alpha.1 "$out"
not_called "gh "; not_called "build-artifacts"
echo "test-decisions ok"
