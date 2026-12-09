# Every check CI runs. A workflow under .github/workflows sets up its toolchain and calls
# targets here, so the command CI runs is the command you run. Add a check to a target,
# never to a workflow.
#
#   make ci BASE_REF=upstream/main                  everything, in the order below
#   make proto|sdk-types|sdk|release|docs|gates     what one workflow job runs
#
# BASE_REF is the base of your pull request (default origin/main): the quality gates'
# baselines may not exceed it, and the site's retired routes are compared with it.
# `make -k ci` goes on after a failure and reports each one. macOS ships GNU Make 3.81,
# so nothing here needs a newer one: each recipe line is its own shell.

SHELL := bash
BASE_REF ?= origin/main

BUF_VERSION := 1.66.1
SDK_VERSION = $(shell node -p "require('./sdk/ts/package.json').version")
SDK_TYPES_PYTHON := .sdk-types-work/venv/bin/python

# $(call no-drift,PATHS,HOW_TO_FIX): fail when PATHS differ from HEAD or hold an untracked file.
no-drift = git diff --exit-code HEAD -- $(1) && test -z "$$(git ls-files --others --exclude-standard -- $(1))" \
	|| { echo "::error::out of sync: $(2), then commit $(1)"; git status --short -- $(1); exit 1; }

# $(call zod4,DIR,COMMANDS): the peer range is zod ^3.23.0 || ^4.0.0 and the lockfile pins
# Zod 3, so COMMANDS run again under Zod 4; npm ci then puts the pinned one back.
zod4 = cd $(1) && npm install --no-save --no-audit --no-fund zod@4 \
	&& node -p "require('zod/package.json').version" | grep '^4\.' && $(2) && npm ci --no-audit --no-fund

.PHONY: all ci test clean gates docs
.PHONY: proto proto-generated proto-go proto-docs
.PHONY: sdk-types types-generated types-python types-ts
.PHONY: sdk sdk-vectors sdk-build sdk-suites
.PHONY: release release-decisions release-build

all: ci

test: ci

ci: proto sdk-types sdk release docs gates

proto: proto-generated proto-go proto-docs

proto-generated:
	test "$$(buf --version)" = "$(BUF_VERSION)" || { echo "::error::buf $(BUF_VERSION) is required"; exit 1; }
	cd proto && buf lint && buf generate && buf build -o ../gen/descriptor.binpb
	$(call no-drift,gen/,run buf generate and buf build in proto/)
	go run ./conformance/corpusgen
	$(call no-drift,conformance/corpus/,run go run ./conformance/corpusgen)

# The Go SDK's packages run in the peer suites (sdk-suites): a test of theirs that sends a
# request fails outside the peer network.
proto-go:
	go build ./...
	go vet ./...
	scripts/check-tree-unchanged.sh go test -count=1 \
		$$(go list ./... | grep -v '^github.com/FORA-Protocol/protocol/sdk/go\(/\|$$\)')

# buf breaking compares with the released tag, not with main: the tag is what consumers
# installed.
proto-docs:
	scripts/check-doc-conformance.sh
	python3 scripts/gen-parity-matrix.py --check
	cd proto && buf breaking --against 'https://github.com/FORA-Protocol/protocol.git#tag=v1.0.0,subdir=proto'

sdk-types: types-generated types-python types-ts
	scripts/check-canonical.sh

types-generated:
	scripts/gen-sdk-types.sh
	$(call no-drift,gen/python/wire gen/ts/wire gen/ts/strict gen/jsonschema,run scripts/gen-sdk-types.sh)

types-python: types-generated
	.sdk-types-work/venv/bin/pip install -q --disable-pip-version-check --require-hashes \
		-r scripts/sdk-types/requirements-test.txt
	PYTHONPATH=gen/python $(SDK_TYPES_PYTHON) -m pytest gen/python/tests -q

types-ts: types-generated
	cd gen/ts && npm ci --no-audit --no-fund && npm test
	$(call zod4,gen/ts,npm test)

sdk: sdk-vectors sdk-build sdk-suites

# An emitter that sends a request is named TestPeerGenerate..., which this leaves out.
sdk-vectors:
	go test -count=1 ./sdk/go/... -run 'TestGenerate'

# The package build is the NodeNext compile that the release ships; the typecheck resolves
# modules the way a bundler does and cannot see what only the build does.
sdk-build:
	cd sdk/ts && npm ci --no-audit --no-fund && npm run typecheck && npm run build

# Needs Docker.
sdk-suites: sdk-build
	scripts/check-tree-unchanged.sh scripts/peer-suites.sh
	$(call zod4,sdk/ts,npm run typecheck && PEER_TS_ZOD=4 ../../scripts/peer-suites.sh ts)

release: release-decisions release-build

release-decisions:
	python3 scripts/release/check-versions.py "$(SDK_VERSION)"
	scripts/release/test-decisions.sh

# A tag's run leaves this out: the release workflow's build job runs the same script for
# real.
release-build:
	out=$$(mktemp -d) && scripts/release/build-artifacts.sh "$(SDK_VERSION)" "$$out/dist"
	out=$$(mktemp -d) && scripts/release/dry-run-release.sh v1.3.0-beta.1 "$$out/dist"

docs:
	cd website && npm ci --no-audit --no-fund && npm test && npm run build
	cd website && ROUTES_BASE_REF="$(BASE_REF)" npm run routes:check
	cd website && npm run prose-list:check -- --base-ref "$(BASE_REF)"

gates:
	scripts/gates/run.sh --base-ref "$(BASE_REF)"

# Every other output is gitignored and rebuilt by the target that reads it.
clean:
	go clean -testcache
