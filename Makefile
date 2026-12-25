# conflux — a thin CLI over anchor.
#
# Target names mirror anchor's Makefile so muscle memory transfers between the two
# repositories: build, test, race, vet, lint, cross, dist, clean.

GO      ?= go
BIN     ?= bin
DIST    ?= dist

# FIPS 140-3 mode, on in every conflux built here, against a frozen Go Cryptographic Module,
# as anchor builds its own programs. GOFIPS140 names the module version: the build compiles
# that snapshot (it ships in the toolchain as lib/fips140/<version>.zip) in place of the
# tree's own crypto/internal/fips140, and makes fips140=on the default GODEBUG, so conflux
# runs the module's self-tests and integrity check as it starts and crypto/tls negotiates
# only approved parameters with the enrolment API, GitHub and wintun.net.
#
# v1.26.0 and not v1.0.0, which is the version CMVP has certified (#5247): v1.0.0 has no
# ML-DSA, which `conflux cert` signs with. v1.26.0 is the module in CMVP review, and the one
# anchord is built against. docs/security.md, "FIPS 140-3 and CMVP", says what is and is
# not claimed. This is the one place the pin is named: CI's setup action and the BSD suite read
# it from here.
#
# Not for OpenBSD, which the module refuses (-fexecute-only, golang/go#70880): a binary for
# it built with fips140=on panics before main. build and dist build that target with
# GOFIPS140=off, and `conflux cert` refuses to run there.
GOFIPS140 ?= v1.26.0
export GOFIPS140

# The go.mod toolchain first on PATH, for every recipe and every script one runs.
#
# An installed go older than the version go.mod names switches to that version itself
# (GOTOOLCHAIN=auto), but it reads GOFIPS140 first, and one that predates v1.26.0 stops
# there: "unknown GOFIPS140 version". Asked with the module switched off, `go env GOROOT`
# names the toolchain go.mod selects, downloading it if need be, and its go is then the one
# found.
ifeq ($(findstring ;,$(PATH)),)
GOROOT_BIN := $(shell p=$$(GOFIPS140=off $(GO) env GOROOT 2>/dev/null); if [ -n "$$p" ] && command -v cygpath >/dev/null 2>&1; then cygpath -u "$$p"; else printf '%s' "$$p"; fi)
ifneq ($(GOROOT_BIN),)
export PATH := $(GOROOT_BIN)/bin:$(PATH)
endif
else
GOROOT_BIN := $(shell GOFIPS140=off $(GO) env GOROOT 2>/dev/null)
ifneq ($(GOROOT_BIN),)
export PATH := $(GOROOT_BIN)\bin;$(PATH)
endif
endif

# fips names the GOFIPS140 a target builds with: off for OpenBSD, the pin for every other.
# dist holds each artifact to it, from the build settings `go version -m` reads, where a build
# with the module off records no GOFIPS140 at all.
FIPS = fips() { if [ "$$1" = openbsd ]; then echo off; else echo $(GOFIPS140); fi; }

# The tests run with the module refusing what it does not approve: GODEBUG=fips140=only
# turns a non-approved algorithm, or an approved one used outside its approved parameters,
# into an error or a panic. Set on the test binary through -exec, never on the go command,
# whose own GODEBUG is no business of this check; `env` replaces any GODEBUG already set.
# FIPSTEST= runs them without it.
FIPSTEST ?= only
TESTEXEC = $(if $(FIPSTEST),-exec 'env GODEBUG=fips140=$(FIPSTEST)')
# VERSION is the file, not the tag. A tag is a claim about a commit; the file is a
# claim about the tree, and it is the tree that gets built. release.yml tags the release
# with this same file, so the number in the binary and the number on the release cannot
# disagree. := and not ?=, so a VERSION or COMMIT that happens to be exported cannot
# stamp the binary differently from the tag; `make VERSION=x` still sets it by hand.
VERSION := $(shell cat $(CURDIR)/VERSION 2>/dev/null || echo dev)
COMMIT  := $(shell git rev-parse HEAD 2>/dev/null || echo unknown)

# CHANNEL is dev for a dev build, which release.yml passes, and empty for a release.
CHANNEL ?=

LDFLAGS := -s -w \
	-X github.com/veil-net/conflux/internal/version.Version=$(VERSION) \
	-X github.com/veil-net/conflux/internal/version.Commit=$(COMMIT) \
	-X github.com/veil-net/conflux/internal/version.Channel=$(CHANNEL)

# STAMP defines `stamp os-arch[.exe]`, which prints the -X flags that hand a build the
# SHA-256s of the two files that target's //go:embed names, so a released conflux
# never reads fifty-odd megabytes to learn which pair it carries (anchor/anchor.go,
# Digests). Hashed in the recipe that links them, from the same paths, so a stamp
# cannot describe other bytes than the ones embedded; a plain `go build` stamps nothing
# and computes them instead. sha256sum, or shasum on macOS.
STAMP = sum() { { sha256sum "$$1" 2>/dev/null || shasum -a 256 "$$1"; } | cut -d' ' -f1; }; \
	stamp() { echo "-X github.com/veil-net/conflux/anchor.anchordSHA256=$$(sum anchor/bin/anchord-$$1)" \
		"-X github.com/veil-net/conflux/anchor.anchorctlSHA256=$$(sum anchor/bin/anchorctl-$$1)"; }

# The seven platforms anchor/bin carries binaries for. A target absent from here is
# a target conflux cannot embed an anchor pair for. darwin/amd64 is absent
# deliberately: no runner executes Intel macOS, so shipping it would ship a target
# nothing ever runs.
TARGETS := linux/amd64 linux/arm64 darwin/arm64 \
           windows/amd64 windows/arm64 freebsd/amd64 openbsd/amd64

# The size gate, in MiB. A real conflux is its anchor pair, ~65 to 71 MiB (with DataNode and
# security additions), and ~8 to 10 of its own, so the binaries run ~73 to 81 MiB. One outside
# this range is either missing its binaries -- one of the two is enough to fall under the floor,
# since a real anchord beside a placeholder anchorctl comes to ~53.8 to 59.2 MiB -- or, far more likely, embedded all
# fourteen because somebody wrote //go:embed bin instead of naming the two files.
MIN_MB := 62
MAX_MB := 90

ANCHOR_SRC ?= ../anchor

# FETCH=1 (the default) downloads the pinned, garbled binaries from anchor's release in
# veil-net/anchor-public-releases when no local anchor build is available (no token
# required). Set FETCH=0 to write offline placeholders instead. The three below are empty
# by default so the values live in internal/anchorrelease rather than being repeated here.
# ONLY=darwin-arm64 (and so on) narrows a fetch to the pairs one platform needs; DEST
# moves where it lands.
FETCH ?= 1
ANCHOR_API ?=
ANCHOR_REPO ?=
ANCHOR_TAG ?=

# The tag `make image` builds and the two suites run. Overridable so a second checkout
# on one machine does not race the first for the name.
IMAGE ?= conflux-systemd-test
CONTAINER ?= conflux-container-test

.PHONY: all anchor-bins build buildcheck test race vet fmt fmtcheck lint vulncheck tidycheck docscheck golden cross dist image service-test integration container container-test uplink-test clean help

# Every check that needs neither Docker nor the network. The utility checks --
# fmtcheck, lint, tidycheck, docscheck -- run here and not in CI, which verifies that
# the code builds and runs; vet is part of cross, once per target.
all: fmtcheck lint tidycheck docscheck test cross dist

# anchor-bins puts the anchor binaries where //go:embed can find them. They are not in
# git -- fourteen release builds are about 477 MiB -- so a fresh clone runs this once
# before its first build.
#
# Three sources in order: a local release/ (pinned), a local dist/ (unpinned, taken
# loudly), then with FETCH=1 (the default) anchor's release in public
# veil-net/anchor-public-releases, which serves the pinned, garbled build with no checkout
# and no token. With FETCH=0 it writes placeholders, which compile and are caught by the
# size gate in dist. The script takes TARGETS from here, the one list of them, and is run
# through this alone.
anchor-bins:
	@TARGETS='$(subst /,-,$(TARGETS))' ANCHOR_SRC='$(ANCHOR_SRC)' FETCH='$(FETCH)' \
		ANCHOR_API='$(ANCHOR_API)' ANCHOR_REPO='$(ANCHOR_REPO)' ANCHOR_TAG='$(ANCHOR_TAG)' \
		./scripts/anchor-bins.sh

# CGO_ENABLED=0 here for the same reason dist sets it: so that the binary a developer
# builds and installs is the same *kind* of binary as the one that ships. Without it
# `make build` inherits the host default, which on any machine with a C toolchain is cgo
# -- a dynamically linked conflux with a libc dependency the release artifact does not
# have, that the release pipeline never tests.
#
# For this machine's GOOS and GOARCH, or whatever they are set to, and named with its
# executable suffix: bin/conflux.exe on Windows. When the target's pair is missing from
# anchor/bin, anchor-bins.sh fetches it (or copies from ANCHOR_SRC) automatically; files
# already present (including placeholders from `make anchor-bins FETCH=0`) are kept.
build:
	@mkdir -p $(BIN)
	@$(STAMP); $(FIPS); set -- $$($(GO) env GOOS GOARCH GOEXE); \
	if [ ! -f "anchor/bin/anchord-$$1-$$2$$3" ] || [ ! -f "anchor/bin/anchorctl-$$1-$$2$$3" ]; then \
		TARGETS='$(subst /,-,$(TARGETS))' ANCHOR_SRC='$(ANCHOR_SRC)' FETCH='$(FETCH)' \
			ANCHOR_API='$(ANCHOR_API)' ANCHOR_REPO='$(ANCHOR_REPO)' ANCHOR_TAG='$(ANCHOR_TAG)' \
			ONLY="$$1-$$2" ./scripts/anchor-bins.sh || exit 1; \
	fi; \
	GOFIPS140=$$(fips $$1) CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS) $$(stamp $$1-$$2$$3)" -o $(BIN)/conflux$$3 . && \
	ls -l $(BIN)/conflux$$3 | awk '{printf "  %.1f MB  %s\n", $$5/1048576, $$NF}'

# buildcheck holds the conflux `make build` makes for this machine to what ships. The digests
# stamped into it are the pair's own: a stamp describing other bytes would name the extraction
# directory for a pair it does not carry, so `version` from its fips140 line on -- the module and
# the pair, past the lines only make stamps: the version and commit, and a dev build's channel
# (CHANNEL=dev) -- must be what `go run`, which stamps nothing and computes the digests, prints.
# And it runs in FIPS 140-3 mode (scripts/fips-check.sh): `version` names the module, the module's
# integrity check passes as it starts (GODEBUG=fips140=debug says so), and with the mode switched
# off it refuses, exit 70, rather than run without it. Each answer is read whole before it is
# searched. CI runs it in the linux job and each platforms leg. FreeBSD's build runs only in a VM
# with no Go, which test/service-bsd.sh holds to that half, which needs none, through the same
# script; OpenBSD's carries no module to hold it to.
buildcheck: build
	@$(FIPS); set -- $$($(GO) env GOOS GOEXE); exe=$(BIN)/conflux$$2; \
	if [ "$$(fips $$1)" = off ]; then echo "  FAIL $$1 builds without the module, so there is nothing to check"; exit 1; fi; \
	stamped=$$("$$exe" version | sed -n '/^fips140 /,$$p'); computed=$$($(GO) run . version | sed -n '/^fips140 /,$$p'); \
	if [ -z "$$stamped" ] || [ "$$stamped" != "$$computed" ]; then \
		echo "  FAIL the digests stamped into $$exe are not the pair's own"; \
		printf '%s\n' "  stamped:" "$$stamped" "  computed by go run:" "$$computed"; exit 1; \
	fi; \
	echo "  ok   the digests stamped into $$exe are the pair's own"; \
	sh scripts/fips-check.sh "$$exe"

test:
	$(GO) test $(TESTEXEC) ./...

race:
	$(GO) test $(TESTEXEC) -race ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w .

fmtcheck:
	@out=$$(gofmt -l .); \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

# lint runs staticcheck once per operating system conflux targets: code behind a
# build tag is only checked where the tag is true.
lint:
	@command -v staticcheck >/dev/null 2>&1 || { echo "staticcheck not installed; skipping"; exit 0; }
	@for os in $(sort $(foreach t,$(TARGETS),$(firstword $(subst /, ,$(t))))); do \
		echo "staticcheck ($$os)"; GOOS=$$os staticcheck ./... || exit 1; \
	done

vulncheck:
	@command -v govulncheck >/dev/null 2>&1 || { echo "govulncheck not installed; skipping"; exit 0; }
	govulncheck ./...

# -diff changes nothing, so a failure leaves no copies behind to clean up.
tidycheck:
	@$(GO) mod tidy -diff || { echo "go.mod or go.sum is not tidy; run: go mod tidy"; exit 1; }

# docscheck holds README.md and docs/ to each other: every page linked from the
# README, every page the README links to present, and every link between pages
# resolving.
docscheck:
	@fail=0; \
	for f in docs/*.md; do \
		grep -q "$$(basename $$f)" README.md || { echo "$$f is not linked from README.md"; fail=1; }; \
	done; \
	for p in $$(grep -o 'docs/[a-z-]*\.md' README.md | sort -u); do \
		[ -f "$$p" ] || { echo "README.md links to $$p, which does not exist"; fail=1; }; \
	done; \
	for f in docs/*.md; do \
		for p in $$(grep -o '](\([a-z-]*\.md\)' $$f | sed 's/](//' | sort -u); do \
			[ -f "docs/$$p" ] || { echo "$$f links to $$p, which does not exist"; fail=1; }; \
		done; \
	done; \
	exit $$fail

# golden rewrites the argv fixtures -- an anchor's start and the observer's -- and cert show's
# goldens after an intended change, so a change to what conflux passes anchorctl, or prints of
# a certificate, shows up as a reviewable text diff; TestArgvGoldens, TestObserveArgvGoldens
# and TestShowGoldens fail on any other.
golden:
	$(GO) test $(TESTEXEC) ./internal/anchorctl ./internal/pki -run 'ArgvGoldens|TestShowGoldens' -update

# cross vets every target, which compiles each one's packages and test files -- `go
# build ./...` compiles no test files, so vet is what catches a platform-specific test
# that no longer builds. It works with placeholders. Linking each target, with the real
# binaries and the size gate, is dist's.
#
# Every target at once, like dist, each one's output held in $(XLOG) and printed in
# TARGETS order once all have finished, so a failure reads as it would have alone. vet's
# exit status is the verdict: non-zero for a finding or a build failure, whose output is
# then printed whole, and zero whatever else it wrote, such as a module it downloaded.
XLOG := $(DIST)/.cross
cross:
	@rm -rf $(XLOG) && mkdir -p $(XLOG)
	@$(FIPS); trap 'rm -rf $(XLOG)' EXIT; \
	for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; \
		( CGO_ENABLED=0 GOFIPS140=$$(fips $$os) GOOS=$$os GOARCH=$$arch $(GO) vet ./... > $(XLOG)/$$os-$$arch 2>&1; \
		  echo $$? > $(XLOG)/$$os-$$arch.rc ) & \
	done; wait; \
	fail=0; \
	for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; log=$(XLOG)/$$os-$$arch; \
		if [ "$$(cat $$log.rc)" != 0 ]; then \
			cat $$log; echo "  FAIL $$t"; fail=1; \
		else \
			echo "  ok   $$t"; \
		fi; \
	done; \
	exit $$fail

dist:
	@mkdir -p $(DIST)
	@# Clear the previous run first. release.yml uploads dist/conflux-*, so an
	@# artifact left over from a target that has since been dropped would be
	@# checksummed and published alongside the real ones.
	@rm -f $(DIST)/conflux-* $(DIST)/SHA256SUMS
	@# Every target at once: each is its own link of an 80 MB binary, and one after another
	@# they take seven times as long for nothing. Each build's output waits in a log and the
	@# gate reads them in TARGETS order, so a failure reads as it would have alone.
	@rm -rf $(DIST)/.build && mkdir -p $(DIST)/.build
	@$(STAMP); $(FIPS); trap 'rm -rf $(DIST)/.build' EXIT; \
	for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; ext=""; \
		[ "$$os" = windows ] && ext=.exe; \
		( GOFIPS140=$$(fips $$os) CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -ldflags "$(LDFLAGS) $$(stamp $$os-$$arch$$ext)" \
			-o $(DIST)/conflux-$$os-$$arch$$ext . > $(DIST)/.build/$$os-$$arch 2>&1; \
		  echo $$? > $(DIST)/.build/$$os-$$arch.rc ) & \
	done; wait; \
	for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; ext=""; \
		[ "$$os" = windows ] && ext=.exe; \
		out=$(DIST)/conflux-$$os-$$arch$$ext; \
		if [ "$$(cat $(DIST)/.build/$$os-$$arch.rc)" != 0 ]; then \
			cat $(DIST)/.build/$$os-$$arch; echo "  FAIL $$t did not build"; exit 1; \
		fi; \
		mb=$$(( $$(stat -c%s $$out 2>/dev/null || stat -f%z $$out) / 1048576 )); \
		if [ $$mb -lt $(MIN_MB) ]; then \
			echo "  FAIL $$out is $${mb} MB, under $(MIN_MB) MB"; \
			echo "       anchor/bin holds placeholders, not binaries. Run:"; \
			echo "         make anchor-bins"; \
			exit 1; \
		fi; \
		if [ $$mb -gt $(MAX_MB) ]; then \
			echo "  FAIL $$out is $${mb} MB, over $(MAX_MB) MB"; \
			echo "       one anchor pair is ~65-71 MiB; check that anchor/*.go names two files and not the directory"; \
			exit 1; \
		fi; \
		want=$$(fips $$os); got=$$($(GO) version -m $$out | awk '$$1 == "build" && $$2 ~ /^GOFIPS140=/ { sub(/^GOFIPS140=/, "", $$2); print $$2 }'); \
		got=$${got:-off}; \
		norm=$$got; [ "$$want" != off ] && [ "$$got" != "$$want" ] && norm=$$(printf '%s\n' "$$got" | sed 's/-[0-9a-f]\{8,\}$$//'); \
		if [ "$$norm" != "$$want" ]; then \
			echo "  FAIL $$out was built with GOFIPS140=$$got, and $$t ships with $$want"; \
			exit 1; \
		fi; \
		echo "  ok   $$out  $${mb} MB  GOFIPS140=$$got"; \
	done
	@cd $(DIST) && (sha256sum conflux-* > SHA256SUMS 2>/dev/null || shasum -a 256 conflux-* > SHA256SUMS)
	@echo "  wrote $(DIST)/SHA256SUMS"

# The systemd test image, and the three suites that run in it. Docker, /dev/net/tun, a
# cgroup mount and real anchor binaries, so deliberately not in `make all`. CI runs the
# same targets a developer does.
image: dist
	@cp $(DIST)/conflux-linux-amd64 test/systemd/conflux
	@docker build -q -t $(IMAGE) test/systemd >/dev/null
	@echo "  built $(IMAGE) from $(DIST)/conflux-linux-amd64"

# The boot service on its own: install registers and starts the unit (serving the control
# channel with nothing configured), uninstall leaves nothing. Cheaper than `integration`,
# enrolling once, for the observer, so it is the one to run when the question is only about
# the unit.
service-test: image
	@IMAGE=$(IMAGE) ./test/service.sh

integration: image
	@IMAGE=$(IMAGE) ./test/integration.sh

uplink-test: image
	@IMAGE=$(IMAGE) ./test/uplink.sh

# The published image (container/Dockerfile, ghcr.io/veil-net/conflux), built for this
# machine from $(DIST) as image.yml builds it from a release's assets, and its ephemeral runs
# against the live API: a proxy with nothing, and a TUN with CAP_NET_ADMIN alone.
container: dist
	@docker build -q -f container/Dockerfile -t $(CONTAINER) $(DIST) >/dev/null
	@echo "  built $(CONTAINER) from $(DIST)"

container-test: container
	@IMAGE=$(CONTAINER) DIST=$(DIST) ./test/container.sh

clean:
	rm -rf $(BIN) $(DIST) test/systemd/conflux

help:
	@echo "conflux"
	@echo "  make anchor-bins populate anchor/bin (default: local ANCHOR_SRC, else veil-net/anchor-public-releases)"
	@echo "                   ANCHOR_SRC=/path/to/anchor, default ../anchor"
	@echo "                   FETCH=0 to write offline placeholders instead of fetching"
	@echo "                   (no token required; ANCHOR_RELEASE_TOKEN raises GitHub rate limits)"
	@echo "  make build       build for this machine, auto-fetching its pair if missing, into $(BIN)/"
	@echo "  make buildcheck  build, then hold it to what ships: its stamped digests, FIPS 140-3 mode"
	@echo "  make test        run the tests, with the FIPS module refusing what it does not approve"
	@echo "  make race        run them under the race detector, the same way"
	@echo "  make vet         go vet for this machine"
	@echo "  make cross       vet all 7 targets, test files included (works with placeholders)"
	@echo "  make dist        build all 7 into $(DIST)/ with SHA256SUMS and the size gate"
	@echo "                   (needs real binaries: make anchor-bins first)"
	@echo "  make golden      rewrite the argv and cert show goldens after an intended change"
	@echo "  make image       build the systemd test image from $(DIST)/conflux-linux-amd64"
	@echo "  make service-test  install and uninstall in a container that boots systemd"
	@echo "  make integration   nodes, DataNode/S3, fallback, host-defense, proxy, gateway, DNS/outbound (needs Docker)"
	@echo "  make uplink-test   two --network none nodes over a PTY uplink with drop/reopen (needs Docker)"
	@echo "  make container   build the published image (container/Dockerfile) from $(DIST)/"
	@echo "  make container-test  ephemeral runs in that image against the real API (needs Docker)"
	@echo "  the checks run before a push, which CI does not run:"
	@echo "  make fmtcheck    gofmt, checking (make fmt rewrites)"
	@echo "  make lint        staticcheck, once per target OS"
	@echo "  make tidycheck   go.mod and go.sum are tidy"
	@echo "  make vulncheck   govulncheck"
	@echo "  make docscheck   README.md and docs/ link to each other and to what exists"
	@echo "  make all         every check that needs neither Docker nor the network"
	@echo "  make clean       remove $(BIN)/, $(DIST)/ and the image's copy of conflux"
