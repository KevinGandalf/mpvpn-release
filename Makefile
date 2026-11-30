BINARY     := mpvpn-pro
VERSION    := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
# Reproducible builds: the build time is the commit time (or SOURCE_DATE_EPOCH),
# paths are trimmed and the build id is empty – the same commit, VERSION and Go
# version give a bit-identical binary (checked in CI, docs/supply-chain.md).
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 0)
BUILDTIME  := $(shell date -u -d @$(SOURCE_DATE_EPOCH) +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || date -u -r $(SOURCE_DATE_EPOCH) +"%Y-%m-%dT%H:%M:%SZ")
COMMIT     := $(shell git rev-parse --short=7 HEAD 2>/dev/null)
LDFLAGS    := -s -w -buildid= -X main.version=$(VERSION) -X main.buildTime=$(BUILDTIME) -X main.commit=$(COMMIT)

# TAGS: build tags. Release binaries and the RAM-disk image include the
# obfuscation relay (obfs).
TAGS ?= obfs

.PHONY: all build build-dev release clean run test vet lint uitest sync-lists

all: build

# Static by default (pure-Go SQLite): one binary runs on glibc and musl/Alpine.
# Release build: TAGS defaults to 'obfs', so the SIGUSR1 heap profile is OFF
# (dumpMemory is the no-op stub from memdump_off.go).
build:
	CGO_ENABLED=0 go build -trimpath -buildvcs=false -tags '$(TAGS)' -ldflags '$(LDFLAGS)' -o $(BINARY) ./cmd/mpvpn

# Developer build: adds the 'devprofile' tag so SIGUSR1 writes a heap profile
# to $TMPDIR/mpvpn-heap.pprof (memdump_on.go). Same -trimpath/-ldflags as the
# release build; only the extra build tag differs. Do NOT ship this binary.
build-dev:
	$(MAKE) build TAGS='$(TAGS) devprofile'

# Release: linux/amd64 + arm64 binaries and the signed update manifest in dist/.
release:
	./build/release.sh $(VERSION)

clean:
	rm -f $(BINARY) mpvpn

run: build
	./$(BINARY) -config config.yaml

test:
	go test ./...

vet:
	go vet ./...

# jsdom checks for the embedded admin UI and wizard (needs node + npm).
uitest:
	@d=$$(mktemp -d); \
	MPVPN_UI_DUMP=$$d go test -count=1 -tags uidump -run TestUIDump ./internal/web ./internal/setup >/dev/null && \
	(cd uitest && npm install --silent --no-audit --no-fund >/dev/null) && \
	node uitest/run.js $$d; rc=$$?; rm -rf $$d; exit $$rc

# Refresh the built-in copy of the Split DNS templates from a checkout of
# github.com/KevinGandalf/mpvpn-lists (LISTS=path, default ../mpvpn-lists).
LISTS ?= ../mpvpn-lists
sync-lists:
	python3 $(LISTS)/tools/validate.py
	rm -rf internal/presets/builtin && mkdir -p internal/presets/builtin
	cp -r $(LISTS)/index.yaml $(LISTS)/templates internal/presets/builtin/
	go test ./internal/presets/

lint:
	golangci-lint run ./...

tidy:
	go mod tidy

# Installs the binary and the OpenRC (Alpine) or systemd service.
install: build
	./deploy/install.sh ./$(BINARY)

# Same checks as the CI "test" job, before pushing.
check:
	@test -z "$$(gofmt -l cmd internal ramdisk)" || { gofmt -l cmd internal ramdisk; echo "gofmt: run gofmt -w on these files"; exit 1; }
	go vet ./... && go vet -tags obfs ./...
	go test ./...

# Install the git pre-commit hook (gofmt on staged Go files).
hooks:
	install -m 0755 scripts/pre-commit .git/hooks/pre-commit
