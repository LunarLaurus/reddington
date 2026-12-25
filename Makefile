GO ?= go

.PHONY: all test test-race build fmt vet check-pins package package-thin package-full

all: test build

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

build:
	$(GO) build ./cmd/reddington
	$(GO) build ./cmd/reddington-server
	$(GO) build ./cmd/reddington-mcp
	$(GO) build ./cmd/reddington-config-check
	$(GO) build ./cmd/reddington-worker
	$(GO) build ./cmd/reddington-landing
	$(GO) build ./cmd/reddington-release
	$(GO) build ./cmd/reddington-tools

fmt:
	$(GO) fmt ./...

vet:
	$(GO) vet ./...

check-pins:
	$(GO) test ./internal/assets/... -run 'TestAssetPin|TestAssetPins' -count=1

# Packaging: thin launcher (no assets) and full bundle (assets embedded).
# Builds the client for the host platform, then stages and zips it. For a
# different target, set GOOS/GOARCH before `make build` and again before
# `make package-thin` / `make package-full`.
package-thin: build
	$(GO) run ./scripts/package --client reddington$(if $(filter windows,$(shell go env GOOS)),.exe,) --out dist --name reddington-thin --platform $(shell go env GOOS) --quickstart docs/quickstart.md

package-full: build
	$(GO) run ./scripts/package --client reddington$(if $(filter windows,$(shell go env GOOS)),.exe,) --manifest testdata/bh/assets.json --out dist --name reddington-full --platform $(shell go env GOOS) --quickstart docs/quickstart.md

package: package-thin package-full
