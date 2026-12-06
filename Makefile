BINARY      := cfworker-online
MODULE      := github.com/sudogeeker/cfworker-online
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT      ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE        ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo unknown)
LDFLAGS     := -s -w \
               -X $(MODULE)/internal/version.Version=$(VERSION) \
               -X $(MODULE)/internal/version.Commit=$(COMMIT) \
               -X $(MODULE)/internal/version.Date=$(DATE)

.PHONY: all build test test-race vet fmt check ifaces docker-build snapshot clean

all: vet test build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/$(BINARY) ./cmd/$(BINARY)

test:
	go test -count=1 ./...

test-race:
	go test -race -count=1 -coverprofile=coverage.out ./...

vet:
	go vet ./...

fmt:
	gofmt -s -w .

check: build
	./bin/$(BINARY) check -c config.yaml

ifaces: build
	./bin/$(BINARY) ifaces

docker-build:
	docker build \
		--build-arg VERSION=$(VERSION) \
		--build-arg COMMIT=$(COMMIT) \
		--build-arg DATE=$(DATE) \
		-t ghcr.io/sudogeeker/$(BINARY):local .

snapshot:
	goreleaser release --snapshot --clean

clean:
	rm -rf bin dist coverage.out
