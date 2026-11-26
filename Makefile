BINARY      := opengfwd
MODULE      := github.com/Codfish789/OpenGFW-for-OpenWrt
VERSION     ?= 0.7.0
GIT_COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
BUILD_DATE  ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
LDFLAGS     := -s -w -X main.Version=$(VERSION) -X main.GitCommit=$(GIT_COMMIT) -X main.BuildDate=$(BUILD_DATE)

.PHONY: all build test vet lint clean cross-all

all: vet test build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY) ./cmd/opengfwd

test:
	go test -race -count=1 -v ./...

vet:
	go vet ./...

lint:
	golangci-lint run ./...

cross-all:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64 ./cmd/opengfwd
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64 ./cmd/opengfwd
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-armv7 ./cmd/opengfwd
	CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-mipsle ./cmd/opengfwd
	CGO_ENABLED=0 GOOS=linux GOARCH=mips GOMIPS=softfloat go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-mips ./cmd/opengfwd

clean:
	rm -rf dist bin coverage.out
