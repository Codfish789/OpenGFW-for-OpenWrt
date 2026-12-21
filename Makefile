# SPDX-License-Identifier: LicenseRef-MITNC-1.0
BINARY      := opengfwd
MODULE      := github.com/Codfish789/OpenGFW-for-OpenWrt
VERSION     ?= 0.8.0
GIT_COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
BUILD_DATE  ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
LDFLAGS     := -s -w -X main.Version=$(VERSION) -X main.GitCommit=$(GIT_COMMIT) -X main.BuildDate=$(BUILD_DATE)

.PHONY: all build test vet lint i18n clean cross-all

all: vet test i18n build

i18n:
	go run ./cmd/po2lmo -po-dir openwrt/luci-app-opengfw/po -out-dir openwrt/luci-app-opengfw/root/usr/lib/lua/luci/i18n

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
	CGO_ENABLED=0 GOOS=linux GOARCH=riscv64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-riscv64 ./cmd/opengfwd

clean:
	rm -rf dist bin coverage.out
