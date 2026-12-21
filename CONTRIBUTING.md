# Contributing to OpenGFW-for-OpenWrt

Thank you for your interest in contributing to **OpenGFW-for-OpenWrt**.

## Development Guidelines

1. **Layered Design**: Place shared domain interfaces under `pkg/` and concrete implementations under `internal/`. Avoid circular imports and keep protocol analyzers independent of firewall/CLI code.
2. **Router Reliability**:
   - Guard all packet and protocol parsers against malformed or truncated inputs (no unhandled panics).
   - Keep memory usage strictly bounded (ring buffers, capped LRU caches, TTL expiry, stream byte limits).
   - Preserve fail-open Netfilter bypass behavior and zero-flash-wear runtime logging.
3. **Testing & Verification**:
   - Include unit tests (and edge-case/fuzz tests where appropriate) for new analyzers, classifiers, or routing features.
   - If you add or change user-visible strings in LuCI JS views or menu definitions, update all `.po` catalogs under `openwrt/luci-app-opengfw/po/` and recompile `.lmo` files with `make i18n`.
   - Run `go vet ./...`, `GOOS=linux GOARCH=arm64 go vet ./...`, `go test -count=1 ./...`, and `go run ./cmd/opengfwd validate -c configs/config.example.yaml -r configs/rules.example.yaml` before opening a pull request.
4. **License**: All contributions are licensed under the **MIT + NO CLAUDE License (`MITNC-1.0`, SPDX: `LicenseRef-MITNC-1.0`)**.
