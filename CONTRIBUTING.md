# Contributing to OpenGFW-for-OpenWrt

Thank you for your interest in contributing to **OpenGFW-for-OpenWrt**.

## Engineering Standards

1. **Strict Layer Decoupling**: Public contracts belong under `pkg/`; concrete implementations live under `internal/`. Never introduce circular imports or leak firewall/CLI specifics into protocol analyzers.
2. **Router-Grade Robustness**:
   - Never panic on malformed, truncated, or adversarial network packets.
   - Always enforce bounded memory (ring buffers, LRU caches with TTL, stream byte quotas).
   - Always preserve fail-open (`--queue-bypass`) semantics so daemon crashes never break LAN connectivity.
3. **Hardware-Agnostic Scope**: Keep all OpenWrt packages, scripts, and documentation completely device-agnostic (no device-specific DTS, firmware blobs, or model-specific workarounds).
4. **Testing & Verification**:
   - Every new protocol analyzer must include deterministic synthetic wire-format tests and fuzz/malformed-input edge cases.
   - Run `go test -race ./...` and `go vet ./...` before opening a pull request.
5. **Licensing**: All contributions are licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**.
