## Summary
<!-- Concise summary of the change and motivation -->

## Scope
- [ ] Core DPI engine (`internal/engine`, `internal/dataplane`)
- [ ] Protocol analyzer (`internal/analyzers/*`)
- [ ] Multi-WAN policy routing (`internal/routing`)
- [ ] OpenWrt / LuCI integration (`openwrt/*`)
- [ ] Documentation / CI

## Security & Robustness Checklist
- [ ] Zero router-model-specific code or configuration introduced
- [ ] Bounded memory invariants preserved (no unbounded maps/buffers)
- [ ] Malformed packet safety verified (no unhandled panics)
- [ ] Fail-open Netfilter bypass preserved
- [ ] `go vet ./...`, `GOOS=linux GOARCH=arm64 go vet ./...`, and `go test -race ./...` pass
- [ ] OpenWrt shell scripts pass `sh -n` with LF line endings
