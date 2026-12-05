## Summary
<!-- Concise summary of the change and motivation -->

## Scope
- [ ] Core DPI engine (`internal/engine`, `internal/dataplane`)
- [ ] Protocol analyzer (`internal/analyzers/*`)
- [ ] Layer-2 classifier / GeoIP (`internal/classifier`, `internal/intel`)
- [ ] Layer-3 policy & routing (`internal/policy`, `internal/routing`)
- [ ] Stage-2.5 ML subsystem (`pkg/ml`, `internal/ml`, `ml/`, `cmd/ogml-extract`)
- [ ] OpenWrt / LuCI integration (`openwrt/*`)
- [ ] Documentation / CI

## Checklist
- [ ] Bounded memory invariants and malformed-packet safety preserved
- [ ] `go vet ./...`, `GOOS=linux GOARCH=arm64 go vet ./...`, and `go test -count=1 ./...` pass
- [ ] LuCI JS syntax (`node --check`) and i18n coverage tests pass (if UI changed)
- [ ] OpenWrt shell scripts use LF line endings and pass `sh -n`
- [ ] Relevant documentation updated
