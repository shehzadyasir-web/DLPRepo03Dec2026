# Linux agent CI parity (Phase 1)

The **agent-linux** job in `.github/workflows/ci.yml` runs on every pull request:

- `gofmt` check (no drift)
- `go vet ./...` including `GOOS=windows` cross-compile vet
- `go test ./...` in `agent/` using the Linux **simulation layer** (`DLPAGENT_*` env vars, see `agent/platform_other.go`)

This is the supported parity path for endpoint channel logic without a Windows runner. Windows-specific jobs (`agent-windows`) additionally compile `.exe` artifacts and MSI packaging.

**Equivalent local command** (matches CI):

```bash
(cd agent && test -z "$(gofmt -l .)" && go vet ./... && \
  GOOS=windows GOARCH=amd64 go vet ./... && GOOS=windows GOARCH=386 go vet ./... && go test ./...)
```

Use `GOTOOLCHAIN=go1.22.0+auto` if the VM Go version differs from `agent/go.mod`.