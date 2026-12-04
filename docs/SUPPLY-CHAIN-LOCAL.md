# Local supply-chain checks (CI-equivalent)

When GitHub Actions billing blocks cloud CI, run:

```bash
./scripts/supply-chain-local.sh
```

**pip-audit:** uses `pip-audit --disable-pip --no-deps -r requirements-lock.txt` so it does not require `python3-venv` or an ephemeral virtualenv. Install runtime packages in the environment first (`pip install -r requirements-lock.txt`) if audits need import paths.

**govulncheck:** uses `GOTOOLCHAIN=go1.27.0` for `agent/` and `services/dlpd/`, matching `agent/go.mod`. Reports against the Go standard library (e.g. `net/http` advisory entries on older bootstrap toolchains) are filtered by `govulncheck` to code you actually call; document and triage any finding that references project code under `agent/` or `services/dlpd/`.

**Last local run (hardening tip):** `pip-audit --disable-pip --no-deps` reported no known vulnerabilities. `govulncheck` on Go 1.27 reported **stdlib `net/http` / `http2` advisory paths** reachable only through generic runtime calls (e.g. TLS/device enrollment HTTP clients). No fixes in `agent/` or `services/dlpd/` application code were required for those lines; upgrade the Go toolchain when security releases ship. Re-run after dependency bumps.