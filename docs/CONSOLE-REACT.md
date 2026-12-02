# React console (Phase 3–4)

Source lives in `console/` (Vite + React 18 + TypeScript). Build output is written to `dlp/web/dist/`. When `dlp/web/dist/index.html` exists, Flask serves the React shell and client-side routes. Otherwise the legacy vanilla `dlp/web/index.html` console is used.

## Pages

| Route | Permission | Notes |
|-------|------------|--------|
| `/` | `incident.read` | Overview |
| `/incidents` | `incident.read` | Queue table |
| `/reports` | `report.read` | Summary + CSV export |
| `/policy` | `policy.read` | Active policy, versions, sample tester (draft) |
| `/agents` | `agent.manage` | Fleet table |
| `/compliance` | `compliance.read` | PDPA / RMiT / PCI |
| `/audit` | `audit.read` | Filterable audit log |
| `/users` | `user.manage` | Console users |

Some advanced actions (agent releases, policy approval, step-up) still call the same Flask JSON API; Go only serves an incremental **read** slice behind `DLP_GO_API_URL` when set.

## Develop

```bash
cd console && npm install && npm run dev
```

Proxy forwards `/api` to `http://127.0.0.1:8080` (run `python3 run.py` separately).

## Production build

```bash
cd console && npm ci && npm run build
```

## Design

- CSS variable design system in `src/theme.css` (light / dark via `localStorage`)
- Responsive sidebar layout (`Shell.css`), permission-filtered nav
- Accessible tables and filters on all primary ops pages

Legacy console remains available by removing or renaming `dlp/web/dist/` until parity is verified in your environment.