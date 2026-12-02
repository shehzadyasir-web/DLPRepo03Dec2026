# React console (Phase 3)

Source lives in `console/` (Vite + React 18 + TypeScript). Build output is written to `dlp/web/dist/`. When `dlp/web/dist/index.html` exists, Flask serves the React shell and client-side routes (`/`, `/incidents`, `/compliance`). Otherwise the legacy vanilla `dlp/web/index.html` console is used.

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
- Responsive sidebar layout (`Shell.css`)
- Overview, Incidents, and Compliance pages with PDPA / RMiT / PCI evidence

Further pages (Policy, Agents, MFA admin) remain on the legacy console until migrated in follow-up slices.