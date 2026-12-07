#!/usr/bin/env python3
"""Local audit-log collector for PCI 10.3.3 demos. POST JSON to /ingest."""
from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args) -> None:
        return

    def do_POST(self) -> None:  # noqa: N802
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n) if n else b""
        try:
            rec = json.loads(body.decode() or "{}")
        except json.JSONDecodeError:
            rec = {"raw": body.decode(errors="replace")}
        print(json.dumps(rec, default=str))
        self.send_response(204)
        self.end_headers()


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    args = p.parse_args()
    srv = HTTPServer((args.host, args.port), Handler)
    print(f"audit collector on http://{args.host}:{args.port}/ingest (any path)")
    srv.serve_forever()


if __name__ == "__main__":
    main()