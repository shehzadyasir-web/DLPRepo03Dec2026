#!/usr/bin/env python3
"""Run the DLP console with the development server.

Local:      python3 run.py                       (binds 127.0.0.1)
Container:  the image runs gunicorn 'dlp.wsgi:app' instead (see Dockerfile).
"""
import os

from dlp.app import create_app

if __name__ == "__main__":
    os.environ.setdefault("DLP_DEV_MODE", "1")
    os.environ.setdefault("DLP_ALLOW_STATIC_HUMAN_TOKENS", "0")
    app = create_app()
    host = os.environ.get("DLP_HOST", "127.0.0.1")
    port = int(os.environ.get("DLP_PORT", "8080"))
    print(f"DLP console on http://{host}:{port}  (database: {app.config['DB'].dialect}/{app.config['DB'].driver};"
          f" env: {app.config['SETTINGS'].env}; enforcement SIMULATED)")
    app.run(host=host, port=port, debug=False, threaded=True)
