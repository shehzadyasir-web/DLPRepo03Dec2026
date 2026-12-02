"""WSGI entry point for production servers:  gunicorn 'dlp.wsgi:app'  (configuration from environment)."""
from .app import create_app

app = create_app()
