"""Entry point for Vercel, which looks for a Flask `app` in app.py."""
from examapp import create_app

app = create_app()
