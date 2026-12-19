"""Dev/production ASGI entry:  uvicorn backend.app.asgi:app

Loads .env before anything reads keys, then builds the app.
"""

from backend.app.core.env import load_env

load_env()

from backend.app.main import create_app  # noqa: E402

app = create_app()
