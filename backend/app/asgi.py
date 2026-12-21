"""Dev/production ASGI entry:  python -m backend.app.asgi   (or: uvicorn backend.app.asgi:app --no-proxy-headers)

Loads .env before anything reads keys, then builds the app.

Always run with proxy headers OFF: uvicorn would otherwise overwrite the client address from a
client-supplied X-Forwarded-For (it trusts 127.0.0.1 by default), defeating per-IP rate limits.
The app's own `client_ip()` is the only place that trusts X-Forwarded-For, and only for the
number of proxy hops configured in BREACHALERT_TRUSTED_PROXY_HOPS.
"""

from backend.app.core.env import load_env

load_env()

from backend.app.main import create_app  # noqa: E402

app = create_app()


def main() -> None:
    import os

    import uvicorn

    # TLS is normally terminated by the reverse proxy; these two variables allow serving HTTPS directly (tests, small setups).
    uvicorn.run(app, host=os.environ.get("BREACHALERT_HOST", "127.0.0.1"), port=int(os.environ.get("BREACHALERT_PORT", "8000")),
                proxy_headers=False, server_header=False,
                ssl_certfile=os.environ.get("BREACHALERT_SSL_CERTFILE") or None, ssl_keyfile=os.environ.get("BREACHALERT_SSL_KEYFILE") or None)


if __name__ == "__main__":
    main()
