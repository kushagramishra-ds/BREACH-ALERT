"""Security headers for every API response (pure ASGI, no buffering).

- API answers are JSON: a CSP of `default-src 'none'` means that even if one were rendered by a browser nothing in it can
  load or run; `frame-ancestors 'none'` + nosniff + no-referrer + no-store keep it out of frames, caches and Referer.
- HSTS is sent in production (browsers ignore it over plain HTTP, so it is safe behind a TLS-terminating proxy). It is
  deliberately without `preload`: that is a one-way, domain-wide commitment the domain owner must choose.
- /docs and /redoc need scripts from a CDN; they are disabled in production, so the strict CSP only skips them elsewhere.
"""

from __future__ import annotations

HSTS = "max-age=31536000; includeSubDomains"
API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
COMMON = [
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
    (b"permissions-policy", b"geolocation=(), microphone=(), camera=(), payment=()"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
]


class SecurityHeadersMiddleware:
    def __init__(self, app, hsts: bool = False) -> None:
        self.app, self.hsts = app, hsts

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope.get("path", "")
        is_docs = path.startswith(("/docs", "/redoc", "/openapi.json"))

        async def wrapped(message):
            if message["type"] == "http.response.start":
                have = {k.lower() for k, _ in message["headers"]}
                extra = [(k, v) for k, v in COMMON if k not in have]
                if not is_docs:
                    extra.append((b"content-security-policy", API_CSP.encode()))
                if not is_docs and path.startswith("/api") and b"cache-control" not in have:
                    extra.append((b"cache-control", b"no-store"))
                if self.hsts:
                    extra.append((b"strict-transport-security", HSTS.encode()))
                message = {**message, "headers": [*message["headers"], *extra]}
            await send(message)
        await self.app(scope, receive, wrapped)
