# End-to-end tests (Playwright)

Real stack: migrated SQLite DB -> FastAPI (`python -m backend.app.asgi`) -> Next.js production build. Mock email provider
(tokens are echoed to the dev UI only outside production). Nothing external is contacted.

```
cd frontend && npm ci && npx next build     # once, and after frontend changes
cd ../e2e && npm ci && npx playwright test   # uses installed Microsoft Edge; set E2E_CHANNEL=chrome for Chrome
E2E_REDIS_URL=redis://:PASSWORD@127.0.0.1:6379/15 npx playwright test   # throttling on real Redis instead of the DB backend
```
Ports 8000 and 3000 must be free (the Next rewrite target is fixed at build time). Each test uses its own client IP via
`X-Forwarded-For` (`TRUSTED_PROXY_HOPS=1` is E2E-only) so per-IP limits do not leak between tests.
