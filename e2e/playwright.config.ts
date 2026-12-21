import { defineConfig } from "@playwright/test";
import path from "node:path";
import { tmpdir } from "node:os";

// Runs the REAL stack: migrated SQLite DB -> FastAPI (python -m backend.app.asgi) -> Next.js production build.
// Mail is the mock provider (tokens are echoed to the dev UI, outside production). Throttling uses the database
// backend unless E2E_REDIS_URL is set. TRUSTED_PROXY_HOPS=1 lets each test present its own client IP via
// X-Forwarded-For so per-IP limits don't leak between tests; this is E2E-only (never set it where clients reach the API directly).
export const DB = process.env.E2E_DB ?? path.join(tmpdir(), "breachalert-e2e.db");
const redis = process.env.E2E_REDIS_URL;

export default defineConfig({
  testDir: "./tests",
  timeout: 60_000,
  expect: { timeout: 10_000 },
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  use: { baseURL: "http://127.0.0.1:3000", channel: process.env.E2E_CHANNEL ?? "msedge", trace: "retain-on-failure" },
  webServer: [
    {
      command: "python support/start_api.py",
      url: "http://127.0.0.1:8000/health",
      reuseExistingServer: false,
      timeout: 120_000,
      env: {
        E2E_DB: DB,
        BREACHALERT_ENV: "development",
        BREACHALERT_EMAIL_PROVIDER: "mock",
        BREACHALERT_SMS_PROVIDER: "mock",
        BREACHALERT_PWNED_PASSWORDS_ENABLED: "false",
        BREACHALERT_FRONTEND_URL: "http://127.0.0.1:3000",
        BREACHALERT_TRUSTED_PROXY_HOPS: "1",
        BREACHALERT_THROTTLE_BACKEND: redis ? "redis" : "database",
        BREACHALERT_REDIS_URL: redis ?? "",
      },
    },
    {
      command: "npm --prefix ../frontend run start -- -p 3000",
      url: "http://127.0.0.1:3000/login",
      reuseExistingServer: false,
      timeout: 120_000,
      env: { API_URL: "http://127.0.0.1:8000" },
    },
  ],
});
