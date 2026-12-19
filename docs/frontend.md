# Frontend (Milestone 9)

Next.js (App Router) + TypeScript + Tailwind + shadcn/ui + Recharts, in `frontend/`. The browser only talks to the Next origin; `/api/*` is proxied to FastAPI (`API_URL`, default `http://127.0.0.1:8000`), so the session cookie is same-origin and no CORS is involved.

## Run locally
```powershell
python -m backend.app.dev_tools setup        # adds keys + SQLite URL to .env (never overwrites)
python -m backend.app.dev_tools seed         # demo user (simulated data): demo@example.test / demo-password-123
docker compose up -d redis                   # needed for scans/queue
python -m backend.app.asgi                   # API on :8000 (proxy headers off on purpose, see docs/security.md)
python -m backend.app.jobs.runner            # worker: scans, alerts, notification delivery
cd frontend; npm install; npm run dev        # http://localhost:3000   (production: npm run build; npm start)
```

## Pages
| Route | Purpose |
|---|---|
| `/login`, `/register` | session auth (HttpOnly cookie + CSRF double-submit header) |
| `/` | dashboard: counts, exposures-over-time and data-type charts, recent exposures with advice |
| `/watches` | add / verify / scan / delete watched addresses, plan usage |
| `/exposures` | all exposures; expand for what-to-do steps |
| `/verify?watch=&token=` | address verification link target |
| `/settings` | HIBP opt-in (disclosure + explicit acknowledgement, reversible), plan (dev), delete account |

## Behaviour worth knowing
- **Simulated vs real:** every exposure carries `simulated`; the UI shows a "Simulated data" badge/banner and never the HIBP attribution on simulated items. Real items show the Have I Been Pwned attribution (CC BY 4.0) next to the data and in the page footer.
- **HIBP consent:** opt-in needs the acknowledgement checkbox; with `PROVIDER_MODE=hibp`, scanning is refused until opted in; withdrawing stops future lookups.
- **Sign-in/out use a full page load** (`hardNavigate`): Next keeps visited routes mounted, so client routing would keep stale per-user state in memory. Found by browser testing.
- **Dev verification:** with mock email and non-production, the Verify button shows a "Confirm this address" link instead of sending mail.
- Not built: phone number entry for SMS, billing (M10), notification history page, password reset.

## Verification done
`npm run lint` and `npm run build` clean; browser run (Edge via Playwright-core, installed outside the repo, not a project dependency) against live API + worker + real Redis: 16 checks incl. redirect-to-login, login errors, dashboard charts, simulated banner, attribution link, add/verify/scan/delete, exposure details, consent flow, mobile overflow, sign-out. Screenshots reviewed at desktop and 390 px width. Not done: automated browser tests in the repo, accessibility audit with a screen reader, non-Chromium browsers.
