# BreachAlert API Contract (Initial Outline)

**Version:** 0.1-draft  
**Date:** 2026-12-15  
**Status:** Milestone 1 Baseline — Subject to refinement in Milestone 3  
**Base URL:** `/api/v1`  
**Auth:** Cookie-based session (HttpOnly, Secure, SameSite=Lax)  
**Content-Type:** `application/json`  
**Error Format:** RFC 7807 Problem Details

---

## 1. Conventions

- All endpoints require authentication unless marked **Public**
- Resource IDs are opaque strings (UUIDv7 or similar)
- Timestamps: ISO 8601 UTC (`2026-12-15T09:30:00Z`)
- Pagination: `?limit=20&cursor=<opaque>` for lists
- Plan enforcement: Server-side on every mutating endpoint
- Idempotency: `Idempotency-Key` header for mutation endpoints (optional but recommended)

---

## 2. Error Responses

```json
{
  "type": "https://api.breachalert.dev/errors/validation-error",
  "title": "Validation Error",
  "status": 422,
  "detail": "Request body failed validation",
  "instance": "/api/v1/watches",
  "errors": [
    { "field": "email", "code": "invalid_format", "message": "Invalid email address" }
  ]
}
```

Common error types:
- `authentication-required` (401)
- `authorization-failed` (403) — cross-user access
- `not-found` (404)
- `rate-limited` (429) — with `Retry-After` header
- `plan-limit-exceeded` (403) — Free tier watch limit
- `verification-required` (409) — action needs verified email
- `conflict` (409) — duplicate watch, duplicate verification

---

## 3. Authentication

| Method | Path | Access | Description |
|--------|------|--------|-------------|
| `POST` | `/auth/register` | Public | Register new account |
| `POST` | `/auth/login` | Public | Login, sets session cookie |
| `POST` | `/auth/logout` | Auth | Clear session cookie |
| `GET` | `/auth/me` | Auth | Current user profile + plan |

### 3.1 Register
**Request:**
```json
{ "email": "user@example.com", "password": "secure-password-123" }
```
**Response (201):**
```json
{ "user": { "id": "usr_abc", "email": "user@example.com", "plan": "free", "created_at": "..." } }
```

### 3.2 Login
**Request:**
```json
{ "email": "user@example.com", "password": "secure-password-123" }
```
**Response (200):** Sets `session` cookie; returns user profile.

### 3.3 Me
**Response (200):**
```json
{ "id": "usr_abc", "email": "user@example.com", "plan": "family", "created_at": "..." }
```

---

## 4. Watches

| Method | Path | Access | Description |
|--------|------|--------|-------------|
| `GET` | `/watches` | Auth | List user's watches |
| `POST` | `/watches` | Auth | Add watch (sends verification email) |
| `GET` | `/watches/{watch_id}` | Auth | Get watch details |
| `DELETE` | `/watches/{watch_id}` | Auth | Delete watch + cascade |
| `POST` | `/watches/{watch_id}/verify` | Public* | Verify email via token (query param) |
| `GET` | `/watches/{watch_id}/verification-status` | Auth | Check verification state |
| `POST` | `/watches/{watch_id}/resend-verification` | Auth | Resend verification email (throttled) |
| `POST` | `/watches/{watch_id}/scan` | Auth | Trigger ad-hoc scan (verified only) |

*Public but requires valid token; no session needed.

### 4.1 List Watches
**Response (200):**
```json
{
  "items": [
    {
      "id": "wat_123",
      "email": "alex@example.test",  // masked in list: "al***@example.test"
      "verified": true,
      "verified_at": "2026-12-10T14:00:00Z",
      "created_at": "2026-12-10T13:55:00Z",
      "last_scan_at": "2026-12-14T02:00:00Z",
      "scan_status": "completed"
    }
  ],
  "next_cursor": null
}
```

### 4.2 Create Watch
**Request:**
```json
{ "email": "new@example.com" }
```
**Response (201):**
```json
{
  "id": "wat_456",
  "email": "new@example.com",
  "verified": false,
  "verified_at": null,
  "created_at": "2026-12-15T09:30:00Z",
  "verification_sent_at": "2026-12-15T09:30:00Z"
}
```
**Errors:** `plan-limit-exceeded` (Free: 1 watch), `conflict` (duplicate email)

### 4.3 Verify Email
**Request:** `GET /watches/{watch_id}/verify?token=abc123`
**Response (200):**
```json
{ "verified": true, "verified_at": "2026-12-15T09:35:00Z", "scan_triggered": true }
```
**Errors:** `not-found`, `verification-expired`, `verification-used`, `invalid-token`

### 4.4 Trigger Ad-Hoc Scan
**Response (202):**
```json
{ "scan_id": "scn_789", "status": "queued", "queued_at": "2026-12-15T09:40:00Z" }
```
**Errors:** `verification-required`, `plan-limit-exceeded` (Free: manual only, but ad-hoc allowed)

---

## 5. Scans

| Method | Path | Access | Description |
|--------|------|--------|-------------|
| `GET` | `/watches/{watch_id}/scans` | Auth | List scan history |
| `GET` | `/scans/{scan_id}` | Auth | Get scan details |

### 5.1 Scan History
**Response (200):**
```json
{
  "items": [
    {
      "id": "scn_789",
      "watch_id": "wat_123",
      "requested_at": "2026-12-15T09:40:00Z",
      "completed_at": "2026-12-15T09:40:05Z",
      "status": "completed",  // queued, running, completed, failed
      "provider": "hibp",
      "attempts": 1,
      "new_exposures": 1,
      "error": null
    }
  ]
}
```

---

## 6. Exposures (Breach Timeline)

| Method | Path | Access | Description |
|--------|------|--------|-------------|
| `GET` | `/exposures` | Auth | List all exposures for user's watches |
| `GET` | `/watches/{watch_id}/exposures` | Auth | Exposures for specific watch |
| `GET` | `/exposures/{exposure_id}` | Auth | Exposure detail |

### 6.1 List Exposures
**Response (200):**
```json
{
  "items": [
    {
      "id": "exp_abc",
      "watch_id": "wat_123",
      "watch_email": "alex@example.test",
      "breach_name": "FictionalNotes",
      "breach_date": "2026-02-01",
      "added_date": "2026-03-01",
      "data_classes": ["Email addresses", "Passwords"],
      "first_seen_at": "2026-12-10T14:05:00Z",
      "last_scan_at": "2026-12-14T02:00:00Z",
      "recommendations": [
        "Use a password manager; change reused passwords; enable 2FA"
      ],
      "provider": "hibp",
      "provider_url": "https://haveibeenpwned.com/PwnedWebsites#FictionalNotes"
    }
  ]
}
```

---

## 7. Notifications

| Method | Path | Access | Description |
|--------|------|--------|-------------|
| `GET` | `/notifications` | Auth | List notification history |
| `GET` | `/notifications/{notification_id}` | Auth | Notification detail |

### 7.1 List Notifications
**Response (200):**
```json
{
  "items": [
    {
      "id": "not_xyz",
      "watch_id": "wat_123",
      "breach_name": "FictionalNotes",
      "channel": "email",
      "status": "delivered",  // pending, delivered, failed
      "created_at": "2026-12-10T14:05:00Z",
      "delivered_at": "2026-12-10T14:05:02Z",
      "attempts": 1
    }
  ]
}
```

---

## 8. Account & Plan

| Method | Path | Access | Description |
|--------|------|--------|-------------|
| `GET` | `/account` | Auth | Account details + plan |
| `DELETE` | `/account` | Auth | Delete account + all data |
| `GET` | `/plan` | Auth | Current plan + entitlements |
| `POST` | `/plan/switch` | Auth* | Switch plan (local dev only) |

*Local dev only; production uses Stripe webhook.

### 8.1 Account Details
**Response (200):**
```json
{
  "id": "usr_abc",
  "email": "user@example.com",
  "plan": "family",
  "plan_entitlements": {
    "max_watches": 5,
    "auto_scan": true,
    "sms_enabled": true
  },
  "watch_count": 3,
  "created_at": "2026-11-01T10:00:00Z"
}
```

### 8.2 Delete Account
**Request:** `{ "confirm": true, "password": "current-password" }`
**Response (200):** `{ "deleted": true }`
**Cascade:** Watches, exposures, scans, notifications, verification tokens, cache keys.

---

## 9. Health & Readiness (No Auth)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/health` | Liveness probe (always 200 if process alive) |
| `GET` | `/ready` | Readiness probe (checks DB, Redis connectivity) |

---

## 10. Schemas (Pydantic Models - Outline)

```python
# schemas/auth.py
class RegisterRequest(BaseModel):
    email: EmailStr
    password: constr(min_length=12)

class LoginRequest(BaseModel):
    email: EmailStr
    password: str

class UserResponse(BaseModel):
    id: str
    email: EmailStr
    plan: Literal["free", "family"]
    created_at: datetime

# schemas/watches.py
class WatchCreate(BaseModel):
    email: EmailStr

class WatchResponse(BaseModel):
    id: str
    email: EmailStr  # masked in list, full in detail
    verified: bool
    verified_at: Optional[datetime]
    created_at: datetime
    last_scan_at: Optional[datetime]
    scan_status: Literal["never", "queued", "running", "completed", "failed"]

class VerifyRequest(BaseModel):
    token: str

# schemas/exposures.py
class BreachDataClasses(BaseModel):
    classes: List[str]

class ExposureResponse(BaseModel):
    id: str
    watch_id: str
    watch_email: EmailStr
    breach_name: str
    breach_date: date
    added_date: date
    data_classes: List[str]
    first_seen_at: datetime
    last_scan_at: datetime
    recommendations: List[str]
    provider: str
    provider_url: HttpUrl

# schemas/notifications.py
class NotificationResponse(BaseModel):
    id: str
    watch_id: str
    breach_name: str
    channel: Literal["email", "sms"]
    status: Literal["pending", "delivered", "failed"]
    created_at: datetime
    delivered_at: Optional[datetime]
    attempts: int

# schemas/plan.py
class PlanEntitlements(BaseModel):
    max_watches: int
    auto_scan: bool
    sms_enabled: bool

class AccountResponse(BaseModel):
    id: str
    email: EmailStr
    plan: Literal["free", "family"]
    plan_entitlements: PlanEntitlements
    watch_count: int
    created_at: datetime
```

---

## 11. Rate Limiting Headers

- `X-RateLimit-Limit`: Requests per window
- `X-RateLimit-Remaining`: Remaining in window
- `X-RateLimit-Reset`: Unix timestamp of window reset
- `Retry-After`: Seconds (on 429)

---

## 12. Versioning

- URL path versioning: `/api/v1/`
- Breaking changes → `/api/v2/`
- Additive changes (new fields, new endpoints) within v1

---

*End of API Contract Outline — to be finalized in Milestone 3*