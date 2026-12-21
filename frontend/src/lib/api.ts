export type Plan = "free" | "family";

export interface User { id: string; email: string; plan: Plan; created_at: string }
export interface Account extends User {
  plan_entitlements: { max_watches: number; auto_scan: boolean; sms_enabled: boolean };
  watch_count: number;
  phone_masked: string | null; phone_verified: boolean;
}
export interface BillingInfo {
  provider: "mock" | "stripe"; sandbox: boolean; plan: Plan; price_label: string;
  subscription: { status: string; cancel_at_period_end: boolean; current_period_end: string | null } | null;
}
export interface Watch {
  id: string; email: string; verified: boolean; verified_at: string | null; created_at: string;
  last_scan_at: string | null; scan_status: "never" | "queued" | "running" | "completed" | "failed";
}
export interface Exposure {
  id: string; watch_id: string; watch_email: string; breach_name: string; breach_date: string | null;
  added_date: string | null; data_classes: string[]; first_seen_at: string; last_scan_at: string;
  recommendations: string[]; provider: string; provider_url: string | null; simulated: boolean;
}
export interface Notice { id: string; watch_id: string; breach_name: string; channel: string; status: string; created_at: string }
export interface Summary {
  watches: number; verified_watches: number; exposures: number; pending_notifications: number;
  failed_notifications: number; last_scan_at: string | null; provider_mode: string; simulated: boolean;
  exposures_by_month: { month: string; count: number }[]; data_classes: { data_class: string; count: number }[];
}
export interface Consent {
  hibp_email_sharing: boolean; consented_at: string | null; provider_mode: string; disclosure: string;
  attribution: { text: string; url: string };
}

export class ApiError extends Error {
  status: number; kind: string; fields: { field: string; message: string }[];
  constructor(status: number, body: { detail?: string; error_type?: string; errors?: { field: string; message: string }[] } | null) {
    super(body?.detail ?? `Request failed (${status})`);
    this.status = status;
    this.kind = body?.error_type ?? "error";
    this.fields = body?.errors ?? [];
  }
}

function csrfToken(): string {
  const m = document.cookie.match(/(?:^|; )ba_csrf=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : "";
}

export async function api<T = void>(path: string, opts: { method?: string; body?: unknown } = {}): Promise<T> {
  const headers: Record<string, string> = { "X-CSRF-Token": csrfToken() };
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(`/api/v1${path}`, {
    method: opts.method ?? "GET", headers, credentials: "same-origin",
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => null);
  if (!res.ok) throw new ApiError(res.status, data);
  return data as T;
}

export const errorText = (e: unknown) => (e instanceof ApiError ? e.message : "Something went wrong. Please try again.");

/** Full page navigation (not client routing) on sign-in/out: drops all client state, including
 *  any data cached in memory for a previous user. */
export function hardNavigate(path: string) {
  window.location.href = path;
}
