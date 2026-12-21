import { vi } from "vitest";

export type Call = { url: string; method: string; headers: Record<string, string>; body: unknown };

/** Replace fetch with a scripted fake. Responses are consumed in order; every call is recorded. */
export function mockFetch(...responses: { status: number; body?: unknown }[]) {
  const calls: Call[] = [];
  const fn = vi.fn(async (url: string, init: RequestInit = {}) => {
    calls.push({ url, method: init.method ?? "GET", headers: (init.headers ?? {}) as Record<string, string>,
      body: init.body ? JSON.parse(init.body as string) : undefined });
    const r = responses.shift() ?? { status: 500 };
    return { ok: r.status < 400, status: r.status, json: async () => r.body ?? null } as Response;
  });
  vi.stubGlobal("fetch", fn);
  return calls;
}

export const problem = (status: number, detail: string, error_type: string) => ({ status, body: { detail, error_type } });
