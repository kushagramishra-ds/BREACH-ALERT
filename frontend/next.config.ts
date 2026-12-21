import type { NextConfig } from "next";

// The browser only talks to this origin; /api/* is proxied to the FastAPI backend, so the
// session cookie is same-origin and no CORS is needed.
const API_URL = process.env.API_URL ?? "http://127.0.0.1:8000";

const isProd = process.env.NODE_ENV === "production";

// Static CSP (keeps pages statically renderable). Next injects inline bootstrap/flight-data scripts, so
// script-src needs 'unsafe-inline' unless nonces + dynamic rendering are adopted (documented trade-off in
// docs/security.md). Everything else is locked down; React dev tooling needs 'unsafe-eval' in development only.
const csp = [
  "default-src 'self'",
  `script-src 'self' 'unsafe-inline'${isProd ? "" : " 'unsafe-eval'"}`,
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  `connect-src 'self'${isProd ? "" : " ws: wss:"}`,
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  ...(isProd ? ["upgrade-insecure-requests"] : []),
].join("; ");

const baseHeaders = [
  { key: "Content-Security-Policy", value: csp },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=(), payment=()" },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
  // HSTS is only meaningful over HTTPS; browsers ignore it on http, but only send it for production builds.
  ...(isProd && process.env.HSTS !== "false"
    ? [{ key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" }]
    : []),
];

const nextConfig: NextConfig = {
  poweredByHeader: false,
  ...(process.env.NEXT_OUTPUT === "standalone" ? { output: "standalone" as const } : {}),
  cacheComponents: true,
  partialPrefetching: true,
  turbopack: {
    rules: {
      "*.css": { loaders: ["@tailwindcss/turbopack"], as: "*.css" },
    },
  },
  // Emailed links carry single-use tokens in the query string: keep them out of Referer headers and caches.
  async headers() {
    const tokenPage = [
      { key: "Referrer-Policy", value: "no-referrer" },
      { key: "Cache-Control", value: "no-store" },
    ];
    return [
      { source: "/:path*", headers: baseHeaders },
      { source: "/reset-password", headers: tokenPage },
      { source: "/verify-email", headers: tokenPage },
      { source: "/verify", headers: tokenPage },
    ];
  },
  async rewrites() {
    return [{ source: "/api/:path*", destination: `${API_URL}/api/:path*` }];
  },
};

export default nextConfig;
