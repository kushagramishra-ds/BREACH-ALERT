import type { NextConfig } from "next";

// The browser only talks to this origin; /api/* is proxied to the FastAPI backend, so the
// session cookie is same-origin and no CORS is needed.
const API_URL = process.env.API_URL ?? "http://127.0.0.1:8000";

const nextConfig: NextConfig = {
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
