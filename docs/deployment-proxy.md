# Production reverse proxy and client IP trust

BreachAlert's rate limits and audit trail are keyed by client IP. That is only as trustworthy as the way the IP is determined.

## Rules
1. **One trusted hop.** The API trusts `X-Forwarded-For` only through `BREACHALERT_TRUSTED_PROXY_HOPS` (default `0`). With `1` it uses the **last** entry, the one the proxy wrote. Entries before it are client-controlled and ignored.
2. **The proxy must overwrite, not append,** the client's header (`$remote_addr`, not `$proxy_add_x_forwarded_for`). If the edge sits behind a CDN or load balancer, restore the real client address in nginx first (`real_ip`, below) so `$remote_addr` is correct; the API still trusts exactly one hop.
3. **The API must be reachable only through the proxy** (bind to loopback or a private network; firewall everything else). With hops=1, anyone who can reach the API directly can choose their own address.
4. **Run the API through the supported entry point,** `python -m backend.app.asgi` (or `uvicorn backend.app.asgi:app --no-proxy-headers`). Uvicorn's default trusts 127.0.0.1 and lets a client-supplied `X-Forwarded-For` replace the peer address before our code runs. This was exploited in testing (rotating the header avoided every per-IP limit) and is covered by `backend/tests/test_proxy_headers.py`, which starts a real uvicorn process.
5. Route `/api/` straight to the API, not through the Next.js rewrite: the Next rewrite forwards a client-supplied `X-Forwarded-For` unchanged and adds nothing of its own. (Behind nginx that is still safe because nginx overwrites the header first, but it adds a hop that gives no benefit.)

## nginx (verified with nginx 1.27 in Docker against the real API; the TLS block is not, see M11)
```nginx
# Only if nginx itself is behind a CDN/LB: take the real client address from it (list ONLY its ranges).
# set_real_ip_from 203.0.113.0/24;
# real_ip_header   X-Forwarded-For;
# real_ip_recursive on;

# Emailed links carry single-use tokens in the query string. NEVER log $request, $request_uri or $args.
log_format safe '$remote_addr [$time_local] "$request_method $uri" $status $body_bytes_sent';
access_log /var/log/nginx/access.log safe;

upstream breachalert_api { server 127.0.0.1:8000; keepalive 16; }
upstream breachalert_web { server 127.0.0.1:3000; }

server {
  listen 443 ssl;                 # certificates, HSTS and CSP: Milestone 11
  server_name breachalert.example;

  location /api/ {
    proxy_pass http://breachalert_api;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;   # OVERWRITE
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Forwarded "";
    proxy_set_header X-Real-IP "";
  }
  location / {
    proxy_pass http://breachalert_web;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
  }
}
```
API environment: `BREACHALERT_TRUSTED_PROXY_HOPS=1`, `BREACHALERT_ENV=production`, `BREACHALERT_THROTTLE_BACKEND=redis`.

## What was verified (2026-12-21)
- Query-string protection: a real nginx 1.27 container with the `safe` log format received `/verify-email?token=...` and a 502 path with the same query; the token appeared **0 times** in access and error output (`docker logs`). With nginx's default `combined` format it would be logged in full. The same rule applies to any CDN/LB access logs in front of the app.
- Real nginx container in front of the real API, hops=1: eight wrong logins with rotating `X-Forwarded-For`, `X-Real-IP` and `Forwarded` headers locked at the 6th (`401 x5, 429`); a different client address was not locked.
- API reached directly with hops=1: a client header is trusted (expected, rule 3).
- Real uvicorn processes, hops=0: six address headers (XFF, X-Real-IP, Forwarded, X-Client-IP, True-Client-IP, CF-Connecting-IP) rotated per request cannot avoid the lock; malformed headers never break login; uvicorn's default launch is spoofable (control test).
- Not verified: other proxies (ALB, Cloudflare, Traefik); check how each builds `X-Forwarded-For` before setting hops.
