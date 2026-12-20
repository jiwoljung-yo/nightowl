# NIGHTOWL — Free Web Security Posture Check

A tiny, **passive** web security scanner that runs on [Cloudflare Workers](https://workers.cloudflare.com/).
Enter a URL and it analyzes the site's **public HTTP response** — security headers, cookie flags,
transport security, and well-known endpoints — then returns a plain-language report.

> 주소만 넣으면 공개 응답을 분석해 기본 보안 설정 상태를 알려주는 무료 수동 스캐너입니다.

**Live:** https://nightowlscan.com

## Safety invariant (do not break)

This scanner performs **passive checks only** — it sends plain `GET` requests at the level of a
normal browser visit, to the target URL and two public paths (`/robots.txt`,
`/.well-known/security.txt`), and analyzes the responses. It never performs injection, fuzzing,
brute force, path/parameter enumeration, auth bypass, or any state-changing request.

It also refuses private/internal targets (loopback, RFC 1918, link-local, CGNAT,
`.local/.internal/.test`, non-standard ports) to prevent SSRF and internal-network scanning,
and requires the user to confirm they own or are authorized to test the target.

Active, intrusive testing is **not** part of this tool.

## What it checks

- **Security headers** — HSTS, Content-Security-Policy, X-Frame-Options / `frame-ancestors`,
  X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- **Information disclosure** — `Server` / `X-Powered-By` version leakage
- **Cookies** — `Secure`, `HttpOnly`, `SameSite` flags
- **Transport** — HTTPS in use
- **Well-known** — `robots.txt`, `/.well-known/security.txt` (RFC 9116)

## Run locally

```bash
node test/scan.test.mjs          # unit tests (no network)
node test/live.mjs example.com   # scan a real site
node test/dev-server.mjs         # serve the page + API at http://127.0.0.1:8787
```

## Deploy

Deploy the single Worker in `src/worker.js` to your own Cloudflare account
(via the dashboard editor or `wrangler deploy`). The waitlist endpoint (`/api/lead`) is
optional — bind a KV namespace named `LEADS` in `wrangler.toml` to persist emails, or leave it
unbound and it simply logs.

## License

MIT — see [LICENSE](./LICENSE).

---

Passive checks only tell you how a site is *configured*. Finding what actually gets exploited —
auth/authorization bypass, injection, vulnerable logic — needs active testing on a domain you own.
That's what the hosted deep scan at **https://nightowlscan.com** is for.
