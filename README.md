# NIGHTOWL — Free Web Security Scanner

Point it at a domain and get a **security grade (A–F)** in seconds. It finds the things a plain
header checker misses — **exposed subdomains, leaked API keys, known‑vulnerable library versions,
and spoofable email** — without sending anything intrusive at the target.

> 주소만 넣으면 공개 응답과 공개 OSINT(인증서 로그·DNS)를 분석해 **보안 등급(A–F)** 과
> 날카로운 발견을 무료로 알려줍니다.

**▶ Live (no install): https://nightowlscan.com**

Runs on a single [Cloudflare Worker](https://workers.cloudflare.com/). No account, no agent, no install.

---

## What makes it different

Most free scanners just grade your HTTP headers. This one also tells you what an attacker would
actually look at first:

| Check | What it surfaces |
|---|---|
| 🌐 **Subdomain exposure** | Enumerates subdomains from public **Certificate Transparency logs** (crt.sh) and flags the ones that look non‑public — `staging.`, `admin.`, `vpn.`, `jenkins.` … The stuff you forgot was on the internet. |
| ✉️ **Email spoofing** | Checks **SPF / DMARC** via DNS. No DMARC means anyone can send phishing mail *as your domain*. |
| 🔑 **Leaked secrets** | Scans the page source for `sk_live_…` (Stripe), AWS keys, GitHub/Slack tokens, private‑key blocks, Google/Mapbox keys. |
| 🩸 **Known CVEs** | Fingerprints your stack (WordPress, jQuery, Bootstrap, PHP, …) and matches exact versions against well‑known CVEs (e.g. jQuery < 3.5 → XSS). |
| 📂 **Information leaks** | Directory listings, exposed source maps (`.js.map`), hardcoded internal IPs, sensitive HTML comments. |
| 🛡️ **Config hygiene** | Security headers (HSTS, CSP, XFO…), cookie flags (`Secure`/`HttpOnly`/`SameSite`), CORS, mixed content. |

Then it rolls everything into a single letter grade you can screenshot.

---

## Safety invariant (do not break)

Toward the **target server**, this tool does nothing beyond a normal browser visit: plain `GET`
to the URL and two public paths (`/robots.txt`, `/.well-known/security.txt`), then it analyzes the
response it already received. It **never** performs injection, fuzzing, brute force,
path/parameter enumeration (no `/.git` or `/.env` probing), auth bypass, or any state‑changing
request.

The sharp findings come from (1) parsing the response the server already sent, and (2) **third‑party
public OSINT** — Certificate Transparency logs and public DNS — which **never touch the target
server**.

It refuses private/internal targets (loopback, RFC 1918, link‑local, CGNAT, `.local/.internal/.test`,
non‑standard ports) to prevent SSRF, and requires you to confirm you own or are authorized to test
the target. Active, intrusive testing is **not** part of this tool.

---

## Run locally

```bash
node test/scan.test.mjs          # config/flow unit tests (no network)
node test/sharp.test.mjs         # sharp-check unit tests (fingerprint, CVE, secrets, OSINT)
node test/live.mjs example.com   # scan a real site (includes crt.sh + DNS)
node test/dev-server.mjs         # serve the page + API at http://127.0.0.1:8787
```

Use it in CI with the bundled GitHub Action — grade your own site on every push:

```yaml
# .github/workflows/security.yml
on: [push]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: jiwoljung-yo/nightowl@main
        with:
          url: https://your-domain.example   # a domain you own
          # min_grade: C                       # fail the build below this grade (optional)
```

## Deploy your own

Deploy the single Worker in `src/worker.js` to your own Cloudflare account (dashboard editor or
`wrangler deploy`). The waitlist endpoint (`/api/lead`) is optional — bind a KV namespace named
`LEADS` to persist emails, or leave it unbound and it just logs.

## License

MIT — see [LICENSE](./LICENSE).

---

## Keep watching it

A one-off grade only tells you about today. **[scan.nightowlscan.com/app](https://scan.nightowlscan.com/app)**
is a free hosted console (sign in with Google, no install) where you can save a few domains and
re-check them on demand — free checks are tied to your account, not your browser. Upgrading adds
**daily automatic re-checks** with an alert only when your grade drops or a new issue shows up
(Slack / Discord / Teams / ntfy) — the same passive checks above, just running on a schedule
instead of only when you remember to.

Passive checks and OSINT tell you how a site is *exposed and configured*. Finding what actually gets
**exploited** — auth/authorization bypass, injection, vulnerable business logic, and whether a leaked
key or vulnerable version is *really* reachable — needs active testing on a domain you own. That's
what the hosted **AI deep scan** at **https://nightowlscan.com** does, gated by domain‑ownership
proof + payment.
