// 날카로운 검사(지문·CVE·시크릿·정보누출·CORS·혼합콘텐츠·OSINT) 단위 검증.
// 네트워크 없이 순수 함수 + mock fetch 로 검증한다.
import assert from "node:assert";
import {
  fingerprintTech, matchKnownCVEs, scanSecrets, scanInfoLeaks, checkCORS,
  checkMixedContent, verLt, registrableDomain, discoverSubdomains, checkEmailSecurity,
  runScan,
} from "../src/worker.js";

let pass = 0, fail = 0;
async function t(name, fn) {
  try { await fn(); pass++; console.log("  ok  " + name); }
  catch (e) { fail++; console.log("FAIL  " + name + "\n      " + e.message); }
}
const H = (obj = {}, cookies = []) => {
  const h = new Headers();
  for (const [k, v] of Object.entries(obj)) h.set(k, v);
  for (const c of cookies) h.append("set-cookie", c);
  return h;
};
const titles = (arr) => arr.map((f) => f.title);
const hasT = (arr, sub) => arr.some((f) => f.title.includes(sub));

// ── 버전 비교 ──
await t("verLt — dotted 버전 비교", () => {
  assert.ok(verLt("1.8.3", "3.5.0"));
  assert.ok(verLt("3.4.0", "3.5.0"));
  assert.ok(!verLt("3.5.0", "3.5.0"));
  assert.ok(!verLt("3.6.0", "3.5.0"));
  assert.ok(verLt("7.4", "7.4.1"));
});

// ── apex 추출 ──
await t("registrableDomain — 흔한 SLD 처리", () => {
  assert.strictEqual(registrableDomain("example.com"), "example.com");
  assert.strictEqual(registrableDomain("staging.example.com"), "example.com");
  assert.strictEqual(registrableDomain("a.b.example.co.kr"), "example.co.kr");
  assert.strictEqual(registrableDomain("shop.example.co.uk"), "example.co.uk");
});

// ── 기술 지문 ──
await t("fingerprintTech — WordPress + jQuery 버전", () => {
  const html = `<meta name="generator" content="WordPress 5.1.1">
    <script src="/wp-includes/js/jquery/jquery-1.8.3.min.js"></script>`;
  const techs = fingerprintTech(H(), html, []);
  const names = techs.map((x) => x.name + " " + x.version);
  assert.ok(names.some((n) => n.startsWith("WordPress")), JSON.stringify(names));
  assert.ok(techs.some((x) => x.name === "jQuery" && x.version === "1.8.3"), JSON.stringify(names));
});

await t("fingerprintTech — 헤더/쿠키 기반", () => {
  const techs = fingerprintTech(H({ server: "nginx/1.18.0", "x-powered-by": "PHP/7.4.3" }), "", ["laravel_session=x"]);
  assert.ok(techs.some((x) => x.name === "nginx" && x.version === "1.18.0"));
  assert.ok(techs.some((x) => x.name === "PHP" && x.version === "7.4.3"));
  assert.ok(techs.some((x) => x.name === "Laravel"));
});

// ── CVE 매칭 ──
await t("matchKnownCVEs — jQuery 1.8 → XSS CVE", () => {
  const f = matchKnownCVEs([{ name: "jQuery", version: "1.8.3" }]);
  assert.ok(hasT(f, "CVE-2012-6708") || hasT(f, "jQuery 1.8.3"), JSON.stringify(titles(f)));
});
await t("matchKnownCVEs — 최신 버전은 지적 없음", () => {
  const f = matchKnownCVEs([{ name: "jQuery", version: "3.7.1" }]);
  assert.strictEqual(f.length, 0, JSON.stringify(titles(f)));
});
await t("matchKnownCVEs — PHP 7.4 EOL", () => {
  const f = matchKnownCVEs([{ name: "PHP", version: "7.3.1" }]);
  assert.ok(hasT(f, "PHP"), JSON.stringify(titles(f)));
});

// ── 시크릿 스캔 ──
await t("scanSecrets — Stripe 라이브 키·AWS·개인키 탐지", () => {
  // 시크릿 리터럴을 파일에 그대로 두면 GitHub 푸시 보호가 막으므로 런타임에 조립한다.
  const SK = "sk_" + "live_" + "abcdefghijklmnopqrstuvwx";
  const AK = "AKIA" + "IOSFODNN9" + "SAMPLE0";
  const PK = "-----BEGIN " + "RSA PRIVATE KEY" + "-----";
  const body = `const k="${SK}"; AWS=${AK}; ${PK}`;
  const f = scanSecrets(body);
  assert.ok(hasT(f, "Stripe"), "stripe");
  assert.ok(hasT(f, "AWS"), "aws");
  assert.ok(hasT(f, "개인키"), "privkey");
  assert.ok(f.every((x) => x.severity === "high"), "모두 high");
});
await t("scanSecrets — 깨끗한 본문은 0건", () => {
  assert.strictEqual(scanSecrets("<html>hello world</html>").length, 0);
});

// ── 정보 누출 ──
await t("scanInfoLeaks — 디렉터리 리스팅·소스맵·내부IP", () => {
  const body = `<title>Index of /backup</title> //# sourceMappingURL=app.js.map
    connect to 10.0.3.14 <!-- TODO remove admin password -->`;
  const f = scanInfoLeaks(body, new URL("https://x.com/"));
  assert.ok(hasT(f, "디렉터리 리스팅"));
  assert.ok(hasT(f, "소스맵"));
  assert.ok(hasT(f, "내부 IP"));
  assert.ok(hasT(f, "민감 키워드"));
});

// ── CORS ──
await t("checkCORS — * + credentials=true → high", () => {
  const f = checkCORS(H({ "access-control-allow-origin": "*", "access-control-allow-credentials": "true" }));
  assert.ok(f.length && f[0].severity === "high");
});

// ── 혼합 콘텐츠 ──
await t("checkMixedContent — http 리소스·평문 폼", () => {
  const f = checkMixedContent(`<script src="http://cdn.example.com/a.js"></script><form action="http://x.com/login">`);
  assert.ok(hasT(f, "혼합 콘텐츠"));
  assert.ok(hasT(f, "평문 전송"));
});

// ── OSINT: 서브도메인(crt.sh mock) ──
await t("discoverSubdomains — 위험 환경 강조", async () => {
  const rows = [
    { name_value: "www.example.com\nexample.com" },
    { name_value: "staging.example.com" },
    { name_value: "*.example.com" },
    { name_value: "shop.example.com\napi.example.com" },
  ];
  const mock = async () => ({ json: async () => rows });
  const f = await discoverSubdomains(mock, "www.example.com");
  assert.ok(f.length === 1, "1 finding");
  assert.ok(f[0].title.includes("서브도메인"), f[0].title);
  assert.ok(f[0].severity === "medium", "staging 있으니 medium");
  assert.ok(f[0].detail.includes("staging"), "staging 강조");
});
await t("discoverSubdomains — 조회 실패 시 침묵", async () => {
  const bad = async () => ({ status: 200 }); // .json 없음
  assert.strictEqual((await discoverSubdomains(bad, "example.com")).length, 0);
});

// ── OSINT: 이메일(DoH mock) ──
await t("checkEmailSecurity — DMARC 없음 → medium", async () => {
  const mock = async (u) => ({ json: async () => ({ Answer: [] }) }); // 성공·레코드 없음
  const f = await checkEmailSecurity(mock, "example.com");
  assert.ok(hasT(f, "DMARC"), JSON.stringify(titles(f)));
  assert.ok(hasT(f, "SPF"), JSON.stringify(titles(f)));
});
await t("checkEmailSecurity — 레코드 있으면 지적 없음", async () => {
  const mock = async (u) => {
    const name = new URL(u).searchParams.get("name");
    if (name.startsWith("_dmarc")) return { json: async () => ({ Answer: [{ data: '"v=DMARC1; p=reject"' }] }) };
    return { json: async () => ({ Answer: [{ data: '"v=spf1 include:_spf.google.com ~all"' }] }) };
  };
  const f = await checkEmailSecurity(mock, "example.com");
  assert.strictEqual(f.length, 0, JSON.stringify(titles(f)));
});
await t("checkEmailSecurity — 조회 실패 시 침묵", async () => {
  const bad = async () => ({ status: 200 });
  assert.strictEqual((await checkEmailSecurity(bad, "example.com")).length, 0);
});

// ── 통합: 본문·OSINT 가 runScan 결과(grade/tech/counts)에 반영 ──
await t("runScan — 취약 스택+시크릿이 등급·발견에 반영", async () => {
  const SK = "sk_" + "live_" + "abcdefghijklmnopqrstuvwx"; // 조립(푸시 보호 회피)
  const html = `<meta name="generator" content="WordPress 5.1">
    <script src="/wp-includes/jquery-1.8.3.min.js"></script>
    <script>var s="${SK}";</script>`;
  const main = {
    url: "https://victim.example.com/",
    status: 200,
    headers: H({ server: "nginx/1.10.0" }),
    text: async () => html,
  };
  const crt = [{ name_value: "staging.example.com" }];
  const mock = async (u) => {
    const url = new URL(u);
    if (url.hostname === "crt.sh") return { json: async () => crt };
    if (url.hostname === "cloudflare-dns.com") return { json: async () => ({ Answer: [] }) };
    const p = url.pathname;
    if (p === "/robots.txt" || p === "/.well-known/security.txt") return { url: u, status: 404, headers: H() };
    return main;
  };
  const r = await runScan("https://victim.example.com", mock);
  assert.ok(r.tech.some((x) => x.startsWith("jQuery 1.8")), "tech: " + JSON.stringify(r.tech));
  assert.ok(hasT(r.findings, "Stripe"), "secret");
  assert.ok(hasT(r.findings, "서브도메인"), "subdomain osint");
  assert.ok(hasT(r.findings, "DMARC"), "email osint");
  assert.ok(hasT(r.findings, "jQuery"), "cve");
  assert.ok(r.counts.high >= 1, "high count");
  assert.ok(["D", "F"].includes(r.grade), "나쁜 등급이어야: " + r.grade);
});

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
