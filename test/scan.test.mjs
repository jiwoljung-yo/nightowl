// 로컬 검증: 네트워크 없이 mock fetch 로 runScan 흐름을 통째로 점검.
// private-host 가드는 공개 도메인(example.com)으로 우회하되, 가드 자체도 따로 검증.
import assert from "node:assert";
import { runScan, normalizeTarget, isPrivateHost, ScanError } from "../src/worker.js";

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
// 특정 경로 응답을 지정하는 mock fetch 생성기
function mkFetch({ main, robots = 404, security = 404 }) {
  return async (u) => {
    const p = new URL(u).pathname;
    if (p === "/robots.txt") return { url: u, status: robots, headers: H() };
    if (p === "/.well-known/security.txt") return { url: u, status: security, headers: H() };
    return main;
  };
}
const titles = (r) => r.findings.map((f) => f.title);
const has = (r, title) => r.findings.some((f) => f.title === title);

// 1) 아무 보안헤더도 없는 평문 HTTP 사이트
await t("벌거벗은 HTTP 사이트 → 다수 지적", async () => {
  const main = { url: "http://example.com/", status: 200, headers: H() };
  const r = await runScan("http://example.com", mkFetch({ main, security: 404 }));
  assert.ok(has(r, "HTTPS 미사용"), "HTTPS 미사용");
  assert.ok(has(r, "CSP 없음"), "CSP");
  assert.ok(has(r, "클릭재킹 방어 없음"), "clickjacking");
  assert.ok(has(r, "MIME 스니핑 방어 없음"), "nosniff");
  assert.ok(has(r, "security.txt 없음"), "security.txt");
  // HTTP라 HSTS 지적은 하지 않음(scan.go 동작과 동일)
  assert.ok(!has(r, "HSTS 헤더 없음"), "HTTP엔 HSTS 지적 없어야");
});

// 2) 잘 막아둔 HTTPS 사이트 → 지적 거의 없음
await t("하드닝된 HTTPS 사이트 → info만", async () => {
  const main = {
    url: "https://example.com/",
    status: 200,
    headers: H({
      "strict-transport-security": "max-age=63072000",
      "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "permissions-policy": "camera=()",
    }, ["sid=abc; Secure; HttpOnly; SameSite=Strict"]),
  };
  const r = await runScan("https://example.com", mkFetch({ main, robots: 200, security: 200 }));
  const bad = r.findings.filter((f) => f.severity === "high" || f.severity === "medium");
  assert.strictEqual(bad.length, 0, "medium/high 없어야: " + JSON.stringify(titles(r)));
  assert.ok(has(r, "robots.txt 존재"));
  assert.ok(has(r, "security.txt 존재"));
});

// 3) HTTPS인데 쿠키 플래그 없음
await t("취약 쿠키 → Secure/HttpOnly/SameSite 지적", async () => {
  const main = {
    url: "https://shop.example.com/",
    status: 200,
    headers: H({ "content-security-policy": "default-src 'self'" }, ["session=x"]),
  };
  const r = await runScan("shop.example.com", mkFetch({ main }));
  assert.ok(has(r, "쿠키 Secure 속성 없음"));
  assert.ok(has(r, "쿠키 HttpOnly 속성 없음"));
  assert.ok(has(r, "쿠키 SameSite 미설정/None"));
});

// 4) 서버/기술 스택 노출
await t("Server·X-Powered-By 버전 노출 지적", async () => {
  const main = {
    url: "https://example.com/",
    status: 200,
    headers: H({ "server": "nginx/1.18.0", "x-powered-by": "PHP/7.4.3",
      "strict-transport-security": "max-age=1", "content-security-policy": "x",
      "x-content-type-options": "nosniff", "x-frame-options": "DENY",
      "referrer-policy": "x", "permissions-policy": "x" }),
  };
  const r = await runScan("https://example.com", mkFetch({ main }));
  assert.ok(has(r, "Server 버전 노출"));
  assert.ok(has(r, "X-Powered-By 노출"));
});

// 5) 심각도 내림차순 정렬
await t("findings 는 심각도 내림차순", async () => {
  const main = { url: "http://example.com/", status: 200, headers: H() };
  const r = await runScan("http://example.com", mkFetch({ main }));
  const ranks = r.findings.map((f) => ({ high: 3, medium: 2, low: 1, info: 0 }[f.severity]));
  for (let i = 1; i < ranks.length; i++) assert.ok(ranks[i - 1] >= ranks[i], "정렬 깨짐");
});

// 6) SSRF/내부망 가드
await t("isPrivateHost — 내부 주소 차단", () => {
  for (const h of ["localhost", "127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1",
      "169.254.1.1", "::1", "box.local", "svc.internal", "100.64.0.1"]) {
    assert.ok(isPrivateHost(h), "차단해야: " + h);
  }
  for (const h of ["example.com", "8.8.8.8", "nightowlscan.com", "1.1.1.1"]) {
    assert.ok(!isPrivateHost(h), "허용해야: " + h);
  }
});

await t("normalizeTarget — 스킴·포트·사설 거부", () => {
  assert.strictEqual(normalizeTarget("example.com").toString(), "https://example.com/");
  assert.throws(() => normalizeTarget("ftp://example.com"), ScanError);
  assert.throws(() => normalizeTarget("http://example.com:8080"), ScanError);
  assert.throws(() => normalizeTarget("http://127.0.0.1"), ScanError);
  assert.throws(() => normalizeTarget("localhost"), ScanError);
  assert.throws(() => normalizeTarget(""), ScanError);
});

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
