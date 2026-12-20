// NIGHTOWL 무료 웹 보안 점검 (Cloudflare Worker)
//
// 안전 불변식(절대 깨지 말 것): 이 Worker 는 일반 브라우저 방문 수준의 수동 점검만
// 수행한다 — 대상 URL 과 두 개의 공개 경로(/robots.txt, /.well-known/security.txt)에
// 평문 GET 요청을 보내고 응답(헤더·쿠키·상태)을 분석할 뿐이다. 인젝션·퍼징·브루트포스·
// 경로/파라미터 열거·인증 우회·상태 변경 요청을 하지 않는다. 공격형 기능은 전부
// 서버 측 NIGHTOWL 딥 엔진에만 있고 소유권 증명 + 결제로 게이트된다.
//
// 점검 항목은 정적·수동 수준만 다룬다.
// (TLS 인증서/버전 등 심층 항목은 딥스캔으로 안내)

const UA = "owlscan/0.1 (+https://nightowlscan.com; passive security posture check)";
const SCAN_TIMEOUT_MS = 15000;

// ── 점검 로직 (순수 함수, Node 테스트에서 재사용) ──────────────────────────

export function normalizeTarget(raw) {
  let t = (raw || "").trim();
  if (!t) throw new ScanError("대상 URL이 비어 있습니다.");
  if (!t.includes("://")) t = "https://" + t;
  let u;
  try {
    u = new URL(t);
  } catch {
    throw new ScanError("잘못된 URL 형식입니다.");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new ScanError("http/https URL만 지원합니다.");
  }
  if (!u.hostname) throw new ScanError("호스트명이 없습니다.");
  // 비표준 포트 차단(80/443/빈 포트만 허용) — 내부 서비스 스캔 방지
  if (u.port && u.port !== "80" && u.port !== "443") {
    throw new ScanError("표준 포트(80/443)만 지원합니다.");
  }
  if (isPrivateHost(u.hostname)) {
    throw new ScanError("내부/사설 주소는 점검할 수 없습니다. 공개된 도메인만 지원합니다.");
  }
  return u;
}

// 사설/루프백/링크로컬/내부 호스트 차단 (SSRF·내부망 스캔 방지)
export function isPrivateHost(host) {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") ||
      h.endsWith(".internal") || h.endsWith(".test") || h.endsWith(".home.arpa")) {
    return true;
  }
  // IPv4 리터럴
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    const [a, b] = [parseInt(m[1], 10), parseInt(m[2], 10)];
    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 0) return true;
    if (a === 169 && b === 254) return true;          // link-local
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16/12
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64/10
    if (a >= 224) return true;                         // multicast/reserved
  }
  // IPv6 루프백/ULA/링크로컬
  if (h === "::1" || h === "::" ) return true;
  if (h.startsWith("fc") || h.startsWith("fd")) return true; // ULA fc00::/7
  if (h.startsWith("fe80")) return true;                     // link-local
  if (h.startsWith("::ffff:")) return true;                  // v4-mapped
  return false;
}

class ScanError extends Error {}
export { ScanError };

const SEV = { info: "info", low: "low", medium: "medium", high: "high" };

export async function runScan(target, fetchImpl) {
  const doFetch = fetchImpl || fetch;
  const u = normalizeTarget(target);

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), SCAN_TIMEOUT_MS);
  let resp;
  try {
    resp = await doFetch(u.toString(), {
      method: "GET",
      redirect: "follow",
      headers: { "User-Agent": UA, Accept: "*/*" },
      signal: ctrl.signal,
    });
  } catch (e) {
    clearTimeout(timer);
    throw new ScanError("대상에 연결할 수 없습니다. 주소를 확인해 주세요.");
  }
  clearTimeout(timer);

  const finalURL = new URL(resp.url || u.toString());
  const https = finalURL.protocol === "https:";
  const h = resp.headers;
  const findings = [];

  // ── 보안 헤더 ──
  if (https && !h.get("strict-transport-security")) {
    findings.push(F("headers", SEV.medium, "HSTS 헤더 없음",
      "Strict-Transport-Security가 없습니다. 최초 접속·다운그레이드 공격 시 평문 노출 위험이 있습니다."));
  }
  if (!h.get("content-security-policy")) {
    findings.push(F("headers", SEV.medium, "CSP 없음",
      "Content-Security-Policy가 없습니다. XSS·데이터 인젝션 완화 장치가 비어 있습니다."));
  }
  const csp = (h.get("content-security-policy") || "").toLowerCase();
  if (!h.get("x-frame-options") && !csp.includes("frame-ancestors")) {
    findings.push(F("headers", SEV.low, "클릭재킹 방어 없음",
      "X-Frame-Options 또는 CSP frame-ancestors가 없어 iframe 삽입(클릭재킹)에 노출될 수 있습니다."));
  }
  if ((h.get("x-content-type-options") || "").toLowerCase() !== "nosniff") {
    findings.push(F("headers", SEV.low, "MIME 스니핑 방어 없음",
      "X-Content-Type-Options: nosniff가 없습니다."));
  }
  if (!h.get("referrer-policy")) {
    findings.push(F("headers", SEV.info, "Referrer-Policy 없음",
      "Referrer-Policy가 없어 외부 이동 시 전체 URL이 레퍼러로 샐 수 있습니다."));
  }
  if (!h.get("permissions-policy")) {
    findings.push(F("headers", SEV.info, "Permissions-Policy 없음",
      "Permissions-Policy가 없어 카메라·위치 등 브라우저 기능 사용이 제한되지 않습니다."));
  }
  const server = h.get("server") || "";
  if (server && /[0-9]/.test(server)) {
    findings.push(F("disclosure", SEV.low, "Server 버전 노출",
      `Server 헤더가 소프트웨어/버전을 노출합니다: "${server}"`));
  }
  const xpb = h.get("x-powered-by") || "";
  if (xpb) {
    findings.push(F("disclosure", SEV.low, "X-Powered-By 노출",
      `X-Powered-By 헤더가 기술 스택을 노출합니다: "${xpb}"`));
  }

  // ── 쿠키 ──
  const setCookies = typeof h.getSetCookie === "function" ? h.getSetCookie() : [];
  for (const c of setCookies) {
    const name = (c.split("=")[0] || "").trim();
    const lc = c.toLowerCase();
    if (https && !/;\s*secure(\s*;|\s*$)/.test(lc)) {
      findings.push(F("cookies", SEV.medium, "쿠키 Secure 속성 없음",
        `쿠키 "${name}"에 Secure 속성이 없어 평문 HTTP로 전송될 수 있습니다.`));
    }
    if (!/;\s*httponly(\s*;|\s*$)/.test(lc)) {
      findings.push(F("cookies", SEV.low, "쿠키 HttpOnly 속성 없음",
        `쿠키 "${name}"에 HttpOnly가 없어 자바스크립트로 접근 가능합니다(XSS 시 탈취 위험).`));
    }
    const ss = lc.match(/samesite=([a-z]+)/);
    if (!ss || ss[1] === "none") {
      findings.push(F("cookies", SEV.low, "쿠키 SameSite 미설정/None",
        `쿠키 "${name}"의 SameSite가 약하게 설정되어 CSRF에 노출될 수 있습니다.`));
    }
  }

  // ── 전송 구간 ──
  if (!https) {
    findings.push(F("transport", SEV.medium, "HTTPS 미사용",
      "대상이 평문 HTTP로 응답합니다. 전송 구간 암호화(TLS)가 없어 중간자 공격에 노출됩니다."));
  }

  // ── 공개 경로(robots / security.txt) ──
  const robots = await wellKnownStatus(doFetch, finalURL, "/robots.txt");
  if (robots === 200) {
    findings.push(F("wellknown", SEV.info, "robots.txt 존재",
      "robots.txt가 제공됩니다(정보성). 민감 경로를 여기에 나열하지 않았는지 확인하세요."));
  }
  const sec = await wellKnownStatus(doFetch, finalURL, "/.well-known/security.txt");
  if (sec === 200) {
    findings.push(F("wellknown", SEV.info, "security.txt 존재",
      "취약점 신고 창구(security.txt)가 공개되어 있습니다(모범 사례)."));
  } else {
    findings.push(F("wellknown", SEV.info, "security.txt 없음",
      "/.well-known/security.txt가 없습니다. 취약점 신고 창구 공개를 권장합니다(RFC 9116)."));
  }

  findings.sort((a, b) => sevRank(b.severity) - sevRank(a.severity));

  return {
    target: u.toString(),
    final_url: finalURL.toString(),
    scanned_at: new Date().toISOString(),
    findings,
  };
}

function F(check, severity, title, detail) {
  return { check, severity, title, detail };
}
function sevRank(s) {
  return { high: 3, medium: 2, low: 1, info: 0 }[s] ?? 0;
}

async function wellKnownStatus(doFetch, base, path) {
  try {
    const u = new URL(path, base);
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 8000);
    const r = await doFetch(u.toString(), {
      method: "GET",
      redirect: "manual",
      headers: { "User-Agent": UA },
      signal: ctrl.signal,
    });
    clearTimeout(timer);
    return r.status;
  } catch {
    return -1;
  }
}

// ── HTTP 핸들러 ────────────────────────────────────────────────────────────

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/scan") {
      return handleScan(request);
    }
    if (url.pathname === "/api/lead" && request.method === "POST") {
      return handleLead(request, env);
    }
    if (url.pathname === "/" || url.pathname === "/scan" || url.pathname === "/index.html") {
      return new Response(PAGE, {
        headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
      });
    }
    return new Response("Not found", { status: 404 });
  },
};

async function handleScan(request) {
  const url = new URL(request.url);
  const target = url.searchParams.get("url");
  try {
    const result = await runScan(target);
    return json(result);
  } catch (e) {
    const msg = e instanceof ScanError ? e.message : "점검 중 오류가 발생했습니다.";
    return json({ error: msg }, 400);
  }
}

async function handleLead(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ error: "잘못된 요청입니다." }, 400);
  }
  const email = (body.email || "").trim();
  const target = (body.url || "").trim();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
    return json({ error: "올바른 이메일을 입력해 주세요." }, 400);
  }
  // KV(LEADS) 바인딩이 있으면 저장, 없으면 접수만(로그). 사장님이 대시보드에서 확인.
  try {
    if (env && env.LEADS && typeof env.LEADS.put === "function") {
      const key = `lead:${Date.now()}:${crypto.randomUUID()}`;
      await env.LEADS.put(key, JSON.stringify({ email, target, at: new Date().toISOString() }));
    } else {
      console.log("LEAD", JSON.stringify({ email, target, at: new Date().toISOString() }));
    }
  } catch (e) {
    console.log("LEAD_ERR", String(e));
  }
  return json({ ok: true });
}

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

// ── 페이지 ─────────────────────────────────────────────────────────────────

export const PAGE = `<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NIGHTOWL — 무료 웹 보안 점검</title>
<link rel="stylesheet" as="style" crossorigin href="https://cdn.jsdelivr.net/gh/orioncactus/pretendard@v1.3.9/dist/web/static/pretendard.min.css">
<style>
  :root{--bg:#0a0d13;--panel:#111621;--line:#1e2635;--ink:#e6ebf2;--mut:#8491a6;--blue:#3f7bf6;
    --high:#ef4444;--medium:#f59e0b;--low:#60a5fa;--info:#8491a6;}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--ink);font-family:Pretendard,system-ui,sans-serif;
    line-height:1.6;-webkit-font-smoothing:antialiased}
  .wrap{max-width:760px;margin:0 auto;padding:56px 20px 96px}
  .brand{font-weight:700;letter-spacing:.14em;font-size:13px;color:var(--mut)}
  h1{font-size:30px;font-weight:700;margin:14px 0 10px;line-height:1.3}
  .sub{color:var(--mut);margin:0 0 32px;font-size:15px}
  form{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:20px}
  .row{display:flex;gap:10px}
  input[type=url]{flex:1;background:#0b0f17;border:1px solid var(--line);border-radius:8px;
    color:var(--ink);padding:13px 14px;font-size:15px;font-family:inherit}
  input[type=url]:focus{outline:none;border-color:var(--blue)}
  button{background:var(--blue);color:#fff;border:0;border-radius:8px;padding:0 22px;font-size:15px;
    font-weight:600;cursor:pointer;font-family:inherit;white-space:nowrap}
  button:disabled{opacity:.5;cursor:default}
  .aup{display:flex;gap:9px;align-items:flex-start;margin-top:14px;font-size:13px;color:var(--mut)}
  .aup input{margin-top:3px}
  .msg{margin-top:16px;font-size:14px;color:var(--mut);min-height:20px}
  .result{margin-top:28px}
  .meta{font-size:13px;color:var(--mut);margin-bottom:14px;word-break:break-all}
  .sumrow{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:18px}
  .chip{font-size:12px;font-weight:600;padding:4px 10px;border-radius:999px;border:1px solid var(--line)}
  .chip.high{color:var(--high);border-color:#3a1d22}
  .chip.medium{color:var(--medium);border-color:#3a2e18}
  .chip.low{color:var(--low);border-color:#1d2a3a}
  .chip.info{color:var(--info)}
  .f{background:var(--panel);border:1px solid var(--line);border-left-width:3px;border-radius:8px;
    padding:14px 16px;margin-bottom:10px}
  .f.high{border-left-color:var(--high)} .f.medium{border-left-color:var(--medium)}
  .f.low{border-left-color:var(--low)} .f.info{border-left-color:var(--info)}
  .f .t{font-weight:600;font-size:15px;display:flex;align-items:center;gap:8px}
  .f .d{color:var(--mut);font-size:14px;margin-top:4px}
  .tag{font-size:11px;font-weight:700;letter-spacing:.04em;text-transform:uppercase}
  .tag.high{color:var(--high)} .tag.medium{color:var(--medium)}
  .tag.low{color:var(--low)} .tag.info{color:var(--info)}
  .cta{margin-top:34px;background:linear-gradient(180deg,#0f1525,#0b101b);
    border:1px solid #223049;border-radius:12px;padding:24px}
  .cta h2{margin:0 0 6px;font-size:19px}
  .cta p{color:var(--mut);font-size:14px;margin:0 0 16px}
  .cta ul{margin:0 0 18px;padding-left:18px;color:var(--mut);font-size:14px}
  .cta li{margin:4px 0}
  .leadrow{display:flex;gap:10px}
  .leadrow input{flex:1;background:#0b0f17;border:1px solid var(--line);border-radius:8px;
    color:var(--ink);padding:12px 13px;font-size:14px;font-family:inherit}
  .foot{margin-top:48px;font-size:12px;color:#5a6577;border-top:1px solid var(--line);padding-top:18px}
  .foot a{color:#5a6577}
</style>
</head>
<body>
<div class="wrap">
  <div class="brand">NIGHTOWL</div>
  <h1>내 웹사이트, 지금 안전할까요?</h1>
  <p class="sub">주소만 넣으면 공개 응답을 분석해 기본 보안 설정 상태를 무료로 알려드립니다. 로그인·설치 없이 브라우저 방문 수준의 점검만 합니다.</p>

  <form id="scanForm">
    <div class="row">
      <input type="url" id="target" placeholder="example.com" autocomplete="off" required>
      <button type="submit" id="go">무료 점검</button>
    </div>
    <label class="aup">
      <input type="checkbox" id="aup" required>
      <span>점검할 사이트를 직접 소유했거나 점검할 권한이 있습니다. NIGHTOWL은 타인 자산 점검을 허용하지 않습니다.</span>
    </label>
    <div class="msg" id="msg"></div>
  </form>

  <div class="result" id="result" hidden></div>

  <div class="foot">
    NIGHTOWL · 인가된 자산의 보안 점검 도구 · 문의 jiwoljung@gmail.com<br>
    이 무료 점검은 공개된 HTTP 응답만 분석하며 어떤 침입·변경도 하지 않습니다.
  </div>
</div>

<script>
const sevLabel = {high:"높음", medium:"중간", low:"낮음", info:"정보"};
const form = document.getElementById('scanForm');
const msg = document.getElementById('msg');
const result = document.getElementById('result');
const go = document.getElementById('go');

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const target = document.getElementById('target').value.trim();
  if (!document.getElementById('aup').checked) { msg.textContent = '권한 확인에 동의해 주세요.'; return; }
  go.disabled = true; msg.textContent = '점검 중입니다…'; result.hidden = true; result.innerHTML = '';
  try {
    const r = await fetch('/api/scan?url=' + encodeURIComponent(target));
    const data = await r.json();
    if (!r.ok || data.error) { msg.textContent = data.error || '점검에 실패했습니다.'; go.disabled = false; return; }
    render(data);
    msg.textContent = '';
  } catch { msg.textContent = '점검에 실패했습니다. 잠시 후 다시 시도해 주세요.'; }
  go.disabled = false;
});

function render(data){
  const counts = {high:0,medium:0,low:0,info:0};
  data.findings.forEach(f => counts[f.severity]++);
  const esc = s => String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
  let html = '<div class="meta">점검 대상: ' + esc(data.final_url) + '</div>';
  html += '<div class="sumrow">';
  ['high','medium','low','info'].forEach(s => {
    if (counts[s]) html += '<span class="chip '+s+'">'+sevLabel[s]+' '+counts[s]+'</span>';
  });
  html += '</div>';
  if (!data.findings.length) {
    html += '<div class="f info"><div class="t">기본 설정에서 눈에 띄는 문제가 없습니다</div>'
      + '<div class="d">공개 응답 기준으로는 양호합니다. 실제 취약점(인증·권한·인젝션)은 딥스캔에서 확인하세요.</div></div>';
  }
  data.findings.forEach(f => {
    html += '<div class="f '+f.severity+'"><div class="t"><span class="tag '+f.severity+'">'
      + sevLabel[f.severity] + '</span>' + esc(f.title) + '</div><div class="d">' + esc(f.detail) + '</div></div>';
  });
  html += ctaHtml();
  result.innerHTML = html;
  result.hidden = false;
  wireLead(data.final_url);
}

function ctaHtml(){
  return '<div class="cta"><h2>AI 딥스캔은 여기서 멈추지 않습니다</h2>'
    + '<p>위 점검은 공개 설정만 봅니다. 실제로 털리는 지점은 따로 있습니다.</p>'
    + '<ul><li>인증·권한 우회를 실제로 재현</li><li>인젝션·취약 로직을 증거와 함께 입증</li>'
    + '<li>TLS 인증서·암호화 설정 심층 검사</li><li>규제 대응용 PDF 보고서</li></ul>'
    + '<p>딥스캔은 <b>본인 소유가 증명된 도메인</b>에만, 결제 후 우리 서버에서 실행됩니다.</p>'
    + '<div class="leadrow"><input type="email" id="lead" placeholder="알림 받을 이메일" autocomplete="email">'
    + '<button id="leadbtn" type="button">딥스캔 알림 받기</button></div>'
    + '<div class="msg" id="leadmsg"></div></div>';
}

function wireLead(target){
  const btn = document.getElementById('leadbtn');
  const lead = document.getElementById('lead');
  const lmsg = document.getElementById('leadmsg');
  btn.addEventListener('click', async () => {
    const email = lead.value.trim();
    if (!/^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$/.test(email)) { lmsg.textContent = '올바른 이메일을 입력해 주세요.'; return; }
    btn.disabled = true;
    try {
      const r = await fetch('/api/lead', {method:'POST', headers:{'content-type':'application/json'},
        body: JSON.stringify({email, url: target})});
      lmsg.textContent = r.ok ? '접수되었습니다. 딥스캔이 열리면 알려드리겠습니다.' : '잠시 후 다시 시도해 주세요.';
    } catch { lmsg.textContent = '잠시 후 다시 시도해 주세요.'; }
  });
}
</script>
</body>
</html>`;
