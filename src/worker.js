// NIGHTOWL 무료 웹 보안 점검 (Cloudflare Worker)
//
// 안전 불변식(절대 깨지 말 것): 이 Worker 는 대상 서버에 대해 일반 브라우저 방문 수준의
// 수동 점검만 수행한다 — 대상 URL 과 두 개의 공개 경로(/robots.txt,
// /.well-known/security.txt)에 평문 GET 요청을 보내고, 이미 받은 응답(헤더·쿠키·본문)을
// 분석할 뿐이다. 인젝션·퍼징·브루트포스·경로/파라미터 열거·인증 우회·상태 변경 요청을
// 하지 않는다(특히 /.git·/.env 같은 민감경로 탐침은 "공격처럼 보이므로" 일부러 하지 않는다).
//
// 날카로운 발견은 (1) 이미 받은 본문·헤더 분석 (2) 대상 서버를 건드리지 않는 제3자 공개
// OSINT — 인증서 투명성 로그(crt.sh)와 공개 DNS(DoH) — 로만 만든다. 이 둘은 공개 정보
// 조회이며 대상에 어떤 요청도 보내지 않는다.
//
// 공격형 기능(실제 익스플로잇 재현)은 전부 서버 측 NIGHTOWL 딥 엔진에만 있고 소유권 증명
// + 결제로 게이트된다.

const UA = "owlscan/0.2 (+https://nightowlscan.com; passive security posture check)";
const SCAN_TIMEOUT_MS = 15000;
const OSINT_TIMEOUT_MS = 6000;
const MAX_BODY_BYTES = 400 * 1024; // 본문 분석 상한(CPU 보호)

// ── 입력 정규화 / SSRF 가드 (순수 함수) ──────────────────────────────────────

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
  // IPv6 루프백/ULA/링크로컬 — 콜론이 있는 진짜 IPv6 리터럴에만 적용
  // (도메인 이름 오차단 방지: fdic.gov, fcbarcelona.com 등이 사설로 오인되던 버그)
  if (h.includes(":")) {
    if (h === "::1" || h === "::") return true;
    if (h.startsWith("fc") || h.startsWith("fd")) return true; // ULA fc00::/7
    if (h.startsWith("fe80")) return true;                     // link-local
    if (h.startsWith("::ffff:")) return true;                  // v4-mapped
  }
  return false;
}

class ScanError extends Error {}
export { ScanError };

const SEV = { info: "info", low: "low", medium: "medium", high: "high" };
function F(check, severity, title, detail) {
  return { check, severity, title, detail };
}
function sevRank(s) {
  return { high: 3, medium: 2, low: 1, info: 0 }[s] ?? 0;
}

// ── 메인 스캔 ────────────────────────────────────────────────────────────────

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
      headers: { "User-Agent": UA, Accept: "text/html,*/*" },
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

  // 본문은 이미 받은 응답이다(추가 요청 아님). 안전하게 읽고 상한을 둔다.
  let html = "";
  // 확인하지 못한 검사 목록. "못 봤다"를 "문제 없음"으로 보여주지 않기 위한 것(절대 숨기지 말 것).
  const unchecked = [];
  try {
    if (typeof resp.text === "function") html = await readCapped(resp);
  } catch { html = ""; unchecked.push("secret", "cve"); }
  // 오류·차단 페이지(4xx/5xx)를 받았다면 실제 사이트 본문을 본 게 아니다.
  if (resp.status >= 400 && !unchecked.length) unchecked.push("secret", "cve");

  const setCookies = typeof h.getSetCookie === "function" ? h.getSetCookie() : [];

  const findings = [];

  // ── 1) 보안 헤더(기존) ──
  findings.push(...checkSecurityHeaders(h, https));
  // ── 2) 쿠키(기존) ──
  findings.push(...checkCookies(setCookies, https));
  // ── 3) 전송 구간(기존) ──
  if (!https) {
    findings.push(F("transport", SEV.medium, "HTTPS 미사용",
      "대상이 평문 HTTP로 응답합니다. 전송 구간 암호화(TLS)가 없어 중간자 공격에 노출됩니다."));
  }
  // ── 4) CORS 오설정(헤더 분석) ──
  findings.push(...checkCORS(h));
  // ── 5) 기술 스택·버전 지문(본문·헤더·쿠키 분석) ──
  const techs = fingerprintTech(h, html, setCookies);
  findings.push(...techFindings(techs));
  // ── 6) 알려진 CVE 매칭(지문 버전) ──
  findings.push(...matchKnownCVEs(techs));
  // ── 7) 노출 시크릿·키(본문 분석) ──
  findings.push(...scanSecrets(html));
  // ── 8) 정보 누출(본문 분석) ──
  findings.push(...scanInfoLeaks(html, finalURL));
  // ── 9) 혼합 콘텐츠(HTTPS에서 http 리소스/폼) ──
  if (https) findings.push(...checkMixedContent(html));

  // ── 10) 공개 경로(robots / security.txt) — 기존 ──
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

  // ── 11) 제3자 OSINT(대상 무접촉): 서브도메인(CT로그) + 이메일 스푸핑(DNS) ──
  const host = finalURL.hostname;
  const [subs, email] = await Promise.all([
    discoverSubdomains(doFetch, host).catch(() => lookupFailed()),
    checkEmailSecurity(doFetch, host).catch(() => lookupFailed()),
  ]);
  findings.push(...subs, ...email);
  if (subs.failed) unchecked.push("osint");
  if (email.failed) unchecked.push("email");

  findings.sort((a, b) => sevRank(b.severity) - sevRank(a.severity));

  const counts = { high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;

  return {
    target: u.toString(),
    final_url: finalURL.toString(),
    scanned_at: new Date().toISOString(),
    grade: computeGrade(counts),
    counts,
    tech: techs.map((t) => (t.version ? `${t.name} ${t.version}` : t.name)),
    findings,
    unchecked,
  };
}

// 조회 실패 표시가 붙은 결과. 빈 배열(문제 없음)과 구분한다.
function lookupFailed(list = []) {
  list.failed = true;
  return list;
}

async function readCapped(resp) {
  const cl = parseInt(resp.headers.get && resp.headers.get("content-length"), 10);
  if (Number.isFinite(cl) && cl > MAX_BODY_BYTES * 4) {
    // 아주 큰 본문이면 앞부분만(지문·시크릿은 보통 상단/스크립트 태그에 있음)
    try {
      const buf = await resp.arrayBuffer();
      return new TextDecoder("utf-8", { fatal: false })
        .decode(buf.slice(0, MAX_BODY_BYTES));
    } catch { /* fallthrough */ }
  }
  const text = await resp.text();
  return text.length > MAX_BODY_BYTES ? text.slice(0, MAX_BODY_BYTES) : text;
}

// ── 기존 검사 ────────────────────────────────────────────────────────────────

function checkSecurityHeaders(h, https) {
  const f = [];
  if (https && !h.get("strict-transport-security")) {
    f.push(F("headers", SEV.medium, "HSTS 헤더 없음",
      "Strict-Transport-Security가 없습니다. 최초 접속·다운그레이드 공격 시 평문 노출 위험이 있습니다."));
  }
  if (!h.get("content-security-policy")) {
    f.push(F("headers", SEV.medium, "CSP 없음",
      "Content-Security-Policy가 없습니다. XSS·데이터 인젝션 완화 장치가 비어 있습니다."));
  }
  const csp = (h.get("content-security-policy") || "").toLowerCase();
  if (!h.get("x-frame-options") && !csp.includes("frame-ancestors")) {
    f.push(F("headers", SEV.low, "클릭재킹 방어 없음",
      "X-Frame-Options 또는 CSP frame-ancestors가 없어 iframe 삽입(클릭재킹)에 노출될 수 있습니다."));
  }
  if ((h.get("x-content-type-options") || "").toLowerCase() !== "nosniff") {
    f.push(F("headers", SEV.low, "MIME 스니핑 방어 없음",
      "X-Content-Type-Options: nosniff가 없습니다."));
  }
  if (!h.get("referrer-policy")) {
    f.push(F("headers", SEV.info, "Referrer-Policy 없음",
      "Referrer-Policy가 없어 외부 이동 시 전체 URL이 레퍼러로 샐 수 있습니다."));
  }
  if (!h.get("permissions-policy")) {
    f.push(F("headers", SEV.info, "Permissions-Policy 없음",
      "Permissions-Policy가 없어 카메라·위치 등 브라우저 기능 사용이 제한되지 않습니다."));
  }
  const server = h.get("server") || "";
  if (server && /[0-9]/.test(server)) {
    f.push(F("disclosure", SEV.low, "Server 버전 노출",
      `Server 헤더가 소프트웨어/버전을 노출합니다: "${server}"`));
  }
  const xpb = h.get("x-powered-by") || "";
  if (xpb) {
    f.push(F("disclosure", SEV.low, "X-Powered-By 노출",
      `X-Powered-By 헤더가 기술 스택을 노출합니다: "${xpb}"`));
  }
  return f;
}

function checkCookies(setCookies, https) {
  const f = [];
  for (const c of setCookies) {
    const name = (c.split("=")[0] || "").trim();
    const lc = c.toLowerCase();
    if (https && !/;\s*secure(\s*;|\s*$)/.test(lc)) {
      f.push(F("cookies", SEV.medium, "쿠키 Secure 속성 없음",
        `쿠키 "${name}"에 Secure 속성이 없어 평문 HTTP로 전송될 수 있습니다.`));
    }
    if (!/;\s*httponly(\s*;|\s*$)/.test(lc)) {
      f.push(F("cookies", SEV.low, "쿠키 HttpOnly 속성 없음",
        `쿠키 "${name}"에 HttpOnly가 없어 자바스크립트로 접근 가능합니다(XSS 시 탈취 위험).`));
    }
    const ss = lc.match(/samesite=([a-z]+)/);
    if (!ss || ss[1] === "none") {
      f.push(F("cookies", SEV.low, "쿠키 SameSite 미설정/None",
        `쿠키 "${name}"의 SameSite가 약하게 설정되어 CSRF에 노출될 수 있습니다.`));
    }
  }
  return f;
}

// ── CORS 오설정 ──
export function checkCORS(h) {
  const f = [];
  const acao = (h.get("access-control-allow-origin") || "").trim();
  const acac = (h.get("access-control-allow-credentials") || "").trim().toLowerCase();
  if (acao === "*" && acac === "true") {
    f.push(F("cors", SEV.high, "CORS 전면 허용 + 자격증명 허용",
      "Access-Control-Allow-Origin: * 와 Allow-Credentials: true 가 함께 설정되어 있습니다. 브라우저 표준상 무시되긴 하나, 설정 오류이며 미들웨어·프록시 구성에 따라 다른 출처가 인증된 응답을 읽을 수 있는 위험 신호입니다."));
  } else if (acao === "*") {
    f.push(F("cors", SEV.low, "CORS 전면 허용(*)",
      "Access-Control-Allow-Origin: * 로 모든 출처의 교차 요청을 허용합니다. 공개 API가 아니라면 출처를 제한하세요."));
  }
  return f;
}

// ── 기술 스택·버전 지문 ─────────────────────────────────────────────────────
// 이미 받은 응답(헤더·본문·쿠키)에서만 추출. 추가 요청 없음.
export function fingerprintTech(h, html = "", setCookies = []) {
  const techs = [];
  const seen = new Set();
  const add = (name, version, category) => {
    const key = name + "|" + (version || "");
    if (seen.has(key)) return;
    seen.add(key);
    techs.push({ name, version: version || "", category: category || "" });
  };
  const body = html || "";
  const cookieStr = setCookies.join("; ").toLowerCase();

  // 헤더 기반
  const server = h.get("server") || "";
  let mm;
  if ((mm = server.match(/nginx\/?([\d.]+)?/i))) add("nginx", mm[1], "server");
  if ((mm = server.match(/apache\/?([\d.]+)?/i))) add("Apache", mm[1], "server");
  if ((mm = server.match(/microsoft-iis\/?([\d.]+)?/i))) add("IIS", mm[1], "server");
  if ((mm = server.match(/litespeed/i))) add("LiteSpeed", "", "server");
  const xpb = h.get("x-powered-by") || "";
  if ((mm = xpb.match(/php\/?([\d.]+)?/i))) add("PHP", mm[1], "lang");
  if ((mm = xpb.match(/express/i))) add("Express", "", "framework");
  if ((mm = xpb.match(/asp\.net/i))) add("ASP.NET", "", "framework");
  if (h.get("x-aspnet-version")) add("ASP.NET", h.get("x-aspnet-version"), "framework");
  if (h.get("cf-ray")) add("Cloudflare", "", "cdn");
  if (h.get("x-vercel-id") || /vercel/i.test(server)) add("Vercel", "", "hosting");
  if (h.get("x-amz-cf-id") || /cloudfront/i.test(server)) add("AWS CloudFront", "", "cdn");
  if (h.get("x-shopify-stage") || h.get("x-shopid")) add("Shopify", "", "platform");
  if ((mm = (h.get("x-generator") || "").match(/drupal\s*([\d.]+)?/i))) add("Drupal", mm[1], "cms");

  // 쿠키 기반
  if (/wordpress_|wp-settings/.test(cookieStr)) add("WordPress", "", "cms");
  if (/laravel_session|xsrf-token/.test(cookieStr)) add("Laravel", "", "framework");
  if (/_rails|_session_id/.test(cookieStr) && !/phpsessid/.test(cookieStr)) add("Ruby on Rails", "", "framework");
  if (/phpsessid/.test(cookieStr)) add("PHP", "", "lang");
  if (/connect\.sid/.test(cookieStr)) add("Express", "", "framework");
  if (/jsessionid/.test(cookieStr)) add("Java", "", "lang");

  // 본문(meta generator)
  if ((mm = body.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i))) {
    const gen = mm[1];
    let g;
    if ((g = gen.match(/wordpress\s*([\d.]+)?/i))) add("WordPress", g[1], "cms");
    else if ((g = gen.match(/drupal\s*([\d.]+)?/i))) add("Drupal", g[1], "cms");
    else if ((g = gen.match(/joomla!?\s*-?\s*([\d.]+)?/i))) add("Joomla", g[1], "cms");
    else if ((g = gen.match(/wix/i))) add("Wix", "", "platform");
    else if ((g = gen.match(/ghost\s*([\d.]+)?/i))) add("Ghost", g[1], "cms");
    else if ((g = gen.match(/hugo\s*([\d.]+)?/i))) add("Hugo", g[1], "ssg");
    else add(gen.split(/\s+\d/)[0].trim().slice(0, 40), (gen.match(/([\d.]+)/) || [])[1], "generator");
  }

  // 본문(프레임워크 시그니처)
  if (/\/wp-content\/|\/wp-includes\//.test(body)) add("WordPress", "", "cms");
  if (/__NEXT_DATA__|\/_next\//.test(body)) add("Next.js", "", "framework");
  if (/\/_nuxt\//.test(body)) add("Nuxt", "", "framework");
  if (/data-reactroot|react(?:-dom)?(?:\.min)?\.js/.test(body)) add("React", "", "framework");
  if (/ng-version=["']([\d.]+)["']/.test(body)) add("Angular", (body.match(/ng-version=["']([\d.]+)["']/) || [])[1], "framework");
  if (/vue(?:\.min)?\.js|data-v-[0-9a-f]{8}/.test(body)) add("Vue.js", "", "framework");
  if (/gatsby/i.test(body)) add("Gatsby", "", "framework");

  // 본문(JS 라이브러리 버전 — 스크립트 URL에서 정확 버전 추출)
  const libPatterns = [
    [/jquery[-.@/]?([0-9]+\.[0-9]+\.[0-9]+)/i, "jQuery"],
    [/bootstrap[-.@/]?([0-9]+\.[0-9]+\.[0-9]+)/i, "Bootstrap"],
    [/lodash[-.@/]?([0-9]+\.[0-9]+\.[0-9]+)/i, "Lodash"],
    [/angular(?:js)?[-.@/]?([0-9]+\.[0-9]+\.[0-9]+)/i, "AngularJS"],
    [/vue[-.@/]?([0-9]+\.[0-9]+\.[0-9]+)/i, "Vue.js"],
    [/react[-.@/]?([0-9]+\.[0-9]+\.[0-9]+)/i, "React"],
    [/moment[-.@/]?([0-9]+\.[0-9]+\.[0-9]+)/i, "Moment.js"],
  ];
  for (const [re, name] of libPatterns) {
    const g = body.match(re);
    if (g && g[1]) add(name, g[1], "js-lib");
  }

  return techs;
}

function techFindings(techs) {
  if (!techs.length) return [];
  const named = techs.map((t) => (t.version ? `${t.name} ${t.version}` : t.name));
  return [F("tech", SEV.info, "기술 스택 식별됨",
    `공개 응답에서 다음 기술이 식별되었습니다: ${named.join(", ")}. 공격자는 스택별 알려진 취약점부터 노립니다.`)];
}

// ── 알려진 CVE 매칭(정확히 읽힌 버전만, 고신뢰 항목만) ───────────────────────
export function matchKnownCVEs(techs) {
  const f = [];
  const cmp = (v, target) => verLt(v, target);
  for (const t of techs) {
    if (!t.version) continue;
    const v = t.version;
    if (t.name === "jQuery") {
      if (cmp(v, "3.5.0")) f.push(cve("jQuery", v, "CVE-2020-11022 / CVE-2020-11023",
        "jQuery 3.5.0 미만에는 htmlPrefilter를 통한 XSS 취약점이 있습니다. 3.5+로 업데이트하세요.", SEV.medium));
      else if (cmp(v, "1.9.0")) f.push(cve("jQuery", v, "CVE-2012-6708",
        "구버전 jQuery의 selector 처리 XSS 취약점입니다.", SEV.medium));
    }
    if (t.name === "Bootstrap" && cmp(v, "3.4.1")) {
      f.push(cve("Bootstrap", v, "CVE-2019-8331",
        "Bootstrap 3.4.1/4.3.1 미만 data-* 속성 XSS 취약점입니다.", SEV.medium));
    }
    if (t.name === "Lodash" && cmp(v, "4.17.21")) {
      f.push(cve("Lodash", v, "CVE-2019-10744 / CVE-2020-8203",
        "Lodash 4.17.21 미만 프로토타입 오염 취약점입니다.", SEV.medium));
    }
    if (t.name === "Moment.js" && cmp(v, "2.29.4")) {
      f.push(cve("Moment.js", v, "CVE-2022-31129",
        "Moment.js 2.29.4 미만 ReDoS(정규식 서비스 거부) 취약점입니다.", SEV.low));
    }
    if (t.name === "AngularJS") {
      f.push(cve("AngularJS", v, "EOL",
        "AngularJS(1.x)는 2022년 지원 종료되어 보안 패치가 없습니다. 미해결 XSS·우회가 다수 존재합니다.", SEV.medium));
    }
    if (t.name === "PHP" && (cmp(v, "7.4.0"))) {
      f.push(cve("PHP", v, "EOL",
        `PHP ${v}는 보안 지원이 종료된 버전대입니다. 패치되지 않는 다수 취약점에 노출됩니다.`, SEV.medium));
    }
  }
  return f;
}
function cve(name, ver, id, detail, sev) {
  return F("cve", sev, `${name} ${ver} — 알려진 취약점 (${id})`, detail);
}
// a < b (dotted numeric). 비수치 꼬리는 무시.
export function verLt(a, b) {
  const pa = String(a).split(".").map((x) => parseInt(x, 10) || 0);
  const pb = String(b).split(".").map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] || 0, y = pb[i] || 0;
    if (x < y) return true;
    if (x > y) return false;
  }
  return false;
}

// ── 노출 시크릿·키 스캔(본문) ──────────────────────────────────────────────
// 고신뢰 패턴만(오탐으로 신뢰 잃지 않도록). 예시·placeholder 는 가급적 제외.
export function scanSecrets(html = "") {
  const f = [];
  const body = html || "";
  const hit = (title, detail, sev) => f.push(F("secret", sev, title, detail));

  if (/AKIA[0-9A-Z]{16}/.test(body))
    hit("AWS 액세스 키 노출 의심", "페이지 소스에 AWS 액세스 키(AKIA…) 형식 문자열이 있습니다. 즉시 회수(rotate)하세요.", SEV.high);
  if (/\bsk_live_[0-9a-zA-Z]{20,}/.test(body))
    hit("Stripe 비밀키 노출 의심", "Stripe 라이브 비밀키(sk_live_…) 형식 문자열이 클라이언트 소스에 있습니다. 노출 시 결제 조작이 가능합니다. 즉시 회수하세요.", SEV.high);
  if (/\bghp_[0-9A-Za-z]{36}\b/.test(body))
    hit("GitHub 토큰 노출 의심", "GitHub 개인 액세스 토큰(ghp_…) 형식 문자열이 있습니다. 즉시 회수하세요.", SEV.high);
  if (/xox[baprs]-[0-9A-Za-z-]{10,}/.test(body))
    hit("Slack 토큰 노출 의심", "Slack 토큰(xox…) 형식 문자열이 있습니다. 즉시 회수하세요.", SEV.high);
  if (/-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/.test(body))
    hit("개인키 블록 노출", "페이지 소스에 PRIVATE KEY 블록이 포함되어 있습니다. 치명적 노출입니다.", SEV.high);
  if (/AIza[0-9A-Za-z\-_]{35}/.test(body))
    hit("Google API 키 노출", "Google API 키(AIza…) 형식 문자열이 있습니다. 키 제한(HTTP 리퍼러/IP)이 없으면 악용될 수 있습니다.", SEV.medium);
  if (/\bsk\.eyJ[0-9A-Za-z._-]{20,}/.test(body))
    hit("Mapbox 비밀 토큰 노출 의심", "Mapbox 비밀 토큰(sk.…) 형식 문자열이 있습니다. 공개 토큰(pk.)만 클라이언트에 두세요.", SEV.medium);

  return f;
}

// ── 정보 누출(본문) ─────────────────────────────────────────────────────────
export function scanInfoLeaks(html = "", finalURL) {
  const f = [];
  const body = html || "";

  if (/<title>\s*Index of \//i.test(body) || /<h1>\s*Index of \//i.test(body)) {
    f.push(F("disclosure", SEV.medium, "디렉터리 리스팅 노출",
      "서버가 디렉터리 목록('Index of /')을 그대로 노출합니다. 파일 구조·백업·설정 파일이 드러날 수 있습니다."));
  }
  if (/sourceMappingURL=|\.js\.map\b/.test(body)) {
    f.push(F("disclosure", SEV.low, "소스맵 노출 의심",
      "JavaScript 소스맵(.js.map) 참조가 있습니다. 원본 소스코드·주석이 복원될 수 있으니 운영 배포에서 제외하세요."));
  }
  // 본문 내 HTTP 하드코딩 내부주소/사설 IP (정보성)
  if (/\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/.test(body)) {
    f.push(F("disclosure", SEV.low, "내부 IP 주소 노출",
      "페이지 소스에 사설 IP 주소(10./192.168./172.16-31.)가 하드코딩되어 있습니다. 내부 네트워크 구조 힌트가 됩니다."));
  }
  // HTML 주석 내 민감 키워드
  const comments = body.match(/<!--[\s\S]{0,400}?-->/g) || [];
  if (comments.some((c) => /\b(todo|fixme|password|passwd|secret|api[_-]?key|do not ship|debug|hack)\b/i.test(c))) {
    f.push(F("disclosure", SEV.info, "HTML 주석에 민감 키워드",
      "HTML 주석에 TODO/password/secret/debug 등 개발용 메모로 보이는 내용이 있습니다. 운영 배포 전 제거를 권장합니다."));
  }
  return f;
}

// ── 혼합 콘텐츠(HTTPS 페이지에 http 리소스/폼) ──
export function checkMixedContent(html = "") {
  const f = [];
  const body = html || "";
  if (/\b(?:src|href)=["']http:\/\/(?!localhost)/i.test(body)) {
    f.push(F("transport", SEV.low, "혼합 콘텐츠(HTTP 리소스)",
      "HTTPS 페이지가 http:// 리소스를 불러옵니다. 브라우저 차단·중간자 변조 위험이 있습니다."));
  }
  if (/<form[^>]+action=["']http:\/\//i.test(body)) {
    f.push(F("transport", SEV.medium, "폼 데이터 평문 전송",
      "폼의 action이 http:// 로 설정되어 입력값이 평문으로 전송됩니다. 자격증명 유출 위험이 있습니다."));
  }
  return f;
}

// ── 제3자 OSINT: 서브도메인(crt.sh 인증서 투명성 로그) ───────────────────────
// 대상 서버에 어떤 요청도 보내지 않는다. 공개 CT 로그를 조회할 뿐이다.
export async function discoverSubdomains(doFetch, host) {
  const apex = registrableDomain(host);
  const url = `https://crt.sh/?q=${encodeURIComponent("%." + apex)}&output=json`;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), OSINT_TIMEOUT_MS);
  let rows;
  try {
    const r = await doFetch(url, { headers: { "User-Agent": UA, Accept: "application/json" }, signal: ctrl.signal });
    clearTimeout(timer);
    if (!r || r.ok === false || typeof r.json !== "function") return lookupFailed();
    rows = await r.json();
  } catch {
    clearTimeout(timer);
    return lookupFailed();
  }
  if (!Array.isArray(rows)) return lookupFailed();
  const set = new Set();
  for (const row of rows) {
    const nv = (row && row.name_value) || "";
    for (const name of String(nv).split(/\n/)) {
      const n = name.trim().toLowerCase();
      if (!n || n.startsWith("*.") || !n.endsWith(apex)) continue;
      set.add(n);
    }
  }
  set.delete(apex);
  set.delete("www." + apex);
  const subs = [...set].sort();
  if (subs.length === 0) return [];
  const sample = subs.slice(0, 8).join(", ");
  const interesting = subs.filter((s) => /(^|\.)(dev|staging|stage|test|qa|uat|admin|internal|vpn|git|jenkins|jira|grafana|kibana|backup|old|beta|api-dev|preprod)\./.test(s + "."));
  const sev = interesting.length ? SEV.medium : SEV.low;
  let detail = `인증서 투명성 로그에서 ${apex}의 서브도메인 ${subs.length}개가 공개 확인됩니다(대상 서버 무접촉 OSINT). 예: ${sample}${subs.length > 8 ? " 외" : ""}.`;
  if (interesting.length) {
    detail += ` ⚠️ 이 중 비공개로 보이는 환경이 노출되어 있습니다: ${interesting.slice(0, 6).join(", ")}. 운영 외 환경은 공개 인터넷에서 접근을 차단하세요.`;
  }
  return [F("osint", sev, `서브도메인 ${subs.length}개 공개 노출`, detail)];
}

// ── 제3자 OSINT: 이메일 스푸핑 노출(공개 DNS, DoH) ───────────────────────────
export async function checkEmailSecurity(doFetch, host) {
  const apex = registrableDomain(host);
  // {ok, records}: ok=false 는 "조회 실패"(판단 보류), ok=true 는 "조회 성공"(빈 배열이면 레코드 없음 확정).
  const txt = async (name) => {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=TXT`;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), OSINT_TIMEOUT_MS);
    try {
      const r = await doFetch(url, { headers: { Accept: "application/dns-json" }, signal: ctrl.signal });
      clearTimeout(timer);
      if (!r || r.ok === false || typeof r.json !== "function") return { ok: false, records: [] };
      const j = await r.json();
      // DNS 응답코드 0(정상)·3(이름 없음)만 확정. SERVFAIL 등은 조회 실패다.
      if (j && j.Status !== undefined && j.Status !== 0 && j.Status !== 3) return { ok: false, records: [] };
      const records = (j && j.Answer ? j.Answer : [])
        .map((a) => String(a.data || "").replace(/^"|"$/g, "").replace(/"\s*"/g, ""));
      return { ok: true, records };
    } catch { clearTimeout(timer); return { ok: false, records: [] }; }
  };
  const [root, dmarc] = await Promise.all([txt(apex), txt("_dmarc." + apex)]);
  const f = [];
  // DMARC 는 조회가 성공했을 때만 판단(실패면 침묵 — 오탐 금지).
  if (dmarc.ok) {
    const dm = dmarc.records.find((d) => /v=DMARC1/i.test(d));
    if (!dm) {
      f.push(F("email", SEV.medium, "이메일 스푸핑 방어 없음(DMARC 미설정)",
        `${apex} 도메인에 DMARC 레코드가 없습니다. 누구나 이 도메인을 발신자로 위장한 피싱 메일을 보낼 수 있습니다. _dmarc TXT 레코드를 설정하세요.`));
    } else if (/p=none/i.test(dm)) {
      f.push(F("email", SEV.low, "DMARC 정책이 none(감시만)",
        "DMARC가 있으나 정책이 p=none 이라 위장 메일을 차단하지 않습니다. 점진적으로 quarantine/reject로 강화하세요."));
    }
  }
  if (root.ok) {
    const spf = root.records.find((d) => /v=spf1/i.test(d));
    if (!spf) {
      f.push(F("email", SEV.low, "SPF 레코드 없음",
        `${apex}에 SPF(v=spf1) 레코드가 없습니다. 허가된 발신 서버를 지정하지 않아 스푸핑에 취약합니다.`));
    }
  }
  if (!dmarc.ok || !root.ok) return lookupFailed(f);
  return f;
}

// 간이 등록가능도메인(apex) 추출. 흔한 2단계 SLD 처리.
export function registrableDomain(host) {
  const h = String(host).toLowerCase().replace(/\.$/, "");
  const parts = h.split(".");
  if (parts.length <= 2) return h;
  const two = parts.slice(-2).join(".");
  const multiSld = new Set([
    "co.kr", "or.kr", "ne.kr", "go.kr", "re.kr", "pe.kr", "ac.kr",
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
    "co.jp", "or.jp", "ne.jp", "com.br", "com.cn", "com.tw", "co.in", "co.nz",
  ]);
  if (multiSld.has(two)) return parts.slice(-3).join(".");
  return two;
}

function computeGrade(counts) {
  let score = 100 - (counts.high * 25 + counts.medium * 10 + counts.low * 4);
  if (score < 0) score = 0;
  if (counts.high > 0) score = Math.min(score, 55); // high 있으면 최대 D
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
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
    --high:#ef4444;--medium:#f59e0b;--low:#60a5fa;--info:#8491a6;
    --A:#22c55e;--B:#84cc16;--C:#f59e0b;--D:#fb923c;--Fg:#ef4444;}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--ink);font-family:Pretendard,system-ui,sans-serif;
    line-height:1.6;-webkit-font-smoothing:antialiased}
  .wrap{max-width:760px;margin:0 auto;padding:56px 20px 96px}
  .brand{font-weight:700;letter-spacing:.14em;font-size:13px;color:var(--mut)}
  h1{font-size:30px;font-weight:700;margin:14px 0 10px;line-height:1.3}
  .sub{color:var(--mut);margin:0 0 32px;font-size:15px}
  form{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:20px}
  .row{display:flex;gap:10px}
  #target{flex:1;background:#0b0f17;border:1px solid var(--line);border-radius:8px;
    color:var(--ink);padding:13px 14px;font-size:15px;font-family:inherit}
  #target:focus{outline:none;border-color:var(--blue)}
  button{background:var(--blue);color:#fff;border:0;border-radius:8px;padding:0 22px;font-size:15px;
    font-weight:600;cursor:pointer;font-family:inherit;white-space:nowrap}
  button:disabled{opacity:.5;cursor:default}
  .aup{display:flex;gap:9px;align-items:flex-start;margin-top:14px;font-size:13px;color:var(--mut)}
  .aup input{margin-top:3px}
  .msg{margin-top:16px;font-size:14px;color:var(--mut);min-height:20px}
  .result{margin-top:28px}
  .scorecard{display:flex;gap:18px;align-items:center;background:var(--panel);border:1px solid var(--line);
    border-radius:12px;padding:20px 22px;margin-bottom:18px}
  .grade{font-size:52px;font-weight:800;line-height:1;width:84px;height:84px;border-radius:14px;
    display:flex;align-items:center;justify-content:center;flex:0 0 auto;border:2px solid}
  .grade.A{color:var(--A);border-color:var(--A)} .grade.B{color:var(--B);border-color:var(--B)}
  .grade.C{color:var(--C);border-color:var(--C)} .grade.D{color:var(--D);border-color:var(--D)}
  .grade.F{color:var(--Fg);border-color:var(--Fg)}
  .scoremeta{flex:1;min-width:0}
  .scoremeta .u{font-size:13px;color:var(--mut);word-break:break-all;margin-bottom:8px}
  .sumrow{display:flex;gap:8px;flex-wrap:wrap}
  .chip{font-size:12px;font-weight:600;padding:4px 10px;border-radius:999px;border:1px solid var(--line)}
  .chip.high{color:var(--high);border-color:#3a1d22}
  .chip.medium{color:var(--medium);border-color:#3a2e18}
  .chip.low{color:var(--low);border-color:#1d2a3a}
  .chip.info{color:var(--info)}
  .tech{font-size:12px;color:var(--mut);margin-top:8px;word-break:break-word}
  .sec-h{font-size:13px;font-weight:700;color:var(--mut);letter-spacing:.03em;margin:22px 0 10px;text-transform:uppercase}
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
  .share{margin-top:14px;font-size:12px;color:#5a6577}
  .foot{margin-top:48px;font-size:12px;color:#5a6577;border-top:1px solid var(--line);padding-top:18px}
  .foot a{color:#5a6577}
</style>
</head>
<body>
<div class="wrap">
  <div class="brand">NIGHTOWL</div>
  <h1>내 웹사이트, 지금 안전할까요?</h1>
  <p class="sub">주소만 넣으면 공개 응답과 공개 OSINT(인증서 로그·DNS)를 분석해 보안 등급을 무료로 매깁니다. 로그인·설치 없이, 대상 서버엔 브라우저 방문 수준의 요청만 보냅니다.</p>

  <form id="scanForm">
    <div class="row">
      <input type="text" inputmode="url" id="target" placeholder="example.com" autocomplete="off" spellcheck="false" required>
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
    이 무료 점검은 공개된 HTTP 응답과 공개 OSINT(인증서 투명성 로그·DNS)만 분석하며 어떤 침입·변경도 하지 않습니다.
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
  go.disabled = true; msg.textContent = '점검 중입니다… (인증서 로그·DNS 조회 포함, 최대 15초)'; result.hidden = true; result.innerHTML = '';
  try {
    const r = await fetch('/api/scan?url=' + encodeURIComponent(target));
    const data = await r.json();
    if (!r.ok || data.error) { msg.textContent = data.error || '점검에 실패했습니다.'; go.disabled = false; return; }
    render(data);
    msg.textContent = '';
  } catch { msg.textContent = '점검에 실패했습니다. 잠시 후 다시 시도해 주세요.'; }
  go.disabled = false;
});

const esc = s => String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));

function render(data){
  const counts = data.counts || {high:0,medium:0,low:0,info:0};
  let html = '<div class="scorecard">';
  html += '<div class="grade '+esc(data.grade)+'">'+esc(data.grade)+'</div>';
  html += '<div class="scoremeta"><div class="u">'+esc(data.final_url)+'</div><div class="sumrow">';
  ['high','medium','low','info'].forEach(s => {
    if (counts[s]) html += '<span class="chip '+s+'">'+sevLabel[s]+' '+counts[s]+'</span>';
  });
  html += '</div>';
  if (data.tech && data.tech.length) html += '<div class="tech">식별된 스택: '+esc(data.tech.join(', '))+'</div>';
  html += '</div></div>';

  if (!data.findings.length) {
    html += '<div class="f info"><div class="t">기본 설정에서 눈에 띄는 문제가 없습니다</div>'
      + '<div class="d">공개 응답 기준으로는 양호합니다. 실제 취약점(인증·권한·인젝션)은 딥스캔에서 확인하세요.</div></div>';
  } else {
    // 심각도 높은 것부터. 섹션 헤더 한 번.
    html += '<div class="sec-h">발견된 항목 '+data.findings.length+'건</div>';
    data.findings.forEach(f => {
      html += '<div class="f '+f.severity+'"><div class="t"><span class="tag '+f.severity+'">'
        + sevLabel[f.severity] + '</span>' + esc(f.title) + '</div><div class="d">' + esc(f.detail) + '</div></div>';
    });
  }
  html += ctaHtml(counts);
  html += '<div class="share">점검: nightowlscan.com · 공개 응답/OSINT 기반 · 침입·변경 없음</div>';
  result.innerHTML = html;
  result.hidden = false;
  wireLead(data.final_url);
}

function ctaHtml(counts){
  const risky = (counts.high||0) + (counts.medium||0);
  const lead = risky > 0
    ? '위에서 <b>'+risky+'건</b>의 위험 신호가 보입니다. 실제로 악용 가능한지는 재현해봐야 압니다.'
    : '표면은 깨끗해 보여도, 실제로 털리는 지점은 인증·권한·로직에 숨어 있습니다.';
  return '<div class="cta"><h2>🔒 AI 딥스캔 — 여기서 멈추지 않습니다</h2>'
    + '<p>'+lead+'</p>'
    + '<ul><li>🔒 인증·권한 우회를 <b>실제로 재현</b>해 입증</li>'
    + '<li>🔒 인젝션·취약 로직을 공격 증거(PoC)와 함께 확인</li>'
    + '<li>🔒 발견된 취약 버전·노출 키의 <b>실제 악용 가능성</b> 판정</li>'
    + '<li>🔒 규제 대응용 PDF 보고서(증거 바인딩)</li></ul>'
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
