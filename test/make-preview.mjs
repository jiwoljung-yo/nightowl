// 샘플 결과가 렌더된 정적 미리보기 HTML 생성(API 없이 눈으로 확인용).
// Show HN 방문자가 보게 될 "취약 사이트" 결과를 재현한다.
import { PAGE } from "../src/worker.js";
import { writeFileSync } from "node:fs";

const findings = [
  { check: "secret", severity: "high", title: "Stripe 비밀키 노출 의심", detail: "Stripe 라이브 비밀키(sk_live_…) 형식 문자열이 클라이언트 소스에 있습니다. 노출 시 결제 조작이 가능합니다. 즉시 회수하세요." },
  { check: "cve", severity: "medium", title: "jQuery 1.8.3 — 알려진 취약점 (CVE-2020-11022 / CVE-2020-11023)", detail: "jQuery 3.5.0 미만에는 htmlPrefilter를 통한 XSS 취약점이 있습니다. 3.5+로 업데이트하세요." },
  { check: "osint", severity: "medium", title: "서브도메인 14개 공개 노출", detail: "인증서 투명성 로그에서 example.com의 서브도메인 14개가 공개 확인됩니다(대상 서버 무접촉 OSINT). 예: admin.example.com, api.example.com, shop.example.com, staging.example.com 외. ⚠️ 이 중 비공개로 보이는 환경이 노출되어 있습니다: admin.example.com, staging.example.com. 운영 외 환경은 공개 인터넷에서 접근을 차단하세요." },
  { check: "email", severity: "medium", title: "이메일 스푸핑 방어 없음(DMARC 미설정)", detail: "example.com 도메인에 DMARC 레코드가 없습니다. 누구나 이 도메인을 발신자로 위장한 피싱 메일을 보낼 수 있습니다. _dmarc TXT 레코드를 설정하세요." },
  { check: "headers", severity: "medium", title: "CSP 없음", detail: "Content-Security-Policy가 없습니다. XSS·데이터 인젝션 완화 장치가 비어 있습니다." },
  { check: "cookies", severity: "medium", title: "쿠키 Secure 속성 없음", detail: "쿠키 \"session\"에 Secure 속성이 없어 평문 HTTP로 전송될 수 있습니다." },
  { check: "disclosure", severity: "low", title: "소스맵 노출 의심", detail: "JavaScript 소스맵(.js.map) 참조가 있습니다. 원본 소스코드·주석이 복원될 수 있으니 운영 배포에서 제외하세요." },
  { check: "disclosure", severity: "low", title: "Server 버전 노출", detail: "Server 헤더가 소프트웨어/버전을 노출합니다: \"nginx/1.18.0\"" },
  { check: "tech", severity: "info", title: "기술 스택 식별됨", detail: "공개 응답에서 다음 기술이 식별되었습니다: nginx 1.18.0, PHP 7.4.3, WordPress 5.1, jQuery 1.8.3. 공격자는 스택별 알려진 취약점부터 노립니다." },
  { check: "wellknown", severity: "info", title: "security.txt 없음", detail: "/.well-known/security.txt가 없습니다. 취약점 신고 창구 공개를 권장합니다(RFC 9116)." },
];
const counts = { high: 0, medium: 0, low: 0, info: 0 };
for (const f of findings) counts[f.severity]++;

const sample = {
  final_url: "https://shop.example.com/",
  grade: "F",
  counts,
  tech: ["nginx 1.18.0", "PHP 7.4.3", "WordPress 5.1", "jQuery 1.8.3"],
  findings,
};

const inject = `<script>window.addEventListener('DOMContentLoaded',()=>{render(${JSON.stringify(sample)});document.getElementById('target').value='shop.example.com';document.getElementById('aup').checked=true;});</script>`;
const html = PAGE.replace("</body>", inject + "\n</body>");
const out = new URL("../preview.html", import.meta.url);
writeFileSync(out, html);
console.log("wrote " + out.pathname);
