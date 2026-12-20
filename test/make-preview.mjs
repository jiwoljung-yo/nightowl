// 샘플 결과가 렌더된 정적 미리보기 HTML 생성(API 없이 눈으로 확인용).
import { PAGE } from "../src/worker.js";
import { writeFileSync } from "node:fs";

const sample = {
  final_url: "https://shop.example.com/",
  findings: [
    { check: "tls", severity: "high", title: "인증서 만료됨", detail: "서버 인증서가 2026-11-30에 만료되었습니다. (딥스캔 예시 항목)" },
    { check: "headers", severity: "medium", title: "HSTS 헤더 없음", detail: "Strict-Transport-Security가 없습니다. 최초 접속·다운그레이드 공격 시 평문 노출 위험이 있습니다." },
    { check: "headers", severity: "medium", title: "CSP 없음", detail: "Content-Security-Policy가 없습니다. XSS·데이터 인젝션 완화 장치가 비어 있습니다." },
    { check: "cookies", severity: "medium", title: "쿠키 Secure 속성 없음", detail: "쿠키 \"session\"에 Secure 속성이 없어 평문 HTTP로 전송될 수 있습니다." },
    { check: "disclosure", severity: "low", title: "Server 버전 노출", detail: "Server 헤더가 소프트웨어/버전을 노출합니다: \"nginx/1.18.0\"" },
    { check: "wellknown", severity: "info", title: "security.txt 없음", detail: "/.well-known/security.txt가 없습니다. 취약점 신고 창구 공개를 권장합니다(RFC 9116)." },
  ],
};

const inject = `<script>window.addEventListener('DOMContentLoaded',()=>{render(${JSON.stringify(sample)});document.getElementById('target').value='shop.example.com';document.getElementById('aup').checked=true;});</script>`;
const html = PAGE.replace("</body>", inject + "\n</body>");
const out = new URL("../preview.html", import.meta.url);
writeFileSync(out, html);
console.log("wrote " + out.pathname);
