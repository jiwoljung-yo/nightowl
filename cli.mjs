#!/usr/bin/env node
// NIGHTOWL free scanner — CLI / GitHub Action entry.
// Scans a single URL (passive + public OSINT) and prints a security grade.
// Only use it on domains you own or are authorized to test.
//
// Usage:  node cli.mjs <url> [--min-grade C] [--json]
// Env:    NIGHTOWL_URL, NIGHTOWL_MIN_GRADE (used by the GitHub Action)

import { runScan } from "./src/worker.js";

const GRADE_RANK = { A: 5, B: 4, C: 3, D: 2, F: 1 };

function parse(argv) {
  const out = { url: "", minGrade: "", json: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--json") out.json = true;
    else if (a === "--min-grade") out.minGrade = (argv[++i] || "").toUpperCase();
    else if (!a.startsWith("-") && !out.url) out.url = a;
  }
  return out;
}

const args = parse(process.argv.slice(2));
const url = args.url || process.env.NIGHTOWL_URL || "";
const minGrade = (args.minGrade || process.env.NIGHTOWL_MIN_GRADE || "").toUpperCase();

if (!url) {
  console.error("usage: node cli.mjs <url> [--min-grade C] [--json]");
  process.exit(2);
}

const SEV_ICON = { high: "✗", medium: "!", low: "·", info: "i" };

try {
  const r = await runScan(url);
  if (args.json) {
    console.log(JSON.stringify(r, null, 2));
  } else {
    console.log(`\n  NIGHTOWL — ${r.final_url}`);
    console.log(`  Grade: ${r.grade}   (high ${r.counts.high} · medium ${r.counts.medium} · low ${r.counts.low} · info ${r.counts.info})`);
    if (r.tech.length) console.log(`  Stack: ${r.tech.join(", ")}`);
    console.log("");
    for (const f of r.findings) {
      console.log(`  [${SEV_ICON[f.severity] || "?"}] ${f.severity.toUpperCase().padEnd(6)} ${f.title}`);
    }
    console.log(`\n  Full exploit reproduction + PDF report: https://nightowlscan.com\n`);
  }
  if (minGrade && GRADE_RANK[minGrade]) {
    if ((GRADE_RANK[r.grade] || 0) < GRADE_RANK[minGrade]) {
      console.error(`::error::Security grade ${r.grade} is below required ${minGrade}`);
      process.exit(1);
    }
  }
} catch (e) {
  console.error("scan failed: " + (e && e.message ? e.message : e));
  process.exit(1);
}
