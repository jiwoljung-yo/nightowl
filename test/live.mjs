import { runScan } from "../src/worker.js";
for (const site of process.argv.slice(2).length ? process.argv.slice(2) : ["nightowlscan.com", "example.com"]) {
  try {
    const r = await runScan(site);
    console.log("\n=== " + site + " -> " + r.final_url + " (" + r.findings.length + " findings) ===");
    for (const f of r.findings) console.log("  [" + f.severity + "] " + f.title + " — " + f.detail);
  } catch (e) { console.log("\n=== " + site + " ERROR: " + e.message); }
}
