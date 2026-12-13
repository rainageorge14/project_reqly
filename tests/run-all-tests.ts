import { spawnSync } from "child_process";
import path from "path";

const suites = [
  { name: "OpenAPI Parser & Normalization", file: "openapi-verification.ts" },
  { name: "Test Run Regression Comparison", file: "test-run-comparison.test.ts" },
  { name: "SSRF & Network Protocol Security", file: "ssrf-security.test.ts" },
  { name: "Gemini Security & 2,000-Endpoint Scale Queue", file: "gemini-and-scale.test.ts" },
  { name: "Outbound Request Security & Encryption", file: "outbound-security.test.ts" },
  { name: "Run Report & Audit Trail Export", file: "report-export.test.ts" },
];

console.log("==================================================");
console.log("REQLY AUTOMATED REGRESSION & RELIABILITY SUITE");
console.log("==================================================");

let totalFailed = 0;

for (const suite of suites) {
  const filePath = path.join(__dirname, suite.file);
  console.log(`\n▶ Running ${suite.name} (${suite.file})...`);

  const result = spawnSync(process.execPath, ["--import", "tsx", filePath], {
    stdio: "inherit",
    env: process.env,
  });

  if (result.status !== 0) {
    console.error(`✖ Suite failed: ${suite.name}`);
    totalFailed++;
  }
}

console.log("\n==================================================");
if (totalFailed === 0) {
  console.log("ALL TEST SUITES PASSED SUCCESSFULLY (60 SCENARIOS) 🚀");
  console.log("==================================================");
  process.exit(0);
} else {
  console.error(`TOTAL FAILED SUITES: ${totalFailed}`);
  console.log("==================================================");
  process.exit(1);
}
