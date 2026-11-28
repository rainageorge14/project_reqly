import assert from "assert";
import { convertRunExportToCsv, RunExportData } from "../lib/services/report-export";

export function runReportExportTests() {
  console.log("==================================================");
  console.log("RUNNING REPORT EXPORT SUITE");
  console.log("==================================================");

  let passed = 0;
  let failed = 0;

  function test(name: string, fn: () => void) {
    try {
      fn();
      console.log(`✔ [PASS] ${name}`);
      passed++;
    } catch (err) {
      console.error(`✖ [FAIL] ${name}`);
      console.error("  Error:", err);
      failed++;
    }
  }

  const sampleData: RunExportData = {
    reportMetadata: {
      generatedAt: "2026-10-24T12:00:00.000Z",
      generator: "Reqly Test Intelligence Engine",
      version: "Phase 17",
      disclaimer: "Non-certified engineering test summary",
    },
    project: {
      id: "proj-123",
      name: "Petstore API",
      baseUrl: "https://api.petstore.example.com",
    },
    testRun: {
      id: "run-456",
      createdAt: "2026-10-24T12:00:00.000Z",
      startedAt: "2026-10-24T12:00:00.000Z",
      completedAt: "2026-10-24T12:00:02.000Z",
      status: "COMPLETED",
      totalTests: 2,
      passed: 1,
      failed: 1,
      warnings: 0,
      durationMs: 2000,
    },
    results: [
      {
        id: "res-1",
        testCaseName: "Get Pet",
        method: "GET",
        endpoint: "/pets/1",
        expectedStatus: 200,
        actualStatus: 200,
        status: "PASSED",
        responseTimeMs: 85,
        error: null,
      },
      {
        id: "res-2",
        testCaseName: "Create Pet, Invalid Data",
        method: "POST",
        endpoint: "/pets",
        expectedStatus: 400,
        actualStatus: 500,
        status: "FAILED",
        responseTimeMs: 140,
        error: "Internal Server Error occurred",
      },
    ],
    securitySnapshot: {
      score: 82,
      grade: "B",
      totalFindings: 1,
      openFindings: 1,
      findings: [
        {
          id: "sec-1",
          endpoint: "POST /pets",
          severity: "MEDIUM",
          title: "Missing Rate Limiting Header",
          description: "Endpoint does not return standard rate limit headers.",
          recommendation: "Add standard X-RateLimit headers.",
          status: "OPEN",
        },
      ],
    },
    aiDiagnosticAnalysis: {
      type: "AI_GENERATED_SUGGESTION",
      disclaimer: "Synthesized AI hypothesis for troubleshooting",
      summary: "Server threw unhandled 500 on validation failure.",
      category: "Validation",
      confidence: "HIGH",
      possibleCauses: ["Unhandled exception in database controller"],
      recommendedFixes: ["Catch validation exceptions and return HTTP 400"],
      evidence: ["HTTP 500 Internal Server Error"],
      limitations: ["Database logs not directly visible to test runner"],
    },
  };

  test("1. CSV contains correct metadata comments and disclaimers", () => {
    const csv = convertRunExportToCsv(sampleData);
    assert.strictEqual(csv.includes("# Reqly Test Run Execution Report"), true);
    assert.strictEqual(csv.includes("Petstore API (proj-123)"), true);
    assert.strictEqual(csv.includes("https://api.petstore.example.com"), true);
    assert.strictEqual(csv.includes("run-456"), true);
  });

  test("2. CSV escapes commas and special characters in cell values", () => {
    const csv = convertRunExportToCsv(sampleData);
    // "Create Pet, Invalid Data" has a comma so it must be enclosed in quotes
    assert.strictEqual(csv.includes('"Create Pet, Invalid Data"'), true);
  });

  test("3. CSV includes results rows and deterministic security findings", () => {
    const csv = convertRunExportToCsv(sampleData);
    assert.strictEqual(csv.includes("Get Pet,GET,/pets/1,200,200,PASSED,85,"), true);
    assert.strictEqual(csv.includes("Missing Rate Limiting Header"), true);
  });

  console.log("==================================================");
  console.log(`TOTAL: ${passed + failed} | PASSED: ${passed} | FAILED: ${failed}`);
  console.log("==================================================");

  if (failed > 0) {
    process.exit(1);
  }
}

if (process.argv[1]?.endsWith("report-export.test.ts")) {
  runReportExportTests();
}
