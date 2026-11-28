import assert from "assert";
import {
  computeTestRunComparison,
  buildCompositeTestKey,
} from "../lib/services/test-run-comparison";
import { EnrichedTestRun, EnrichedTestResult } from "../lib/services/test-run";

function createMockResult(overrides: Partial<EnrichedTestResult>): EnrichedTestResult {
  return {
    id: `res-${Math.random().toString(36).substring(7)}`,
    runId: "run-1",
    testCaseId: `tc-${Math.random().toString(36).substring(7)}`,
    testCaseName: "Get Pet By ID",
    method: "GET",
    endpoint: "/pets/{id}",
    expectedStatus: 200,
    status: "PASSED",
    actualStatus: 200,
    responseTime: 120,
    error: null,
    createdAt: new Date().toISOString(),
    ...overrides,
  };
}

function createMockRun(overrides: Partial<EnrichedTestRun>): EnrichedTestRun {
  return {
    id: "run-base",
    projectId: "proj-1",
    status: "COMPLETED",
    totalTests: 1,
    passed: 1,
    failed: 0,
    warnings: 0,
    durationMs: 300,
    startedAt: new Date().toISOString(),
    completedAt: new Date().toISOString(),
    createdAt: new Date().toISOString(),
    results: [],
    ...overrides,
  };
}

export function runComparisonTests() {
  console.log("==================================================");
  console.log("RUNNING TEST RUN COMPARISON SUITE");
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

  // 1. Composite key generation
  test("1. Composite key is deterministic and case-insensitive on method/path", () => {
    const k1 = buildCompositeTestKey({
      method: "get",
      endpoint: "/api/users/{id} ",
      testCaseName: "Valid ID returns user",
      expectedStatus: 200,
    });
    const k2 = buildCompositeTestKey({
      method: "GET",
      endpoint: "/api/users/{id}",
      testCaseName: "Valid ID returns user",
      expectedStatus: 200,
    });
    assert.strictEqual(k1, k2);
    assert.strictEqual(k1, "GET /api/users/{id}::Valid ID returns user::200");
  });

  // 2. Identical runs comparison
  test("2. Identical runs produce zero regressions and zero recoveries", () => {
    const r1 = createMockResult({
      testCaseName: "Get Users",
      method: "GET",
      endpoint: "/users",
      status: "PASSED",
      actualStatus: 200,
      responseTime: 100,
    });
    const runA = createMockRun({ id: "run-a", results: [r1] });
    const runB = createMockRun({ id: "run-b", results: [r1] });

    const comp = computeTestRunComparison(runA, runB);
    assert.strictEqual(comp.summary.totalMatched, 1);
    assert.strictEqual(comp.summary.regressions, 0);
    assert.strictEqual(comp.summary.recoveries, 0);
    assert.strictEqual(comp.summary.stablePassed, 1);
    assert.strictEqual(comp.summary.statusCodeMutations, 0);
    assert.strictEqual(comp.summary.averageLatencyChangeMs, 0);
  });

  // 3. Regression detection (Passed -> Failed)
  test("3. Identifies newly failing tests (Regressions)", () => {
    const baseRes = createMockResult({
      testCaseName: "Create Pet",
      method: "POST",
      endpoint: "/pets",
      status: "PASSED",
      actualStatus: 201,
      expectedStatus: 201,
      responseTime: 150,
    });
    const targetRes = createMockResult({
      testCaseName: "Create Pet",
      method: "POST",
      endpoint: "/pets",
      status: "FAILED",
      actualStatus: 500,
      expectedStatus: 201,
      responseTime: 200,
      error: "Internal Server Error",
    });

    const runA = createMockRun({ id: "run-a", results: [baseRes] });
    const runB = createMockRun({ id: "run-b", results: [targetRes] });

    const comp = computeTestRunComparison(runA, runB);
    assert.strictEqual(comp.summary.regressions, 1);
    assert.strictEqual(comp.summary.recoveries, 0);
    assert.strictEqual(comp.differences.regressions.length, 1);
    assert.strictEqual(comp.differences.regressions[0].classification, "REGRESSION");
    assert.strictEqual(comp.differences.regressions[0].hasStatusCodeChange, true);
    assert.strictEqual(comp.differences.regressions[0].statusCodeChange.from, 201);
    assert.strictEqual(comp.differences.regressions[0].statusCodeChange.to, 500);
    assert.strictEqual(comp.differences.regressions[0].latencyChange.deltaMs, 50);
  });

  // 4. Recovery detection (Failed -> Passed)
  test("4. Identifies recovered tests from failure to success", () => {
    const baseRes = createMockResult({
      testCaseName: "Delete Pet",
      method: "DELETE",
      endpoint: "/pets/1",
      status: "FAILED",
      actualStatus: 403,
      error: "Forbidden",
    });
    const targetRes = createMockResult({
      testCaseName: "Delete Pet",
      method: "DELETE",
      endpoint: "/pets/1",
      status: "PASSED",
      actualStatus: 204,
      error: null,
    });

    const runA = createMockRun({ id: "run-a", results: [baseRes] });
    const runB = createMockRun({ id: "run-b", results: [targetRes] });

    const comp = computeTestRunComparison(runA, runB);
    assert.strictEqual(comp.summary.recoveries, 1);
    assert.strictEqual(comp.summary.regressions, 0);
    assert.strictEqual(comp.differences.recoveries.length, 1);
    assert.strictEqual(comp.differences.recoveries[0].classification, "RECOVERY");
  });

  // 5. Changed status codes with stable pass
  test("5. Tracks HTTP status code mutations between runs", () => {
    const baseRes = createMockResult({
      testCaseName: "Get Status",
      method: "GET",
      endpoint: "/status",
      actualStatus: 200,
    });
    const targetRes = createMockResult({
      testCaseName: "Get Status",
      method: "GET",
      endpoint: "/status",
      actualStatus: 204,
    });

    const comp = computeTestRunComparison(
      createMockRun({ results: [baseRes] }),
      createMockRun({ results: [targetRes] })
    );

    assert.strictEqual(comp.summary.statusCodeMutations, 1);
    assert.strictEqual(comp.differences.statusCodeChanges[0].hasStatusCodeChange, true);
    assert.strictEqual(comp.differences.statusCodeChanges[0].statusCodeChange.from, 200);
    assert.strictEqual(comp.differences.statusCodeChanges[0].statusCodeChange.to, 204);
  });

  // 6. Response time differences calculation
  test("6. Computes exact response-time delta and percentage change", () => {
    const baseRes = createMockResult({ responseTime: 200 });
    const targetRes = createMockResult({ responseTime: 250 });

    const comp = computeTestRunComparison(
      createMockRun({ results: [baseRes] }),
      createMockRun({ results: [targetRes] })
    );

    const lat = comp.differences.stable[0].latencyChange;
    assert.strictEqual(lat.baseMs, 200);
    assert.strictEqual(lat.targetMs, 250);
    assert.strictEqual(lat.deltaMs, 50);
    assert.strictEqual(lat.percentChange, 25);
    assert.strictEqual(comp.summary.averageLatencyChangeMs, 50);
  });

  // 7. Different test sets (unmatched in base and target)
  test("7. Handles different test sets without treating additions/removals as regressions", () => {
    const rBaseOnly = createMockResult({
      testCaseName: "Legacy Auth Test",
      method: "POST",
      endpoint: "/auth/legacy",
    });
    const rCommon = createMockResult({
      testCaseName: "Health Check",
      method: "GET",
      endpoint: "/health",
    });
    const rTargetOnly = createMockResult({
      testCaseName: "OAuth2 Token",
      method: "POST",
      endpoint: "/oauth/token",
    });

    const runA = createMockRun({ results: [rBaseOnly, rCommon] });
    const runB = createMockRun({ results: [rCommon, rTargetOnly] });

    const comp = computeTestRunComparison(runA, runB);
    assert.strictEqual(comp.summary.totalMatched, 1);
    assert.strictEqual(comp.summary.unmatchedInBase, 1);
    assert.strictEqual(comp.summary.unmatchedInTarget, 1);
    assert.strictEqual(comp.differences.unmatchedInBase[0].reason, "ONLY_IN_BASELINE");
    assert.strictEqual(comp.differences.unmatchedInTarget[0].reason, "ONLY_IN_TARGET");
  });

  // 8. Ambiguous / Duplicate test identity handling
  test("8. Flags duplicate composite identities as ambiguous rather than guessing", () => {
    const dup1 = createMockResult({
      testCaseName: "Duplicate Test Name",
      method: "GET",
      endpoint: "/dup",
    });
    const dup2 = createMockResult({
      testCaseName: "Duplicate Test Name",
      method: "GET",
      endpoint: "/dup",
    });

    const runA = createMockRun({ results: [dup1, dup2] });
    const runB = createMockRun({ results: [dup1] });

    const comp = computeTestRunComparison(runA, runB);
    assert.strictEqual(comp.summary.ambiguousCount, 1);
    assert.strictEqual(comp.summary.totalMatched, 0);
    assert.strictEqual(comp.differences.ambiguousMatches[0].countInBase, 2);
    assert.strictEqual(comp.differences.ambiguousMatches[0].countInTarget, 1);
  });

  // 9. Missing and incomplete historical data handling
  test("9. Detects incomplete runs and empty suites with transparent notes", () => {
    const emptyRun = createMockRun({ status: "RUNNING", results: [] });
    const normalRun = createMockRun({ results: [createMockResult({})] });

    const comp = computeTestRunComparison(emptyRun, normalRun);
    assert.strictEqual(comp.summary.totalMatched, 0);
    assert.strictEqual(
      comp.notes.some((n) => n.includes("did not complete successfully")),
      true
    );
    assert.strictEqual(
      comp.notes.some((n) => n.includes("zero persisted test results")),
      true
    );
  });

  console.log("==================================================");
  console.log(`TOTAL: ${passed + failed} | PASSED: ${passed} | FAILED: ${failed}`);
  console.log("==================================================");

  if (failed > 0) {
    process.exit(1);
  }
}

// Direct execution support
if (process.argv[1]?.endsWith("test-run-comparison.test.ts")) {
  runComparisonTests();
}
