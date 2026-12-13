import { db } from "@/lib/db";
import { getProjectById } from "@/lib/services/project";
import { EnrichedTestRun, EnrichedTestResult } from "@/lib/services/test-run";
import { TestResultStatus, TestRunStatus } from "@prisma/client";
import {
  sanitizeEndpointForDisplay,
  sanitizeErrorMessage,
} from "@/lib/api-testing/security";

export type OutcomeClassification =
  | "REGRESSION" // Passed/Warning in base -> Failed/Error in target
  | "RECOVERY" // Failed/Error in base -> Passed in target
  | "STABLE_PASS" // Passed in both
  | "STABLE_FAIL" // Failed/Error in both
  | "MUTATED_WARNING" // Changed to or from Warning without outright failure
  | "UNCHANGED"; // Unchanged status

export interface TestRunComparisonMetadata {
  id: string;
  projectId: string;
  status: TestRunStatus;
  totalTests: number;
  passed: number;
  failed: number;
  warnings: number;
  durationMs: number;
  startedAt: string | null;
  completedAt: string | null;
  createdAt: string;
}

export interface TestComparisonItem {
  key: string;
  testCaseName: string;
  method: string;
  endpoint: string;
  expectedStatus: number;
  classification: OutcomeClassification;
  baseResult: {
    id: string;
    status: TestResultStatus;
    actualStatus: number | null;
    responseTime: number | null;
    error: string | null;
  };
  targetResult: {
    id: string;
    status: TestResultStatus;
    actualStatus: number | null;
    responseTime: number | null;
    error: string | null;
  };
  hasStatusCodeChange: boolean;
  statusCodeChange: {
    from: number | null;
    to: number | null;
  };
  latencyChange: {
    baseMs: number | null;
    targetMs: number | null;
    deltaMs: number | null;
    percentChange: number | null;
  };
}

export interface UnmatchedTestItem {
  key: string;
  sourceRunId: string;
  result: EnrichedTestResult;
  reason: "ONLY_IN_BASELINE" | "ONLY_IN_TARGET";
}

export interface AmbiguousMatchItem {
  key: string;
  countInBase: number;
  countInTarget: number;
  baseResultIds: string[];
  targetResultIds: string[];
  reason: string;
}

export interface TestRunComparisonSummary {
  totalMatched: number;
  regressions: number;
  recoveries: number;
  stablePassed: number;
  stableFailed: number;
  statusCodeMutations: number;
  unmatchedInBase: number;
  unmatchedInTarget: number;
  ambiguousCount: number;
  averageLatencyChangeMs: number | null;
}

export interface TestRunComparisonResult {
  projectId: string;
  baseRun: TestRunComparisonMetadata;
  targetRun: TestRunComparisonMetadata;
  summary: TestRunComparisonSummary;
  differences: {
    regressions: TestComparisonItem[];
    recoveries: TestComparisonItem[];
    statusCodeChanges: TestComparisonItem[];
    stable: TestComparisonItem[];
    unmatchedInBase: UnmatchedTestItem[];
    unmatchedInTarget: UnmatchedTestItem[];
    ambiguousMatches: AmbiguousMatchItem[];
  };
  notes: string[];
}

/**
 * Generates a deterministic composite key for reliable test matching across runs.
 * Does not rely on array positions or ephemeral cuid changes across test-generation runs.
 */
export function buildCompositeTestKey(result: {
  method: string;
  endpoint: string;
  testCaseName: string;
  expectedStatus?: number;
}): string {
  const method = result.method.toUpperCase().trim();
  const endpoint = result.endpoint.trim().toLowerCase();
  const name = result.testCaseName.trim();
  const expected = result.expectedStatus ?? "";
  return `${method} ${endpoint}::${name}::${expected}`;
}

/**
 * Compares two sets of enriched test results in memory.
 * Pure calculation function decoupled from database I/O for direct unit testing.
 */
export function computeTestRunComparison(
  baseRun: EnrichedTestRun,
  targetRun: EnrichedTestRun
): TestRunComparisonResult {
  const notes: string[] = [];

  // Data completeness sanity checks
  if (baseRun.status !== "COMPLETED" || targetRun.status !== "COMPLETED") {
    notes.push(
      "One or both test runs did not complete successfully. Comparison may include partial results."
    );
  }

  if (baseRun.results.length === 0 || targetRun.results.length === 0) {
    notes.push(
      "One or both runs contain zero persisted test results. Verify that test cases were executed."
    );
  }

  notes.push(
    "Response-time changes represent observed latency variations, not definitive proof of backend performance regression. Network conditions and server warmup may influence individual timings."
  );

  // Group base results by composite key
  const baseByKey = new Map<string, EnrichedTestResult[]>();
  for (const r of baseRun.results) {
    const key = buildCompositeTestKey(r);
    const existing = baseByKey.get(key) || [];
    existing.push(r);
    baseByKey.set(key, existing);
  }

  // Group target results by composite key
  const targetByKey = new Map<string, EnrichedTestResult[]>();
  for (const r of targetRun.results) {
    const key = buildCompositeTestKey(r);
    const existing = targetByKey.get(key) || [];
    existing.push(r);
    targetByKey.set(key, existing);
  }

  const allKeys = new Set([...baseByKey.keys(), ...targetByKey.keys()]);

  const regressions: TestComparisonItem[] = [];
  const recoveries: TestComparisonItem[] = [];
  const statusCodeChanges: TestComparisonItem[] = [];
  const stable: TestComparisonItem[] = [];
  const unmatchedInBase: UnmatchedTestItem[] = [];
  const unmatchedInTarget: UnmatchedTestItem[] = [];
  const ambiguousMatches: AmbiguousMatchItem[] = [];

  let latencySum = 0;
  let latencyComparableCount = 0;

  for (const key of allKeys) {
    const baseList = baseByKey.get(key);
    const targetList = targetByKey.get(key);

    // Case 1: Present in base, absent in target
    if (baseList && !targetList) {
      for (const item of baseList) {
        unmatchedInBase.push({
          key,
          sourceRunId: baseRun.id,
          result: item,
          reason: "ONLY_IN_BASELINE",
        });
      }
      continue;
    }

    // Case 2: Absent in base, present in target
    if (!baseList && targetList) {
      for (const item of targetList) {
        unmatchedInTarget.push({
          key,
          sourceRunId: targetRun.id,
          result: item,
          reason: "ONLY_IN_TARGET",
        });
      }
      continue;
    }

    // Case 3: Present in both, but ambiguous (duplicate keys in either run)
    if (baseList && targetList) {
      if (baseList.length > 1 || targetList.length > 1) {
        ambiguousMatches.push({
          key,
          countInBase: baseList.length,
          countInTarget: targetList.length,
          baseResultIds: baseList.map((b) => b.id),
          targetResultIds: targetList.map((t) => t.id),
          reason:
            "Multiple test cases share identical endpoint, HTTP method, and name. Ambiguous match safely excluded from regression calculations.",
        });
        continue;
      }

      // Case 4: Exactly one match in each run — valid comparison
      const b = baseList[0];
      const t = targetList[0];

      // Determine outcome classification
      const isBaseFailed = b.status === "FAILED" || b.status === "ERROR";
      const isTargetFailed = t.status === "FAILED" || t.status === "ERROR";
      const isBasePassed = b.status === "PASSED";
      const isTargetPassed = t.status === "PASSED";

      let classification: OutcomeClassification;
      if (!isBaseFailed && isTargetFailed) {
        classification = "REGRESSION";
      } else if (isBaseFailed && isTargetPassed) {
        classification = "RECOVERY";
      } else if (isBasePassed && isTargetPassed) {
        classification = "STABLE_PASS";
      } else if (isBaseFailed && isTargetFailed) {
        classification = "STABLE_FAIL";
      } else if (b.status === "WARNING" || t.status === "WARNING") {
        classification = "MUTATED_WARNING";
      } else {
        classification = "UNCHANGED";
      }

      // Latency calculation
      let deltaMs: number | null = null;
      let percentChange: number | null = null;
      if (b.responseTime !== null && t.responseTime !== null) {
        deltaMs = t.responseTime - b.responseTime;
        latencySum += deltaMs;
        latencyComparableCount++;
        if (b.responseTime > 0) {
          percentChange = Math.round((deltaMs / b.responseTime) * 100);
        }
      }

      const hasStatusCodeChange = b.actualStatus !== t.actualStatus;

      const comparisonItem: TestComparisonItem = {
        key,
        testCaseName: t.testCaseName,
        method: t.method,
        endpoint: t.endpoint,
        expectedStatus: t.expectedStatus,
        classification,
        baseResult: {
          id: b.id,
          status: b.status,
          actualStatus: b.actualStatus,
          responseTime: b.responseTime,
          error: b.error,
        },
        targetResult: {
          id: t.id,
          status: t.status,
          actualStatus: t.actualStatus,
          responseTime: t.responseTime,
          error: t.error,
        },
        hasStatusCodeChange,
        statusCodeChange: {
          from: b.actualStatus,
          to: t.actualStatus,
        },
        latencyChange: {
          baseMs: b.responseTime,
          targetMs: t.responseTime,
          deltaMs,
          percentChange,
        },
      };

      if (classification === "REGRESSION") {
        regressions.push(comparisonItem);
      } else if (classification === "RECOVERY") {
        recoveries.push(comparisonItem);
      } else {
        stable.push(comparisonItem);
      }

      if (hasStatusCodeChange) {
        statusCodeChanges.push(comparisonItem);
      }
    }
  }

  const totalMatched =
    regressions.length + recoveries.length + stable.length;

  const summary: TestRunComparisonSummary = {
    totalMatched,
    regressions: regressions.length,
    recoveries: recoveries.length,
    stablePassed: stable.filter((s) => s.classification === "STABLE_PASS").length,
    stableFailed: stable.filter((s) => s.classification === "STABLE_FAIL").length,
    statusCodeMutations: statusCodeChanges.length,
    unmatchedInBase: unmatchedInBase.length,
    unmatchedInTarget: unmatchedInTarget.length,
    ambiguousCount: ambiguousMatches.length,
    averageLatencyChangeMs:
      latencyComparableCount > 0
        ? Math.round(latencySum / latencyComparableCount)
        : null,
  };

  const toMetadata = (run: EnrichedTestRun): TestRunComparisonMetadata => ({
    id: run.id,
    projectId: run.projectId,
    status: run.status,
    totalTests: run.totalTests,
    passed: run.passed,
    failed: run.failed,
    warnings: run.warnings,
    durationMs: run.durationMs,
    startedAt: run.startedAt,
    completedAt: run.completedAt,
    createdAt: run.createdAt,
  });

  return {
    projectId: targetRun.projectId,
    baseRun: toMetadata(baseRun),
    targetRun: toMetadata(targetRun),
    summary,
    differences: {
      regressions,
      recoveries,
      statusCodeChanges,
      stable,
      unmatchedInBase,
      unmatchedInTarget,
      ambiguousMatches,
    },
    notes,
  };
}

/**
 * Loads two test runs from the database, enforces authorization and project bounds,
 * and executes a deterministic comparison.
 */
export async function compareProjectTestRuns(
  projectId: string,
  userId: string,
  baseRunId: string,
  targetRunId: string
): Promise<TestRunComparisonResult> {
  // 1. Verify project ownership on server
  const project = await getProjectById(projectId, userId);
  if (!project) {
    throw new Error("Project not found or unauthorized.");
  }

  // 2. Fetch both runs strictly within this project
  const runs = await db.testRun.findMany({
    where: {
      id: { in: [baseRunId, targetRunId] },
      projectId, // Strict project tenancy guard
    },
    include: {
      testResults: {
        include: {
          testCase: {
            select: {
              name: true,
              method: true,
              endpoint: true,
              expectedStatus: true,
            },
          },
        },
        orderBy: { createdAt: "asc" },
      },
    },
  });

  const baseDbRun = runs.find((r) => r.id === baseRunId);
  const targetDbRun = runs.find((r) => r.id === targetRunId);

  if (!baseDbRun) {
    throw new Error(`Baseline test run "${baseRunId}" not found in this project.`);
  }
  if (!targetDbRun) {
    throw new Error(`Comparison test run "${targetRunId}" not found in this project.`);
  }

  const formatDbRun = (r: typeof baseDbRun): EnrichedTestRun => {
    const durationMs =
      r.startedAt && r.completedAt
        ? Math.max(0, r.completedAt.getTime() - r.startedAt.getTime())
        : 0;

    const results: EnrichedTestResult[] = r.testResults.map((tr) => ({
      id: tr.id,
      runId: tr.runId,
      testCaseId: tr.testCaseId,
      testCaseName: tr.testCase?.name || "Test Case",
      method: tr.testCase?.method || "GET",
      endpoint: sanitizeEndpointForDisplay(tr.testCase?.endpoint || ""),
      expectedStatus: tr.testCase?.expectedStatus || 200,
      status: tr.status,
      actualStatus: tr.actualStatus,
      responseTime: tr.responseTime,
      error: tr.error ? sanitizeErrorMessage(tr.error) : null,
      createdAt: tr.createdAt.toISOString(),
    }));

    return {
      id: r.id,
      projectId: r.projectId,
      status: r.status,
      totalTests: r.totalTests,
      passed: r.passed,
      failed: r.failed,
      warnings: r.warnings,
      durationMs,
      startedAt: r.startedAt ? r.startedAt.toISOString() : null,
      completedAt: r.completedAt ? r.completedAt.toISOString() : null,
      createdAt: r.createdAt.toISOString(),
      results,
    };
  };

  const baseEnriched = formatDbRun(baseDbRun);
  const targetEnriched = formatDbRun(targetDbRun);

  return computeTestRunComparison(baseEnriched, targetEnriched);
}
