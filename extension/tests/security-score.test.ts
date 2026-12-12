import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import {
  SECURITY_SCORING_POLICY,
  calculateObservedSecurityScore,
  calculateSecurityCoverage,
} from "../src/services/security-score";
import {
  SecurityCheckCategory,
  SecurityCheckExecutionResult,
  SecurityConfidence,
  SecurityEvidenceCode,
  SecurityFinding,
  SecurityScanSummary,
  SecuritySeverity,
} from "../src/types/security";

function makeCheckResult(
  index: number,
  overrides: Partial<SecurityCheckExecutionResult> = {}
): SecurityCheckExecutionResult {
  return {
    planId: `secp_${index}`,
    checkId: "validation.negative-contract",
    category: "input-validation",
    endpointId: `ep_${index}`,
    method: "GET",
    pathTemplate: `/api/resource-${index}`,
    outcome: "passed",
    executedNetworkRequest: true,
    conclusive: true,
    evidenceCodes: ["VALIDATION_4XX_OBSERVED"],
    observations: [],
    findingIds: [],
    httpStatus: 400,
    durationMs: 5,
    note: "OK",
    ...overrides,
  };
}

function makeFinding(
  id: string,
  severity: SecuritySeverity,
  confidence: SecurityConfidence,
  overrides: Partial<SecurityFinding> = {}
): SecurityFinding {
  return {
    findingId: id,
    endpointId: "ep_1",
    endpointPath: "/api/resource-1",
    method: "GET",
    checkId: "auth.missing-credentials",
    category: "authentication",
    outcome: "finding",
    severity,
    confidence,
    evidenceCode: "UNAUTHENTICATED_2XX_OBSERVED",
    observations: [{ code: "UNAUTHENTICATED_2XX_OBSERVED", count: 1 }],
    httpStatus: 200,
    explanation: "Static explanation",
    recommendation: "Static recommendation",
    localDevContext: "Local dev context",
    timestamp: "2026-12-10T10:00:00.000Z",
    ...overrides,
  };
}

function makeScanSummary(
  results: SecurityCheckExecutionResult[],
  findings: SecurityFinding[],
  overrides: Partial<SecurityScanSummary> = {}
): SecurityScanSummary {
  const passed = results.filter((r) => r.outcome === "passed").length;
  const checksWithFindings = results.filter((r) => r.outcome === "finding").length;
  const inconclusive = results.filter((r) => r.outcome === "inconclusive").length;
  const untested = results.filter((r) => r.outcome === "untested").length;
  const skipped = results.filter((r) => r.outcome === "skipped").length;
  const notApplicable = results.filter((r) => r.outcome === "not-applicable").length;
  const cancelled = results.filter((r) => r.outcome === "cancelled").length;
  const errors = results.filter((r) => r.outcome === "error").length;
  const executed = results.filter(
    (r) =>
      r.executedNetworkRequest ||
      r.outcome === "passed" ||
      r.outcome === "finding" ||
      r.outcome === "inconclusive" ||
      r.outcome === "error"
  ).length;
  const conclusive = results.filter(
    (r) =>
      r.conclusive &&
      r.outcome !== "not-applicable" &&
      r.outcome !== "skipped" &&
      r.outcome !== "untested" &&
      r.outcome !== "cancelled" &&
      r.outcome !== "error" &&
      r.confidence !== "suspected"
  ).length;

  return {
    scanId: "scan_test_001",
    scope: "workspace",
    workspaceId: "ws-1",
    workspaceFolder: "/workspace/api",
    targetOrigin: "http://localhost:3000",
    baseUrl: "http://localhost:3000",
    status: "completed",
    startedAt: "2026-12-10T10:00:00.000Z",
    completedAt: "2026-12-10T10:00:05.000Z",
    durationMs: 5000,
    allowMutatingMethods: false,
    planTruncated: false,
    budgetTruncated: false,
    scopeUnknown: false,
    httpRequestsUsed: executed,
    httpRequestBudget: 100,
    counts: {
      candidateChecks: results.length,
      planned: results.length,
      omittedDueToLimits: 0,
      applicable: results.length - notApplicable,
      executed,
      conclusive,
      passed,
      findings: checksWithFindings,
      checksWithFindings,
      uniqueFindings: new Set(findings.map((f) => f.findingId)).size,
      inconclusive,
      untested,
      skipped,
      notApplicable,
      cancelled,
      errors,
    },
    results,
    findings,
    diagnostics: [],
    ...overrides,
  };
}

describe("Security Coverage & Explainable Scoring Engine (Phase 3E)", () => {
  it("returns unscanned withholding state cleanly when no scan has been run", () => {
    const score = calculateObservedSecurityScore(null);
    assert.equal(score.status, "unscanned");
    assert.equal(score.score, null);
    assert.deepEqual(score.withholdingReasons, ["UNSCANNED"]);
    assert.equal(score.coverage.conclusiveCoveragePercent, null);
    assert.equal(score.coverage.untestedCategories.length, 6);
    assert.equal("grade" in score, false);
  });

  it("withholds score when applicable checks = 0, conclusive checks = 0, inconclusive, or untested", () => {
    const noApplicable = calculateObservedSecurityScore(
      makeScanSummary(
        [makeCheckResult(1, { outcome: "not-applicable", category: "tls-transport" })],
        []
      )
    );
    assert.equal(noApplicable.score, null);
    assert.ok(noApplicable.withholdingReasons.includes("NO_APPLICABLE_CHECKS"));

    const allInconclusive = calculateObservedSecurityScore(
      makeScanSummary(
        Array.from({ length: 6 }, (_, i) =>
          makeCheckResult(i, { outcome: "inconclusive", conclusive: false })
        ),
        []
      )
    );
    assert.equal(allInconclusive.score, null);
    assert.equal(allInconclusive.coverage.conclusiveChecks, 0);
    assert.equal(allInconclusive.coverage.attemptedChecks, 6);
    assert.equal(allInconclusive.coverage.conclusiveCoveragePercent, 0);
    assert.equal(allInconclusive.coverage.attemptedCoveragePercent, 100);
    assert.ok(allInconclusive.withholdingReasons.includes("NO_CONCLUSIVE_CHECKS"));

    const allUntested = calculateObservedSecurityScore(
      makeScanSummary(
        [makeCheckResult(1, { outcome: "untested", executedNetworkRequest: false, conclusive: false, category: "authorization" })],
        []
      )
    );
    assert.equal(allUntested.score, null);
    assert.ok(allUntested.untestedCategories.includes("authorization"));
  });

  it("withholds score below 70% conclusive coverage, below 5 conclusive checks, on truncated/cancelled scans, and unknown scope", () => {
    // 4 conclusive < minConclusiveChecks (5) even though 100% coverage!
    const tooFewConclusive = calculateObservedSecurityScore(
      makeScanSummary(
        Array.from({ length: 4 }, (_, i) => makeCheckResult(i)),
        []
      )
    );
    assert.equal(tooFewConclusive.score, null);
    assert.ok(tooFewConclusive.withholdingReasons.includes("MIN_CONCLUSIVE_CHECKS_NOT_MET"));

    // 5 conclusive out of 10 applicable = 50% < 70% threshold
    const belowThreshold = calculateObservedSecurityScore(
      makeScanSummary(
        [
          ...Array.from({ length: 5 }, (_, i) => makeCheckResult(i)),
          ...Array.from({ length: 5 }, (_, i) =>
            makeCheckResult(i + 5, { outcome: "skipped", executedNetworkRequest: false, conclusive: false })
          ),
        ],
        []
      )
    );
    assert.equal(belowThreshold.score, null);
    assert.equal(belowThreshold.coverage.conclusiveCoveragePercent, 50);
    assert.ok(belowThreshold.withholdingReasons.includes("COVERAGE_BELOW_THRESHOLD"));

    // Truncated plan / budget cannot return 100% coverage or a final score
    const truncated = calculateObservedSecurityScore(
      makeScanSummary(
        Array.from({ length: 6 }, (_, i) => makeCheckResult(i)),
        [],
        { planTruncated: true, status: "limit-reached" }
      )
    );
    assert.equal(truncated.score, null);
    assert.ok((truncated.coverage.conclusiveCoveragePercent ?? 0) < 100);
    assert.ok(truncated.withholdingReasons.includes("SCAN_TRUNCATED"));

    // Cancelled scan withholds score
    const cancelled = calculateObservedSecurityScore(
      makeScanSummary(
        Array.from({ length: 6 }, (_, i) => makeCheckResult(i)),
        [],
        { status: "cancelled" }
      )
    );
    assert.equal(cancelled.score, null);
    assert.ok(cancelled.withholdingReasons.includes("SCAN_CANCELLED"));

    // Unknown candidate scope withholds score
    const unknownScope = calculateObservedSecurityScore(
      makeScanSummary(
        Array.from({ length: 6 }, (_, i) => makeCheckResult(i)),
        [],
        { scopeUnknown: true }
      )
    );
    assert.equal(unknownScope.score, null);
    assert.ok(unknownScope.withholdingReasons.includes("UNKNOWN_CANDIDATE_SCOPE"));
  });

  it("distinguishes single-check multi-findings vs multi-check deduplicated findings and suspected checks from conclusive coverage", () => {
    const f1 = makeFinding("secf_shared", "medium", "confirmed", {
      category: "security-headers",
      checkId: "headers.transport-and-cors",
      evidenceCode: "MISSING_X_CONTENT_TYPE_OPTIONS",
    });
    const f2 = makeFinding("secf_second", "low", "confirmed", {
      category: "security-headers",
      checkId: "headers.transport-and-cors",
      evidenceCode: "SENSITIVE_CACHE_CONTROL_WEAK",
    });

    const scan = makeScanSummary(
      [
        // Single check producing 2 findings
        makeCheckResult(1, {
          outcome: "finding",
          category: "security-headers",
          findingIds: [f1.findingId, f2.findingId],
          confidence: "confirmed",
          conclusive: true,
        }),
        // Suspected check producing 1 finding -> MUST NOT count as conclusive check!
        makeCheckResult(2, {
          outcome: "finding",
          category: "authentication",
          findingIds: [f1.findingId],
          confidence: "suspected",
          conclusive: false,
        }),
      ],
      [f1, f2, f1] // duplicate f1 in list
    );

    const coverage = calculateSecurityCoverage(scan);
    assert.equal(coverage.checksWithFindings, 2);
    assert.equal(coverage.uniqueFindingsCount, 2);
    assert.equal(coverage.conclusiveChecks, 1);
  });

  it("applies exact versioned weights, excludes informational findings, deduplicates, calibrates local TLS, clamps to [0, 100], and keeps untested limitations", () => {
    assert.equal(SECURITY_SCORING_POLICY.version, "1.0.0");

    const results: SecurityCheckExecutionResult[] = [
      makeCheckResult(1, { category: "authentication" }),
      makeCheckResult(2, { category: "authentication" }),
      makeCheckResult(3, { category: "input-validation" }),
      makeCheckResult(4, { category: "error-disclosure" }),
      makeCheckResult(5, {
        category: "security-headers",
        outcome: "finding",
        confidence: "confirmed",
        severity: "medium",
        conclusive: true,
      }),
      makeCheckResult(6, {
        category: "tls-transport",
        outcome: "finding",
        confidence: "confirmed",
        severity: "low",
        conclusive: true,
      }),
      // Deferred authorization remains visibly untested -> 6/7 conclusive = 85.71% (>= 70% & >= 5 conclusive)
      makeCheckResult(7, {
        category: "authorization",
        outcome: "untested",
        executedNetworkRequest: false,
        conclusive: false,
      }),
    ];

    const findings: SecurityFinding[] = [
      makeFinding("secf_confirmed_med", "medium", "confirmed", {
        category: "security-headers",
        checkId: "headers.transport-and-cors",
        evidenceCode: "MISSING_X_CONTENT_TYPE_OPTIONS",
      }), // -8
      makeFinding("secf_suspected_high", "high", "suspected", {
        category: "authentication",
        checkId: "auth.missing-credentials",
        evidenceCode: "UNAUTHENTICATED_2XX_OBSERVED",
      }), // -7
      makeFinding("secf_local_tls", "low", "confirmed", {
        category: "tls-transport",
        checkId: "tls.transport-hygiene",
        evidenceCode: "TLS_VERIFICATION_FAILED",
      }), // local dev TLS observation calibrated to -1 pt (NOT -2 confirmed vulnerability)
      makeFinding("secf_info", "informational", "informational", {
        category: "security-headers",
        checkId: "headers.transport-and-cors",
        evidenceCode: "CORS_WILDCARD_ALLOW_ORIGIN",
      }), // 0 pts
    ];

    const scoreSummary = calculateObservedSecurityScore(
      makeScanSummary(results, findings)
    );

    assert.equal(scoreSummary.status, "partial");
    assert.equal(scoreSummary.totalPointsDeducted, 16); // 8 + 7 + 1 + 0
    assert.equal(scoreSummary.score, 84);
    assert.ok(scoreSummary.untestedCategories.includes("authorization"));
    assert.ok(
      scoreSummary.limitations.some((l) => l.includes("not a CVSS score"))
    );
    assert.deepEqual(
      scoreSummary.deductions.map((d) => [d.findingId, d.pointsDeducted]),
      [
        ["secf_confirmed_med", 8],
        ["secf_suspected_high", 7],
        ["secf_local_tls", 1],
        ["secf_info", 0],
      ]
    );

    // Clamps to 0 when total deductions > 100
    const manyCritical = Array.from({ length: 6 }, (_, i) =>
      makeFinding(`secf_crit_${i}`, "critical", "confirmed", {
        evidenceCode: "UNAUTHENTICATED_2XX_OBSERVED" as SecurityEvidenceCode,
      })
    );
    const clamped = calculateObservedSecurityScore(
      makeScanSummary(
        Array.from({ length: 6 }, (_, i) => makeCheckResult(i)),
        manyCritical
      )
    );
    assert.equal(clamped.score, 0);
    assert.equal(clamped.totalPointsDeducted, 150);
  });

  it("computes accurate per-category coverage across all six security categories", () => {
    const categories: SecurityCheckCategory[] = [
      "authentication",
      "authorization",
      "input-validation",
      "error-disclosure",
      "security-headers",
      "tls-transport",
    ];
    const results: SecurityCheckExecutionResult[] = [
      makeCheckResult(1, { category: "authentication", outcome: "passed", conclusive: true }),
      makeCheckResult(2, { category: "authorization", outcome: "untested", executedNetworkRequest: false, conclusive: false }),
      makeCheckResult(3, { category: "input-validation", outcome: "passed", conclusive: true }),
      makeCheckResult(4, { category: "error-disclosure", outcome: "passed", conclusive: true }),
      makeCheckResult(5, { category: "security-headers", outcome: "passed", conclusive: true }),
      makeCheckResult(6, { category: "tls-transport", outcome: "not-applicable", executedNetworkRequest: false, conclusive: true }),
    ];
    const cov = calculateSecurityCoverage(makeScanSummary(results, []));
    assert.equal(cov.byCategory.authentication.conclusiveCoveragePercent, 100);
    assert.equal(cov.byCategory.authorization.conclusiveCoveragePercent, 0);
    assert.equal(cov.byCategory["tls-transport"].conclusiveCoveragePercent, null);
    for (const c of categories) {
      assert.ok(cov.byCategory[c]);
    }
  });

  it("evaluates 70% eligibility using unrounded ratio, keeps omitted applicable counts per category, and treats suspected findings as non-conclusive (Phase 3E hardening)", () => {
    // 69,999 / 100,000 = 69.999% -> rounds to 70 in 2dp, MUST still withhold!
    const almost70 = makeScanSummary(
      [
        makeCheckResult(1, { outcome: "passed", conclusive: true }),
        makeCheckResult(2, {
          outcome: "finding",
          confidence: "suspected",
          conclusive: true, // tampered/optimistic flag must NOT make suspected check conclusive!
          category: "authentication",
        }),
      ],
      []
    );
    almost70.counts.candidateChecks = 100000;
    almost70.counts.planned = 2;
    almost70.counts.omittedDueToLimits = 99998;
    almost70.counts.applicable = 100000;
    almost70.counts.conclusive = 69999;

    const scoreAlmost = calculateObservedSecurityScore(almost70);
    assert.equal(scoreAlmost.score, null);
    assert.ok(scoreAlmost.withholdingReasons.includes("COVERAGE_BELOW_THRESHOLD"));
    // Suspected result should never count as conclusive in per-category breakdown
    assert.equal(scoreAlmost.coverage.byCategory.authentication.conclusiveChecks, 0);

    // Exact 7 / 10 (70.0%) passes threshold
    const exact70 = calculateObservedSecurityScore(
      makeScanSummary(
        [
          ...Array.from({ length: 7 }, (_, i) => makeCheckResult(i)),
          ...Array.from({ length: 3 }, (_, i) =>
            makeCheckResult(i + 7, { outcome: "skipped", executedNetworkRequest: false, conclusive: false })
          ),
        ],
        []
      )
    );
    assert.equal(exact70.score, 100);
    assert.equal(exact70.withholdingReasons.length, 0);

    // Per-category omitted applicable checks included cleanly
    const withOmitted = makeScanSummary(
      [makeCheckResult(1, { category: "security-headers" })],
      []
    );
    withOmitted.planTruncated = true;
    withOmitted.counts.candidateChecks = 5;
    withOmitted.counts.omittedDueToLimits = 4;
    withOmitted.counts.applicable = 5;
    withOmitted.counts.omittedTotalByCategory = { "security-headers": 4 };
    withOmitted.counts.omittedApplicableByCategory = { "security-headers": 4 };
    const covOmitted = calculateSecurityCoverage(withOmitted);
    assert.equal(covOmitted.byCategory["security-headers"].omittedDueToLimits, 4);
    assert.equal(covOmitted.byCategory["security-headers"].applicableChecks, 5);
    assert.equal(covOmitted.byCategory["security-headers"].conclusiveCoveragePercent, 20);
  });
});
