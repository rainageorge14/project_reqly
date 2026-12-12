import {
  PersistedSecurityFinding,
  PersistedSecurityScanRecord,
  SecurityCategoryCoverage,
  SecurityCheckCategory,
  SecurityCheckExecutionResult,
  SecurityCoverageSummary,
  SecurityFinding,
  SecurityScanSummary,
  SecurityScoreDeduction,
  SecurityScoreSummary,
  SecurityScoreWithholdingReason,
  SecurityScoringPolicy,
  SecuritySeverity,
} from "../types/security";

export const ALL_SECURITY_CHECK_CATEGORIES: readonly SecurityCheckCategory[] = [
  "authentication",
  "authorization",
  "input-validation",
  "error-disclosure",
  "security-headers",
  "tls-transport",
];

export const SECURITY_SCORING_POLICY: SecurityScoringPolicy = {
  version: "1.0.0",
  coverageThresholdPercent: 70,
  minConclusiveChecks: 5,
  confirmedDeductions: {
    critical: 25,
    high: 15,
    medium: 8,
    low: 2,
    informational: 0,
  },
  suspectedDeductions: {
    critical: 12,
    high: 7,
    medium: 4,
    low: 1,
    informational: 0,
  },
};

const SEVERITY_RANK: Record<SecuritySeverity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  informational: 1,
};

function roundPercent(value: number): number {
  return Math.round(value * 100) / 100;
}

function createEmptyCategoryCoverage(
  category: SecurityCheckCategory
): SecurityCategoryCoverage {
  return {
    category,
    candidateChecks: 0,
    plannedChecks: 0,
    omittedDueToLimits: 0,
    applicableChecks: 0,
    attemptedChecks: 0,
    conclusiveChecks: 0,
    passedChecks: 0,
    checksWithFindings: 0,
    inconclusiveChecks: 0,
    untestedChecks: 0,
    skippedChecks: 0,
    cancelledChecks: 0,
    notApplicableChecks: 0,
    errorChecks: 0,
    conclusiveCoveragePercent: null,
    attemptedCoveragePercent: null,
  };
}

function isResultConclusive(r: {
  outcome: string;
  conclusive: boolean;
  confidence?: string;
}): boolean {
  return (
    r.conclusive === true &&
    r.outcome !== "not-applicable" &&
    r.outcome !== "skipped" &&
    r.outcome !== "untested" &&
    r.outcome !== "cancelled" &&
    r.outcome !== "error" &&
    r.confidence !== "suspected"
  );
}

function isResultAttempted(r: {
  outcome: string;
  executedNetworkRequest: boolean;
}): boolean {
  return (
    r.executedNetworkRequest ||
    r.outcome === "passed" ||
    r.outcome === "finding" ||
    r.outcome === "inconclusive" ||
    r.outcome === "error"
  );
}

export function createUnscannedCoverageSummary(): SecurityCoverageSummary {
  const byCategory = {} as Record<SecurityCheckCategory, SecurityCategoryCoverage>;
  for (const cat of ALL_SECURITY_CHECK_CATEGORIES) {
    byCategory[cat] = createEmptyCategoryCoverage(cat);
  }
  return {
    candidateChecks: 0,
    plannedChecks: 0,
    omittedDueToLimits: 0,
    applicableChecks: 0,
    attemptedChecks: 0,
    conclusiveChecks: 0,
    passedChecks: 0,
    checksWithFindings: 0,
    uniqueFindingsCount: 0,
    inconclusiveChecks: 0,
    untestedChecks: 0,
    skippedChecks: 0,
    cancelledChecks: 0,
    notApplicableChecks: 0,
    errorChecks: 0,
    conclusiveCoveragePercent: null,
    attemptedCoveragePercent: null,
    partialCoverage: false,
    scopeUnknown: true,
    untestedCategories: [...ALL_SECURITY_CHECK_CATEGORIES],
    byCategory,
  };
}

/**
 * Calculates overall and per-category security coverage cleanly, distinguishing
 * candidate checks, applicable scope, attempted checks, conclusive checks, and
 * omitted/deferred checks. Never returns 100% coverage for truncated or unknown scans.
 */
export function calculateSecurityCoverage(
  scan: SecurityScanSummary | PersistedSecurityScanRecord | null | undefined,
  options?: { scopeUnknown?: boolean }
): SecurityCoverageSummary {
  if (!scan) {
    return createUnscannedCoverageSummary();
  }

  const byCategory = {} as Record<SecurityCheckCategory, SecurityCategoryCoverage>;
  for (const cat of ALL_SECURITY_CHECK_CATEGORIES) {
    byCategory[cat] = createEmptyCategoryCoverage(cat);
  }

  for (const r of scan.results as Array<
    Pick<
      SecurityCheckExecutionResult,
      "category" | "outcome" | "executedNetworkRequest" | "conclusive" | "confidence"
    >
  >) {
    const bucket = byCategory[r.category];
    if (!bucket) continue;
    bucket.candidateChecks += 1;
    bucket.plannedChecks += 1;

    if (r.outcome === "not-applicable") {
      bucket.notApplicableChecks += 1;
      continue;
    }

    bucket.applicableChecks += 1;
    if (isResultAttempted(r)) bucket.attemptedChecks += 1;
    if (isResultConclusive(r)) bucket.conclusiveChecks += 1;

    if (r.outcome === "passed") bucket.passedChecks += 1;
    else if (r.outcome === "finding") bucket.checksWithFindings += 1;
    else if (r.outcome === "inconclusive") bucket.inconclusiveChecks += 1;
    else if (r.outcome === "untested") bucket.untestedChecks += 1;
    else if (r.outcome === "skipped") bucket.skippedChecks += 1;
    else if (r.outcome === "cancelled") bucket.cancelledChecks += 1;
    else if (r.outcome === "error") bucket.errorChecks += 1;
  }

  const counts = scan.counts;
  for (const cat of ALL_SECURITY_CHECK_CATEGORIES) {
    const b = byCategory[cat];
    const omittedTotal = counts.omittedTotalByCategory?.[cat] ?? 0;
    const omittedApp = counts.omittedApplicableByCategory?.[cat] ?? 0;
    b.candidateChecks += omittedTotal;
    b.omittedDueToLimits += omittedTotal;
    b.applicableChecks += omittedApp;
    b.conclusiveCoveragePercent =
      b.applicableChecks > 0
        ? roundPercent((b.conclusiveChecks / b.applicableChecks) * 100)
        : null;
    b.attemptedCoveragePercent =
      b.applicableChecks > 0
        ? roundPercent((b.attemptedChecks / b.applicableChecks) * 100)
        : null;
  }

  const uniqueFindingsCount = new Set(scan.findings.map((f) => f.findingId)).size;
  const scopeUnknown = Boolean(options?.scopeUnknown ?? scan.scopeUnknown);
  const partialCoverage = Boolean(
    scan.planTruncated ||
      scan.budgetTruncated ||
      counts.omittedDueToLimits > 0 ||
      counts.untested > 0 ||
      counts.skipped > 0 ||
      counts.cancelled > 0 ||
      scopeUnknown
  );

  let conclusiveCoveragePercent =
    counts.applicable > 0
      ? roundPercent((counts.conclusive / counts.applicable) * 100)
      : null;
  let attemptedCoveragePercent =
    counts.applicable > 0
      ? roundPercent((counts.executed / counts.applicable) * 100)
      : null;

  // Never represent a truncated or unknown scan as 100% coverage
  if (
    (scan.planTruncated || scan.budgetTruncated || scopeUnknown) &&
    conclusiveCoveragePercent !== null &&
    conclusiveCoveragePercent >= 100
  ) {
    conclusiveCoveragePercent = 99.9;
  }
  if (
    (scan.planTruncated || scan.budgetTruncated || scopeUnknown) &&
    attemptedCoveragePercent !== null &&
    attemptedCoveragePercent >= 100
  ) {
    attemptedCoveragePercent = 99.9;
  }

  const untestedCategories = ALL_SECURITY_CHECK_CATEGORIES.filter((cat) => {
    const b = byCategory[cat];
    return (
      b.untestedChecks > 0 ||
      (b.applicableChecks > 0 && b.conclusiveChecks === 0 && b.attemptedChecks === 0)
    );
  });

  return {
    candidateChecks: counts.candidateChecks,
    plannedChecks: counts.planned,
    omittedDueToLimits: counts.omittedDueToLimits,
    applicableChecks: counts.applicable,
    attemptedChecks: counts.executed,
    conclusiveChecks: counts.conclusive,
    passedChecks: counts.passed,
    checksWithFindings: counts.checksWithFindings ?? counts.findings,
    uniqueFindingsCount,
    inconclusiveChecks: counts.inconclusive,
    untestedChecks: counts.untested,
    skippedChecks: counts.skipped,
    cancelledChecks: counts.cancelled,
    notApplicableChecks: counts.notApplicable,
    errorChecks: counts.errors,
    conclusiveCoveragePercent,
    attemptedCoveragePercent,
    partialCoverage,
    scopeUnknown,
    untestedCategories,
    byCategory,
  };
}

function classifyFindingForScore(
  finding: Pick<
    SecurityFinding | PersistedSecurityFinding,
    "findingId" | "checkId" | "category" | "evidenceCode" | "severity" | "confidence"
  >
): SecurityScoreDeduction {
  if (finding.severity === "informational" || finding.confidence === "informational") {
    return {
      findingId: finding.findingId,
      checkId: finding.checkId,
      category: finding.category,
      evidenceCode: finding.evidenceCode,
      severity: finding.severity,
      confidence: finding.confidence,
      classification: "informational",
      pointsDeducted: 0,
      reason: `Informational local observation (${finding.evidenceCode}) does not reduce score.`,
    };
  }

  // Confirmed HTTP/TLS observations in local dev environments should not incur confirmed-vulnerability penalties
  if (
    finding.checkId === "tls.transport-hygiene" &&
    finding.evidenceCode === "TLS_VERIFICATION_FAILED"
  ) {
    const pts = SECURITY_SCORING_POLICY.suspectedDeductions.low;
    return {
      findingId: finding.findingId,
      checkId: finding.checkId,
      category: finding.category,
      evidenceCode: finding.evidenceCode,
      severity: finding.severity,
      confidence: finding.confidence,
      classification: "contextual-observation",
      pointsDeducted: pts,
      reason:
        "Local HTTPS certificate verification failure (environmental observation; scored conservatively at 1 pt).",
    };
  }

  if (finding.confidence === "confirmed") {
    const pts = SECURITY_SCORING_POLICY.confirmedDeductions[finding.severity];
    return {
      findingId: finding.findingId,
      checkId: finding.checkId,
      category: finding.category,
      evidenceCode: finding.evidenceCode,
      severity: finding.severity,
      confidence: finding.confidence,
      classification: "confirmed-weakness",
      pointsDeducted: pts,
      reason: `Confirmed ${finding.severity} weakness (${finding.evidenceCode}): -${pts} pts under policy v${SECURITY_SCORING_POLICY.version}.`,
    };
  }

  const pts = SECURITY_SCORING_POLICY.suspectedDeductions[finding.severity];
  return {
    findingId: finding.findingId,
    checkId: finding.checkId,
    category: finding.category,
    evidenceCode: finding.evidenceCode,
    severity: finding.severity,
    confidence: finding.confidence,
    classification: "suspected-weakness",
    pointsDeducted: pts,
    reason: `Suspected ${finding.severity} observation (${finding.evidenceCode}): -${pts} pts under policy v${SECURITY_SCORING_POLICY.version}.`,
  };
}

/**
 * Pure, conservative security score evaluator. Withholds numeric scores whenever
 * evidence or coverage is insufficient and never returns letter grades or
 * production certification claims.
 */
export function calculateObservedSecurityScore(
  scan: SecurityScanSummary | PersistedSecurityScanRecord | null | undefined,
  options?: { findingsTruncated?: boolean; scopeUnknown?: boolean }
): SecurityScoreSummary {
  const coverage = calculateSecurityCoverage(scan, {
    scopeUnknown: options?.scopeUnknown,
  });

  if (!scan) {
    return {
      policyVersion: SECURITY_SCORING_POLICY.version,
      status: "unscanned",
      score: null,
      scoreLabel: "Not yet scanned",
      isObservedLocalScore: true,
      coverage,
      uniqueFindingCount: 0,
      deductions: [],
      totalPointsDeducted: 0,
      untestedCategories: coverage.untestedCategories,
      withholdingReasons: ["UNSCANNED"],
      limitations: [
        "No security scan has been executed against this local target yet.",
      ],
    };
  }

  // Deduplicate findings deterministically and sort by weight descending then findingId ascending
  const seenIds = new Set<string>();
  const uniqueFindings: Array<SecurityFinding | PersistedSecurityFinding> = [];
  for (const f of scan.findings) {
    if (!seenIds.has(f.findingId)) {
      seenIds.add(f.findingId);
      uniqueFindings.push(f);
    }
  }
  const deductions = uniqueFindings
    .map(classifyFindingForScore)
    .sort((a, b) => {
      if (b.pointsDeducted !== a.pointsDeducted) {
        return b.pointsDeducted - a.pointsDeducted;
      }
      if (SEVERITY_RANK[b.severity] !== SEVERITY_RANK[a.severity]) {
        return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
      }
      return a.findingId.localeCompare(b.findingId);
    });

  const totalPointsDeducted = deductions.reduce(
    (sum, d) => sum + d.pointsDeducted,
    0
  );

  const withholdingReasons: SecurityScoreWithholdingReason[] = [];
  const findingsTruncated = Boolean(
    options?.findingsTruncated ??
      ("findingsTruncated" in scan ? scan.findingsTruncated : false)
  );

  if (findingsTruncated) {
    withholdingReasons.push("INCOMPLETE_PERSISTED_FINDINGS");
  }
  if (scan.status === "cancelled") {
    withholdingReasons.push("SCAN_CANCELLED");
  }
  if (scan.planTruncated || scan.budgetTruncated || scan.status === "limit-reached") {
    withholdingReasons.push("SCAN_TRUNCATED");
  }
  if (scan.status === "failed") {
    withholdingReasons.push("SCAN_FAILED_OR_INCOMPLETE");
  }
  if (coverage.scopeUnknown) {
    withholdingReasons.push("UNKNOWN_CANDIDATE_SCOPE");
  }
  if (coverage.applicableChecks === 0) {
    withholdingReasons.push("NO_APPLICABLE_CHECKS");
  } else {
    if (coverage.conclusiveChecks === 0) {
      withholdingReasons.push("NO_CONCLUSIVE_CHECKS");
    }
    if (coverage.conclusiveChecks < SECURITY_SCORING_POLICY.minConclusiveChecks) {
      withholdingReasons.push("MIN_CONCLUSIVE_CHECKS_NOT_MET");
    }
    // Evaluate threshold using exact unrounded ratio (so 69.999% < 70% never rounds up to pass)
    const rawConclusiveRatio =
      coverage.applicableChecks > 0
        ? (coverage.conclusiveChecks / coverage.applicableChecks) * 100
        : null;
    if (
      rawConclusiveRatio === null ||
      rawConclusiveRatio < SECURITY_SCORING_POLICY.coverageThresholdPercent
    ) {
      withholdingReasons.push("COVERAGE_BELOW_THRESHOLD");
    }
  }

  const limitations: string[] = [
    `Observed local security score policy v${SECURITY_SCORING_POLICY.version}: non-destructive heuristic assessment against local target only; not a CVSS score or production security certification.`,
  ];

  if (coverage.untestedCategories.length > 0) {
    limitations.push(
      `Untested or incomplete categories: ${coverage.untestedCategories.join(", ")}.`
    );
  }
  if (coverage.partialCoverage) {
    limitations.push(
      `Conclusive check coverage is ${coverage.conclusiveCoveragePercent ?? 0}% (${coverage.conclusiveChecks}/${coverage.applicableChecks} applicable checks).`
    );
  }
  if (scan.targetOrigin.startsWith("http://")) {
    limitations.push(
      "Scanned over plain local HTTP; transport encryption (TLS) and HSTS require production HTTPS verification."
    );
  }

  if (withholdingReasons.length > 0) {
    return {
      policyVersion: SECURITY_SCORING_POLICY.version,
      status: "insufficient-evidence",
      score: null,
      scoreLabel: "Score withheld (insufficient evidence)",
      isObservedLocalScore: true,
      coverage,
      uniqueFindingCount: uniqueFindings.length,
      deductions,
      totalPointsDeducted,
      untestedCategories: coverage.untestedCategories,
      withholdingReasons,
      scanScope: scan.scope,
      targetOrigin: scan.targetOrigin,
      scanTimestamp: scan.completedAt,
      limitations,
    };
  }

  const clampedScore = Math.max(0, Math.min(100, 100 - totalPointsDeducted));
  const status: SecurityScoreSummary["status"] =
    coverage.untestedChecks > 0 || coverage.partialCoverage ? "partial" : "scored";

  return {
    policyVersion: SECURITY_SCORING_POLICY.version,
    status,
    score: clampedScore,
    scoreLabel: `Observed local score: ${clampedScore}/100`,
    isObservedLocalScore: true,
    coverage,
    uniqueFindingCount: uniqueFindings.length,
    deductions,
    totalPointsDeducted,
    untestedCategories: coverage.untestedCategories,
    withholdingReasons: [],
    scanScope: scan.scope,
    targetOrigin: scan.targetOrigin,
    scanTimestamp: scan.completedAt,
    limitations,
  };
}
