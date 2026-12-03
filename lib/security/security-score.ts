import { SecurityCheckFinding, SecurityScoreDetails } from "./security-types";

export const SECURITY_LIMITATIONS = [
  "Deterministic Rule Base: The score is computed strictly from automated, non-destructive HTTP checks.",
  "No Active Penetration Testing: The engine does not perform stateful multi-step exploit chains, token extraction, or denial-of-service tests.",
  "Inconclusive Checks: Inconclusive checks (due to network timeout or unconfigured environments) do not reduce the score but indicate unverified attack surface.",
  "Context Limitations: Automated tools cannot assess business logic authorization rules that depend on proprietary domain knowledge.",
];

/**
 * Returns the baseline unscanned security posture (0/100, grade "—")
 * before any security checks have been executed.
 */
export function createUnscannedSecurityScore(): SecurityScoreDetails {
  return {
    score: 0,
    grade: "—",
    summary:
      "No security scan has been executed for this project yet. Click 'Run Security Checks' to evaluate endpoint security posture.",
    deductions: [],
    limitations: SECURITY_LIMITATIONS,
  };
}

/**
 * Transparent, deterministic score calculation based on identified security findings.
 * Starts at 100 points and applies severity-weighted deductions.
 */
export function calculateSecurityScore(
  findings: SecurityCheckFinding[],
  inconclusiveCount: number = 0,
  totalChecks?: number
): SecurityScoreDetails {
  if (
    totalChecks !== undefined &&
    totalChecks > 0 &&
    findings.length === 0 &&
    inconclusiveCount >= totalChecks
  ) {
    return {
      score: 0,
      grade: "—",
      summary: `All ${totalChecks} security checks were inconclusive because the target did not respond. Verify the configured Base URL and re-run the scan.`,
      deductions: [],
      limitations: SECURITY_LIMITATIONS,
    };
  }

  let score = 100;
  const deductions: SecurityScoreDetails["deductions"] = [];

  for (const finding of findings) {
    let points = 0;

    if (finding.severity === "CRITICAL") {
      points = finding.status === "CONFIRMED" ? 30 : 15;
    } else if (finding.severity === "HIGH") {
      points = finding.status === "CONFIRMED" ? 20 : 10;
    } else if (finding.severity === "MEDIUM") {
      points = finding.status === "CONFIRMED" ? 10 : 5;
    } else if (finding.severity === "LOW") {
      points = finding.status === "CONFIRMED" ? 3 : 1;
    }

    if (points > 0) {
      score = Math.max(0, score - points);
      deductions.push({
        reason: `${finding.title} (${finding.status})`,
        points,
        severity: finding.severity,
      });
    }
  }

  // Determine letter grade
  let grade: SecurityScoreDetails["grade"] = "F";
  if (score >= 95) grade = "A+";
  else if (score >= 90) grade = "A";
  else if (score >= 80) grade = "B";
  else if (score >= 70) grade = "C";
  else if (score >= 60) grade = "D";
  else grade = "F";

  let summary = `Security posture index evaluated at ${score}/100 (Grade ${grade}).`;
  if (findings.length === 0) {
    summary += " All executed deterministic security checks passed with zero findings.";
  } else {
    summary += ` ${findings.length} findings resulted in ${100 - score} deduction points.`;
  }

  if (inconclusiveCount > 0) {
    summary += ` Note: ${inconclusiveCount} checks were inconclusive.`;
  }

  return {
    score,
    grade,
    summary,
    deductions,
    limitations: SECURITY_LIMITATIONS,
  };
}
