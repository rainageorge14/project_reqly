import { db } from "@/lib/db";
import { getProjectById } from "@/lib/services/project";
import { logAudit } from "@/lib/services/audit";
import { parseAndNormalizeOpenApi } from "@/lib/openapi";
import {
  executeSecurityScan,
  calculateSecurityScore,
  createUnscannedSecurityScore,
  SecurityScoreDetails,
  SecurityScanSummary,
  SecurityCheckFinding,
} from "@/lib/security";
import { SecurityFinding, SecuritySeverity, SecurityStatus } from "@prisma/client";

export interface ProjectSecurityOverview {
  projectId: string;
  projectName: string;
  baseUrl: string;
  hasScanned: boolean;
  score: SecurityScoreDetails;
  totalFindings: number;
  openFindings: number;
  resolvedFindings: number;
  mutedFindings: number;
  bySeverity: Record<SecuritySeverity, number>;
  findings: SecurityFinding[];
  lastScanDate: string | null;
}

/**
 * Executes an automated deterministic security scan on a project,
 * verifies ownership, records findings in PostgreSQL, and logs audit events.
 */
export async function runProjectSecurityScan(
  projectId: string,
  userId: string
): Promise<{ summary: SecurityScanSummary; findings: SecurityFinding[] }> {
  const project = await getProjectById(projectId, userId);
  if (!project) {
    throw new Error("Project not found or unauthorized.");
  }

  if (!project.baseUrl || !project.baseUrl.trim()) {
    throw new Error(
      "Project base URL is not configured. Please configure a valid base URL in project settings."
    );
  }

  // 1. Fetch active OpenAPI specification
  const spec = await db.apiSpec.findFirst({
    where: { projectId },
    orderBy: { createdAt: "desc" },
  });

  if (!spec || !spec.content || !spec.content.trim()) {
    throw new Error(
      "No OpenAPI specification found for this project. Please import an API specification before running security scans."
    );
  }

  const parsed = parseAndNormalizeOpenApi(spec.content);
  if (!parsed.success || parsed.result.endpoints.length === 0) {
    throw new Error(
      "The imported OpenAPI specification contains no valid endpoints to scan."
    );
  }

  // 2. Execute non-destructive security scan
  const scanSummary = await executeSecurityScan({
    projectId,
    baseUrl: project.baseUrl,
    endpoints: parsed.result.endpoints,
  });

  // 3. Persist findings to database atomically in a single batch insert
  const findingsToInsert = scanSummary.results
    .filter(
      (result) =>
        result.finding &&
        (result.status === "CONFIRMED" || result.status === "POTENTIAL")
    )
    .map((result) => ({
      projectId,
      endpoint: `${result.method} ${result.endpoint}`,
      severity: result.finding!.severity,
      title: result.finding!.title,
      description: `${result.finding!.description}${
        result.finding!.evidence ? ` Evidence: ${result.finding!.evidence}` : ""
      }`,
      recommendation: result.finding!.recommendation,
      status: "OPEN" as const,
    }));

  const savedFindings = await db.$transaction(async (tx) => {
    // Delete existing OPEN findings for fresh scan results
    await tx.securityFinding.deleteMany({
      where: { projectId, status: "OPEN" },
    });

    if (findingsToInsert.length === 0) {
      return [] as SecurityFinding[];
    }

    return tx.securityFinding.createManyAndReturn({
      data: findingsToInsert,
    });
  });

  await logAudit({
    userId,
    action: "SECURITY_SCAN_EXECUTE",
    metadata: {
      projectId,
      totalChecks: scanSummary.totalChecks,
      passedCount: scanSummary.passedCount,
      inconclusiveCount: scanSummary.inconclusiveCount,
      findingsCount: savedFindings.length,
      score: scanSummary.score.score,
      grade: scanSummary.score.grade,
      durationMs: scanSummary.durationMs,
    },
  });

  return {
    summary: scanSummary,
    findings: savedFindings,
  };
}

/**
 * Retrieves the security posture and findings history for a project.
 */
export async function getProjectSecurityOverview(
  projectId: string,
  userId: string
): Promise<ProjectSecurityOverview | null> {
  const project = await getProjectById(projectId, userId);
  if (!project) return null;

  const [findings, lastScanAudit] = await Promise.all([
    db.securityFinding.findMany({
      where: { projectId },
      orderBy: { createdAt: "desc" },
    }),
    db.auditLog.findFirst({
      where: {
        action: "SECURITY_SCAN_EXECUTE",
        metadata: {
          path: ["projectId"],
          equals: projectId,
        },
      },
      orderBy: { createdAt: "desc" },
    }),
  ]);

  const bySeverity: Record<SecuritySeverity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };

  let openFindings = 0;
  let resolvedFindings = 0;
  let mutedFindings = 0;

  // Convert open findings into SecurityCheckFinding format to compute live score
  const activeCheckFindings: SecurityCheckFinding[] = [];

  for (const f of findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;

    if (f.status === "OPEN") {
      openFindings++;
      activeCheckFindings.push({
        title: f.title,
        category: "Input Validation",
        severity: f.severity,
        status: "CONFIRMED",
        description: f.description,
        recommendation: f.recommendation,
      });
    } else if (f.status === "RESOLVED") {
      resolvedFindings++;
    } else if (f.status === "MUTED") {
      mutedFindings++;
    }
  }

  const hasScanned = Boolean(lastScanAudit) || findings.length > 0;
  const auditMeta =
    lastScanAudit?.metadata && typeof lastScanAudit.metadata === "object"
      ? (lastScanAudit.metadata as Record<string, unknown>)
      : null;
  const inconclusiveCount =
    typeof auditMeta?.inconclusiveCount === "number" ? auditMeta.inconclusiveCount : 0;
  const totalChecks =
    typeof auditMeta?.totalChecks === "number" ? auditMeta.totalChecks : undefined;

  const score = hasScanned
    ? calculateSecurityScore(activeCheckFindings, inconclusiveCount, totalChecks)
    : createUnscannedSecurityScore();

  const lastScanDate = lastScanAudit
    ? lastScanAudit.createdAt.toISOString()
    : findings.length > 0
    ? findings[0].createdAt.toISOString()
    : null;

  return {
    projectId,
    projectName: project.name,
    baseUrl: project.baseUrl,
    hasScanned,
    score,
    totalFindings: findings.length,
    openFindings,
    resolvedFindings,
    mutedFindings,
    bySeverity,
    findings,
    lastScanDate,
  };
}

/**
 * Updates a finding's remediation status (OPEN, RESOLVED, MUTED).
 */
export async function updateFindingStatus(
  findingId: string,
  projectId: string,
  userId: string,
  status: SecurityStatus
): Promise<SecurityFinding> {
  const project = await getProjectById(projectId, userId);
  if (!project) {
    throw new Error("Project not found or unauthorized.");
  }

  const existing = await db.securityFinding.findFirst({
    where: { id: findingId, projectId },
  });

  if (!existing) {
    throw new Error("Security finding not found.");
  }

  const updated = await db.securityFinding.update({
    where: { id: findingId },
    data: { status },
  });

  await logAudit({
    userId,
    action: "SECURITY_FINDING_STATUS_UPDATE",
    metadata: {
      projectId,
      findingId,
      oldStatus: existing.status,
      newStatus: status,
    },
  });

  return updated;
}
