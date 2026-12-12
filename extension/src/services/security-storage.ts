import { createHash } from "node:crypto";
import { DiscoveredEndpoint, HTTP_METHODS, HttpMethod } from "../types/api";
import {
  PersistedSecurityCheckRecord,
  PersistedSecurityFinding,
  PersistedSecurityObservation,
  PersistedSecurityScanRecord,
  PersistedSecurityStorageState,
  SecurityCheckCategory,
  SecurityCheckExecutionResult,
  SecurityCheckId,
  SecurityCheckOutcome,
  SecurityConfidence,
  SecurityEvidenceCode,
  SecurityFinding,
  SecurityScanCounts,
  SecurityScanSummary,
  SecuritySeverity,
} from "../types/security";
import { computeWorkspaceScopeDigest } from "./auth-resolver";
import { validateLoopbackBaseUrl } from "./loopback-policy";
import { HistoryStorageBackend } from "./request-history";
import {
  SECURITY_SCORING_POLICY,
  calculateObservedSecurityScore,
} from "./security-score";
import { sanitizeEndpointTemplatePath } from "./test-storage";

export const SECURITY_STORAGE_SCHEMA_VERSION = 1;
export const DEFAULT_MAX_SECURITY_SCANS = 10;
export const DEFAULT_MAX_FINDINGS_PER_SCAN = 200;
export const DEFAULT_MAX_CHECK_RESULTS_PER_SCAN = 100;
export const MAX_SECURITY_STORAGE_FILE_BYTES = 2 * 1024 * 1024; // 2 MiB

const SAFE_SCAN_ID_PATTERN = /^[a-zA-Z0-9._:-]{1,128}$/;
const SAFE_FINDING_ID_PATTERN = /^[a-zA-Z0-9._:@/-]{1,128}$/;
const ISO_TIMESTAMP_PATTERN =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

const HTTP_METHOD_SET = new Set<string>(HTTP_METHODS);
const SEVERITY_SET = new Set<SecuritySeverity>([
  "critical",
  "high",
  "medium",
  "low",
  "informational",
]);
const CONFIDENCE_SET = new Set<SecurityConfidence>([
  "confirmed",
  "suspected",
  "informational",
]);
const OUTCOME_SET = new Set<SecurityCheckOutcome>([
  "passed",
  "finding",
  "inconclusive",
  "untested",
  "skipped",
  "not-applicable",
  "cancelled",
  "error",
]);
const CHECK_ID_SET = new Set<SecurityCheckId>([
  "auth.missing-credentials",
  "auth.invalid-credentials",
  "authz.dual-identity-boundary",
  "validation.negative-contract",
  "error.sensitive-disclosure",
  "headers.transport-and-cors",
  "tls.transport-hygiene",
]);
const CATEGORY_SET = new Set<SecurityCheckCategory>([
  "authentication",
  "authorization",
  "input-validation",
  "error-disclosure",
  "security-headers",
  "tls-transport",
]);
const RUN_STATUS_SET = new Set<SecurityScanSummary["status"]>([
  "completed",
  "cancelled",
  "failed",
  "limit-reached",
]);
const SCOPE_SET = new Set<SecurityScanSummary["scope"]>([
  "endpoint",
  "selected",
  "workspace",
]);
const EVIDENCE_CODE_SET = new Set<SecurityEvidenceCode>([
  "AUTH_REJECTED_401_403",
  "UNAUTHENTICATED_2XX_OBSERVED",
  "UNAUTHENTICATED_LOGIN_OR_ERROR_2XX",
  "AUTH_REDIRECT_3XX",
  "AUTH_NOT_FOUND_404",
  "AUTH_SERVER_ERROR_5XX",
  "PUBLIC_ENDPOINT_NO_AUTH_REQUIRED",
  "UNKNOWN_AUTH_REQUIREMENT",
  "UNSUPPORTED_AUTH_SCHEME",
  "COMBINED_AUTH_UNSUPPORTED",
  "DUAL_IDENTITY_CONFIG_MISSING",
  "AUTHZ_OWNERSHIP_POLICY_MISSING",
  "VALIDATION_4XX_OBSERVED",
  "INPUT_VALIDATION_5XX_CRASH",
  "UNEXPECTED_INVALID_INPUT_2XX",
  "VALIDATION_BEHAVIOR_UNDOCUMENTED",
  "STACK_TRACE_INDICATOR",
  "DATABASE_ERROR_INDICATOR",
  "INTERNAL_PATH_INDICATOR",
  "DEVELOPMENT_DEBUG_INDICATOR",
  "NO_ERROR_DISCLOSURE_INDICATORS",
  "MISSING_X_CONTENT_TYPE_OPTIONS",
  "SENSITIVE_CACHE_CONTROL_WEAK",
  "PERMISSIVE_CORS_WITH_CREDENTIALS",
  "CORS_WILDCARD_ALLOW_ORIGIN",
  "LOCAL_HTTP_HSTS_NOT_APPLICABLE",
  "HEADERS_CONTEXT_ACCEPTABLE",
  "TLS_VERIFICATION_FAILED",
  "TLS_HOSTNAME_MISMATCH",
  "LOCAL_HTTP_PLAIN_TRANSPORT",
  "HTTPS_TLS_VERIFIED",
  "TRANSPORT_ERROR",
  "MUTATING_EXCLUDED",
  "MISSING_REQUIRED_CONFIG",
  "BUDGET_LIMIT_REACHED",
  "SCAN_CANCELLED",
]);

const SEVERITY_PRIORITY: Record<SecuritySeverity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  informational: 1,
};

const STATIC_TEMPLATE_MAP: Partial<
  Record<
    SecurityEvidenceCode,
    { explanation: string; recommendation: string; localDevContext: string }
  >
> = {
  UNAUTHENTICATED_2XX_OBSERVED: {
    explanation:
      "Unauthenticated or invalid-credential probe received HTTP 2xx on an endpoint marked as requiring authentication.",
    recommendation:
      "Verify authentication middleware guards run before handler execution and return HTTP 401/403 without valid credentials.",
    localDevContext:
      "HTTP 2xx alone does not confirm exploitability; check whether local dev mocks or intentionally public content apply.",
  },
  INPUT_VALIDATION_5XX_CRASH: {
    explanation:
      "Bounded negative contract probe triggered an unhandled 5xx status instead of controlled 400/422 validation rejection.",
    recommendation:
      "Validate inputs at the route boundary and return structured 4xx client errors rather than unhandled exceptions.",
    localDevContext:
      "HTTP 5xx suggests an error-handling weakness rather than proof of exploitability.",
  },
  DATABASE_ERROR_INDICATOR: {
    explanation:
      "Response body contained technical database or ORM diagnostic indicators (raw snippets are excluded).",
    recommendation:
      "Sanitize database errors in global exception handlers and log technical details strictly to server telemetry.",
    localDevContext:
      "Local dev setups often emit detailed database diagnostics; confirm production error handlers strip them.",
  },
  STACK_TRACE_INDICATOR: {
    explanation:
      "Response body contained runtime stack trace indicators (raw frames and paths are excluded).",
    recommendation:
      "Disable stack trace serialization in production error responses and return opaque error codes.",
    localDevContext:
      "Local development servers commonly include stack frames by default.",
  },
  INTERNAL_PATH_INDICATOR: {
    explanation:
      "Response body contained internal filesystem path indicators (raw paths are excluded).",
    recommendation:
      "Strip internal workspace or server paths from API error messages.",
    localDevContext:
      "Local development stacks frequently surface workspace file paths during debugging.",
  },
  DEVELOPMENT_DEBUG_INDICATOR: {
    explanation:
      "Response included framework development debug indicators.",
    recommendation:
      "Ensure production builds disable development overlays and debug output.",
    localDevContext:
      "Expected under local dev servers; not a production security defect by itself.",
  },
  MISSING_X_CONTENT_TYPE_OPTIONS: {
    explanation:
      "Non-JSON/document response lacked X-Content-Type-Options: nosniff header.",
    recommendation:
      "Set X-Content-Type-Options: nosniff on browser-rendered responses.",
    localDevContext:
      "Applies primarily to document/asset responses consumed by browsers.",
  },
  SENSITIVE_CACHE_CONTROL_WEAK: {
    explanation:
      "Explicitly identified sensitive authenticated endpoint omitted Cache-Control: no-store or private.",
    recommendation:
      "Add Cache-Control: no-store to responses returning sensitive authenticated payloads.",
    localDevContext:
      "Prevents intermediate proxies or browser caches from storing sensitive authenticated responses.",
  },
  PERMISSIVE_CORS_WITH_CREDENTIALS: {
    explanation:
      "Endpoint reflected the synthetic untrusted Origin header with Access-Control-Allow-Credentials: true.",
    recommendation:
      "Validate Origin against an explicit trusted allowlist before echoing it with credentials enabled.",
    localDevContext:
      "Exposure depends on ambient browser credentials (cookies or HTTP auth) and local CORS middleware.",
  },
  CORS_WILDCARD_ALLOW_ORIGIN: {
    explanation:
      "Sensitive authenticated endpoint included wildcard Access-Control-Allow-Origin: *.",
    recommendation:
      "Restrict CORS origins explicitly if cross-origin browser reads are unintended.",
    localDevContext:
      "Browsers prohibit credentials alongside wildcard *; informational context observation.",
  },
  TLS_VERIFICATION_FAILED: {
    explanation:
      "HTTPS loopback endpoint failed strict certificate or hostname identity verification.",
    recommendation:
      "Use a valid local development certificate matching the exact loopback hostname or configure trusted CA certificates cleanly.",
    localDevContext:
      "Untrusted or self-signed local certificates trigger strict TLS rejection cleanly and do not prove exploitability.",
  },
};

export interface SecurityStorageDiagnostic {
  code:
    | "SECURITY_STORAGE_FINDINGS_TRUNCATED"
    | "SECURITY_STORAGE_RESULTS_TRUNCATED"
    | "SECURITY_STORAGE_EVICTED_OLDEST"
    | "SECURITY_STORAGE_CORRUPTION_RECOVERED"
    | "SECURITY_STORAGE_WRITE_FAILED";
  severity: "info" | "warning" | "error";
  message: string;
}

export interface EndpointSignature {
  endpointId: string;
  method: HttpMethod;
  path: string;
  fingerprint?: string;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === "object" && !Array.isArray(v));
}

function isValidIsoTimestamp(v: unknown): v is string {
  if (typeof v !== "string" || !ISO_TIMESTAMP_PATTERN.test(v)) return false;
  return Number.isFinite(Date.parse(v));
}

function sanitizeTemplatePath(rawPath: string): string {
  return sanitizeEndpointTemplatePath(rawPath);
}

export function buildEndpointSecurityFingerprint(
  endpoint: Pick<DiscoveredEndpoint, "method" | "path" | "openapiContract" | "confidence">,
  authPolicy?: "required" | "public" | "auto"
): string {
  const contractSig = endpoint.openapiContract
    ? {
        securityRequired: endpoint.openapiContract.securityRequired,
        securityExplicitlyPublic: endpoint.openapiContract.securityExplicitlyPublic,
        securityAlternatives: endpoint.openapiContract.securityAlternatives,
        paramsCount: endpoint.openapiContract.parameters.length,
        responses: endpoint.openapiContract.responses.map((r) => ({
          statusCode: r.statusCode,
          contentType: r.contentType,
          required: r.schema?.required,
        })),
        requestBodyRequired: endpoint.openapiContract.requestBody?.required,
      }
    : undefined;

  return createHash("sha256")
    .update(
      JSON.stringify({
        method: endpoint.method,
        path: endpoint.path,
        confidence: endpoint.confidence,
        authPolicy: authPolicy ?? "auto",
        contract: contractSig,
      })
    )
    .digest("hex")
    .slice(0, 20);
}

function isNonNegativeInt(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= 0;
}

function sanitizeObservationList(raw: unknown): PersistedSecurityObservation[] {
  if (!Array.isArray(raw)) return [];
  const clean: PersistedSecurityObservation[] = [];
  for (const item of raw) {
    if (!isPlainObject(item)) continue;
    if (
      typeof item.code === "string" &&
      EVIDENCE_CODE_SET.has(item.code as SecurityEvidenceCode) &&
      isNonNegativeInt(item.count)
    ) {
      clean.push({
        code: item.code as SecurityEvidenceCode,
        count: item.count,
      });
    }
    if (clean.length >= 16) break;
  }
  return clean;
}

function sanitizeFindingToPersisted(
  raw: SecurityFinding | PersistedSecurityFinding
): PersistedSecurityFinding | null {
  if (
    typeof raw.findingId !== "string" ||
    !SAFE_FINDING_ID_PATTERN.test(raw.findingId) ||
    typeof raw.endpointId !== "string" ||
    !SAFE_FINDING_ID_PATTERN.test(raw.endpointId) ||
    typeof raw.endpointPath !== "string" ||
    !HTTP_METHOD_SET.has(raw.method) ||
    !CHECK_ID_SET.has(raw.checkId) ||
    !CATEGORY_SET.has(raw.category) ||
    raw.outcome !== "finding" ||
    !SEVERITY_SET.has(raw.severity) ||
    !CONFIDENCE_SET.has(raw.confidence) ||
    !EVIDENCE_CODE_SET.has(raw.evidenceCode) ||
    !isValidIsoTimestamp(raw.timestamp)
  ) {
    return null;
  }

  return {
    findingId: raw.findingId,
    endpointId: raw.endpointId,
    endpointPath: sanitizeTemplatePath(raw.endpointPath),
    method: raw.method,
    checkId: raw.checkId,
    category: raw.category,
    outcome: "finding",
    severity: raw.severity,
    confidence: raw.confidence,
    evidenceCode: raw.evidenceCode,
    observations: sanitizeObservationList(raw.observations),
    httpStatus:
      raw.httpStatus === null ||
      (typeof raw.httpStatus === "number" &&
        Number.isInteger(raw.httpStatus) &&
        raw.httpStatus >= 100 &&
        raw.httpStatus <= 599)
        ? raw.httpStatus
        : null,
    explanationTemplateId: raw.evidenceCode,
    recommendationTemplateId: raw.evidenceCode,
    timestamp: raw.timestamp,
  };
}

function sanitizeCheckToPersisted(
  raw: SecurityCheckExecutionResult | PersistedSecurityCheckRecord
): PersistedSecurityCheckRecord | null {
  if (
    typeof raw.planId !== "string" ||
    !SAFE_FINDING_ID_PATTERN.test(raw.planId) ||
    !CHECK_ID_SET.has(raw.checkId) ||
    !CATEGORY_SET.has(raw.category) ||
    typeof raw.endpointId !== "string" ||
    !SAFE_FINDING_ID_PATTERN.test(raw.endpointId) ||
    !HTTP_METHOD_SET.has(raw.method) ||
    typeof raw.pathTemplate !== "string" ||
    !OUTCOME_SET.has(raw.outcome) ||
    typeof raw.executedNetworkRequest !== "boolean" ||
    typeof raw.conclusive !== "boolean" ||
    typeof raw.durationMs !== "number" ||
    !Number.isFinite(raw.durationMs)
  ) {
    return null;
  }

  const evidenceCodes = Array.isArray(raw.evidenceCodes)
    ? raw.evidenceCodes
        .filter((c): c is SecurityEvidenceCode =>
          typeof c === "string" && EVIDENCE_CODE_SET.has(c as SecurityEvidenceCode)
        )
        .slice(0, 16)
    : [];

  return {
    planId: raw.planId,
    checkId: raw.checkId,
    category: raw.category,
    endpointId: raw.endpointId,
    method: raw.method,
    pathTemplate: sanitizeTemplatePath(raw.pathTemplate),
    outcome: raw.outcome,
    executedNetworkRequest: raw.executedNetworkRequest,
    conclusive: raw.conclusive,
    severity: raw.severity && SEVERITY_SET.has(raw.severity) ? raw.severity : undefined,
    confidence:
      raw.confidence && CONFIDENCE_SET.has(raw.confidence) ? raw.confidence : undefined,
    evidenceCodes,
    httpStatus:
      raw.httpStatus === null ||
      (typeof raw.httpStatus === "number" &&
        Number.isInteger(raw.httpStatus) &&
        raw.httpStatus >= 100 &&
        raw.httpStatus <= 599)
        ? raw.httpStatus
        : null,
    transportErrorCode: raw.transportErrorCode,
    durationMs: Math.max(0, Math.floor(raw.durationMs)),
  };
}

function isValidCounts(raw: unknown): raw is SecurityScanCounts {
  if (!isPlainObject(raw)) return false;
  return (
    isNonNegativeInt(raw.candidateChecks) &&
    isNonNegativeInt(raw.planned) &&
    isNonNegativeInt(raw.omittedDueToLimits) &&
    isNonNegativeInt(raw.applicable) &&
    isNonNegativeInt(raw.executed) &&
    isNonNegativeInt(raw.conclusive) &&
    isNonNegativeInt(raw.passed) &&
    isNonNegativeInt(raw.findings) &&
    isNonNegativeInt(raw.checksWithFindings) &&
    isNonNegativeInt(raw.uniqueFindings) &&
    isNonNegativeInt(raw.inconclusive) &&
    isNonNegativeInt(raw.untested) &&
    isNonNegativeInt(raw.skipped) &&
    isNonNegativeInt(raw.notApplicable) &&
    isNonNegativeInt(raw.cancelled) &&
    isNonNegativeInt(raw.errors)
  );
}

/**
 * Reconstructs human-readable `SecurityFinding` objects strictly from trusted
 * static template IDs without relying on persisted freeform strings.
 */
export function reconstructSecurityFinding(
  persisted: PersistedSecurityFinding
): SecurityFinding {
  const tpl = STATIC_TEMPLATE_MAP[persisted.explanationTemplateId] ?? {
    explanation: `Observed security indicator ${persisted.evidenceCode}.`,
    recommendation:
      "Review endpoint behavior and configuration in the local development context.",
    localDevContext:
      "Evaluated deterministically against a local target without active exploitation.",
  };

  return {
    findingId: persisted.findingId,
    endpointId: persisted.endpointId,
    endpointPath: persisted.endpointPath,
    method: persisted.method,
    checkId: persisted.checkId,
    category: persisted.category,
    outcome: "finding",
    severity: persisted.severity,
    confidence: persisted.confidence,
    evidenceCode: persisted.evidenceCode,
    observations: persisted.observations.map((o) => ({
      code: o.code,
      count: o.count,
    })),
    httpStatus: persisted.httpStatus,
    explanation: tpl.explanation,
    recommendation: tpl.recommendation,
    localDevContext: tpl.localDevContext,
    timestamp: persisted.timestamp,
  };
}

/**
 * Workspace- and target-origin-isolated sanitized persistence for security scans,
 * coverage metrics, scores, and structured findings.
 */
export class SecurityStorageService {
  private readonly writeQueues = new Map<string, Promise<unknown>>();
  private readonly maxScans: number;
  private readonly maxFindingsPerScan: number;
  private readonly maxCheckResultsPerScan: number;
  private readonly maxFileBytes: number;

  constructor(
    private readonly storage: HistoryStorageBackend,
    options?: {
      maxScans?: number;
      maxFindingsPerScan?: number;
      maxCheckResultsPerScan?: number;
      maxFileBytes?: number;
    }
  ) {
    this.maxScans =
      options?.maxScans && options.maxScans > 0
        ? Math.floor(options.maxScans)
        : DEFAULT_MAX_SECURITY_SCANS;
    this.maxFindingsPerScan =
      options?.maxFindingsPerScan && options.maxFindingsPerScan > 0
        ? Math.floor(options.maxFindingsPerScan)
        : DEFAULT_MAX_FINDINGS_PER_SCAN;
    this.maxCheckResultsPerScan =
      options?.maxCheckResultsPerScan && options.maxCheckResultsPerScan > 0
        ? Math.floor(options.maxCheckResultsPerScan)
        : DEFAULT_MAX_CHECK_RESULTS_PER_SCAN;
    this.maxFileBytes =
      options?.maxFileBytes && options.maxFileBytes > 0
        ? Math.floor(options.maxFileBytes)
        : MAX_SECURITY_STORAGE_FILE_BYTES;
  }

  private getFilename(workspaceId: string): string {
    const digest = computeWorkspaceScopeDigest(workspaceId);
    return `security-storage-${digest}.json`;
  }

  private enqueue<T>(workspaceId: string, op: () => Promise<T>): Promise<T> {
    const key = this.getFilename(workspaceId);
    const prev = this.writeQueues.get(key) ?? Promise.resolve();
    const next = prev.then(op, op);
    const tracked = next.then(
      () => undefined,
      () => undefined
    );
    this.writeQueues.set(key, tracked);
    return next;
  }

  private createEmptyState(workspaceId: string): PersistedSecurityStorageState {
    return {
      schemaVersion: SECURITY_STORAGE_SCHEMA_VERSION,
      workspaceId,
      scans: [],
    };
  }

  private validateAndSanitizeStoredScan(
    raw: unknown,
    expectedWorkspaceId: string,
    endpointSignatures?: ReadonlyMap<string, EndpointSignature>
  ): PersistedSecurityScanRecord | null {
    if (!isPlainObject(raw)) return null;
    if (raw.schemaVersion !== SECURITY_STORAGE_SCHEMA_VERSION) return null;
    if (
      typeof raw.workspaceId !== "string" ||
      raw.workspaceId !== expectedWorkspaceId
    ) {
      return null;
    }
    if (
      typeof raw.scanId !== "string" ||
      !SAFE_SCAN_ID_PATTERN.test(raw.scanId) ||
      typeof raw.workspaceFolder !== "string" ||
      !raw.workspaceFolder ||
      typeof raw.targetOrigin !== "string" ||
      !SCOPE_SET.has(raw.scope as SecurityScanSummary["scope"]) ||
      !RUN_STATUS_SET.has(raw.status as SecurityScanSummary["status"]) ||
      !isValidIsoTimestamp(raw.startedAt) ||
      !isValidIsoTimestamp(raw.completedAt) ||
      !isNonNegativeInt(raw.durationMs) ||
      !isNonNegativeInt(raw.httpRequestsUsed) ||
      !isNonNegativeInt(raw.httpRequestBudget) ||
      !isValidCounts(raw.counts)
    ) {
      return null;
    }

    const originCheck = validateLoopbackBaseUrl(raw.targetOrigin);
    if (!originCheck.valid || !originCheck.url) {
      return null;
    }
    const normalizedOrigin = originCheck.url.origin;

    if (!Array.isArray(raw.findings) || !Array.isArray(raw.results)) {
      return null;
    }

    const findings: PersistedSecurityFinding[] = [];
    for (const item of raw.findings) {
      if (!isPlainObject(item)) return null;
      const sanitized = sanitizeFindingToPersisted(
        item as unknown as PersistedSecurityFinding
      );
      if (!sanitized) return null;
      findings.push(sanitized);
    }

    const results: PersistedSecurityCheckRecord[] = [];
    for (const item of raw.results) {
      if (!isPlainObject(item)) return null;
      const sanitized = sanitizeCheckToPersisted(
        item as unknown as PersistedSecurityCheckRecord
      );
      if (!sanitized) return null;
      results.push(sanitized);
    }

    const findingsTruncated = Boolean(raw.findingsTruncated);
    const checkResultsTruncated = Boolean(raw.checkResultsTruncated);
    const planTruncated = Boolean(raw.planTruncated);
    const budgetTruncated = Boolean(raw.budgetTruncated);
    const scopeUnknown = Boolean(raw.scopeUnknown);

    // Reject mathematically inconsistent or manipulated summary counts
    const c = raw.counts;
    const outcomeSum =
      c.passed +
      c.checksWithFindings +
      c.inconclusive +
      c.untested +
      c.skipped +
      c.notApplicable +
      c.cancelled +
      c.errors;
    if (
      c.candidateChecks < c.planned ||
      c.omittedDueToLimits !== c.candidateChecks - c.planned ||
      c.conclusive > c.applicable ||
      outcomeSum !== c.planned ||
      c.findings !== c.checksWithFindings
    ) {
      return null;
    }

    if (!checkResultsTruncated) {
      if (results.length !== c.planned) {
        return null;
      }
      const actualConclusive = results.filter(
        (r) =>
          r.conclusive &&
          r.outcome !== "not-applicable" &&
          r.outcome !== "skipped" &&
          r.outcome !== "untested" &&
          r.outcome !== "cancelled" &&
          r.outcome !== "error" &&
          r.confidence !== "suspected"
      ).length;
      const actualPassed = results.filter((r) => r.outcome === "passed").length;
      const actualFindings = results.filter((r) => r.outcome === "finding").length;
      if (
        actualConclusive !== c.conclusive ||
        actualPassed !== c.passed ||
        actualFindings !== c.checksWithFindings
      ) {
        return null;
      }
    }

    if (!findingsTruncated) {
      const uniqueIds = new Set(findings.map((f) => f.findingId));
      if (uniqueIds.size !== c.uniqueFindings) {
        return null;
      }
    }

    // Reject impossible score metadata or recalculate strictly using trusted policy
    if (isPlainObject(raw.scoreSummary)) {
      const s = raw.scoreSummary.score;
      if (s !== null && (typeof s !== "number" || !Number.isFinite(s) || s < 0 || s > 100)) {
        return null;
      }
      if (raw.scoreSummary.policyVersion !== SECURITY_SCORING_POLICY.version) {
        return null;
      }
    } else {
      return null;
    }

    const provisionalRecord: PersistedSecurityScanRecord = {
      schemaVersion: SECURITY_STORAGE_SCHEMA_VERSION,
      scanId: raw.scanId,
      scope: raw.scope as SecurityScanSummary["scope"],
      workspaceId: expectedWorkspaceId,
      workspaceFolder: raw.workspaceFolder.slice(0, 512),
      targetOrigin: normalizedOrigin,
      status: raw.status as SecurityScanSummary["status"],
      startedAt: raw.startedAt,
      completedAt: raw.completedAt,
      durationMs: raw.durationMs,
      allowMutatingMethods: Boolean(raw.allowMutatingMethods),
      planTruncated,
      budgetTruncated,
      findingsTruncated,
      checkResultsTruncated,
      scopeUnknown,
      endpointFingerprints: isPlainObject(raw.endpointFingerprints)
        ? (Object.fromEntries(
            Object.entries(raw.endpointFingerprints)
              .filter(
                ([k, v]) => SAFE_FINDING_ID_PATTERN.test(k) && typeof v === "string"
              )
              .slice(0, 500)
          ) as Record<string, string>)
        : undefined,
      httpRequestsUsed: raw.httpRequestsUsed,
      httpRequestBudget: raw.httpRequestBudget,
      counts: raw.counts,
      scoreSummary: raw.scoreSummary as unknown as PersistedSecurityScanRecord["scoreSummary"],
      diagnosticCodes: Array.isArray(raw.diagnosticCodes)
        ? raw.diagnosticCodes
            .filter((c): c is PersistedSecurityScanRecord["diagnosticCodes"][number] => typeof c === "string")
            .slice(0, 64)
        : [],
      results: results.slice(0, this.maxCheckResultsPerScan),
      findings: findings.slice(0, this.maxFindingsPerScan),
    };

    // Always recompute scoreSummary authoritatively from validated structural fields
    provisionalRecord.scoreSummary = calculateObservedSecurityScore(provisionalRecord, {
      findingsTruncated: findingsTruncated || checkResultsTruncated,
      scopeUnknown,
    });

    if (endpointSignatures) {
      const referencedIds = new Set<string>([
        ...provisionalRecord.results.map((r) => r.endpointId),
        ...provisionalRecord.findings.map((f) => f.endpointId),
      ]);
      let stale = false;
      for (const epId of referencedIds) {
        const currentSig = endpointSignatures.get(epId);
        if (!currentSig) {
          stale = true;
          break;
        }
        const checkMatch = provisionalRecord.results.find((r) => r.endpointId === epId);
        const findingMatch = provisionalRecord.findings.find((f) => f.endpointId === epId);
        if (
          (checkMatch &&
            (checkMatch.method !== currentSig.method ||
              checkMatch.pathTemplate !== sanitizeTemplatePath(currentSig.path))) ||
          (findingMatch &&
            (findingMatch.method !== currentSig.method ||
              findingMatch.endpointPath !== sanitizeTemplatePath(currentSig.path))) ||
          (currentSig.fingerprint &&
            provisionalRecord.endpointFingerprints?.[epId] !== undefined &&
            provisionalRecord.endpointFingerprints[epId] !== currentSig.fingerprint)
        ) {
          stale = true;
          break;
        }
      }
      provisionalRecord.stale = stale;
    }

    return provisionalRecord;
  }

  private async readNormalizedState(
    workspaceId: string,
    endpointSignatures?: ReadonlyMap<string, EndpointSignature>
  ): Promise<{
    state: PersistedSecurityStorageState;
    diagnostics: SecurityStorageDiagnostic[];
  }> {
    const diagnostics: SecurityStorageDiagnostic[] = [];
    const fileName = this.getFilename(workspaceId);
    let raw: unknown;

    try {
      raw = await this.storage.readJsonFile<unknown>(fileName);
    } catch {
      diagnostics.push({
        code: "SECURITY_STORAGE_CORRUPTION_RECOVERED",
        severity: "warning",
        message: "Security storage could not be read and recovered to an empty state.",
      });
      return { state: this.createEmptyState(workspaceId), diagnostics };
    }

    if (raw === undefined) {
      return { state: this.createEmptyState(workspaceId), diagnostics };
    }

    if (
      !isPlainObject(raw) ||
      raw.schemaVersion !== SECURITY_STORAGE_SCHEMA_VERSION ||
      raw.workspaceId !== workspaceId ||
      !Array.isArray(raw.scans)
    ) {
      diagnostics.push({
        code: "SECURITY_STORAGE_CORRUPTION_RECOVERED",
        severity: "warning",
        message:
          "Security storage failed schema version or workspace ownership validation and was reset safely.",
      });
      return { state: this.createEmptyState(workspaceId), diagnostics };
    }

    const serializedSize = Buffer.byteLength(JSON.stringify(raw), "utf8");
    if (serializedSize > this.maxFileBytes * 2) {
      diagnostics.push({
        code: "SECURITY_STORAGE_CORRUPTION_RECOVERED",
        severity: "warning",
        message: "Oversized security storage payload rejected and recovered cleanly.",
      });
      return { state: this.createEmptyState(workspaceId), diagnostics };
    }

    const validScans: PersistedSecurityScanRecord[] = [];
    let droppedAny = false;
    for (const item of raw.scans) {
      const clean = this.validateAndSanitizeStoredScan(
        item,
        workspaceId,
        endpointSignatures
      );
      if (!clean) {
        droppedAny = true;
        continue;
      }
      validScans.push(clean);
      if (validScans.length >= this.maxScans) break;
    }

    if (droppedAny) {
      diagnostics.push({
        code: "SECURITY_STORAGE_CORRUPTION_RECOVERED",
        severity: "warning",
        message:
          "One or more invalid persisted security scan records were discarded during validation.",
      });
    }

    return {
      state: {
        schemaVersion: SECURITY_STORAGE_SCHEMA_VERSION,
        workspaceId,
        scans: validScans,
      },
      diagnostics,
    };
  }

  public async saveScan(
    workspaceId: string,
    scan: SecurityScanSummary
  ): Promise<{
    saved: boolean;
    record: PersistedSecurityScanRecord;
    diagnostics: SecurityStorageDiagnostic[];
  }> {
    return this.enqueue(workspaceId, async () => {
      const diagnostics: SecurityStorageDiagnostic[] = [];
      const { state } = await this.readNormalizedState(workspaceId);

      // Sort findings deterministically by severity priority before applying retention limit
      const sortedFindings = [...scan.findings].sort((a, b) => {
        if (SEVERITY_PRIORITY[b.severity] !== SEVERITY_PRIORITY[a.severity]) {
          return SEVERITY_PRIORITY[b.severity] - SEVERITY_PRIORITY[a.severity];
        }
        return a.findingId.localeCompare(b.findingId);
      });

      const sanitizedFindings: PersistedSecurityFinding[] = [];
      for (const f of sortedFindings) {
        const clean = sanitizeFindingToPersisted(f);
        if (clean) sanitizedFindings.push(clean);
      }

      const findingsTruncated = sanitizedFindings.length > this.maxFindingsPerScan;
      const retainedFindings = sanitizedFindings.slice(0, this.maxFindingsPerScan);
      if (findingsTruncated) {
        diagnostics.push({
          code: "SECURITY_STORAGE_FINDINGS_TRUNCATED",
          severity: "warning",
          message: `Persisted findings truncated from ${sanitizedFindings.length} to max ${this.maxFindingsPerScan}; score marked incomplete.`,
        });
      }

      const sanitizedResults: PersistedSecurityCheckRecord[] = [];
      for (const r of scan.results) {
        const clean = sanitizeCheckToPersisted(r);
        if (clean) sanitizedResults.push(clean);
      }
      const checkResultsTruncated =
        sanitizedResults.length > this.maxCheckResultsPerScan;
      const retainedResults = sanitizedResults.slice(
        0,
        this.maxCheckResultsPerScan
      );
      if (checkResultsTruncated) {
        diagnostics.push({
          code: "SECURITY_STORAGE_RESULTS_TRUNCATED",
          severity: "warning",
          message: `Persisted check results truncated from ${sanitizedResults.length} to max ${this.maxCheckResultsPerScan}.`,
        });
      }

      const originCheck = validateLoopbackBaseUrl(scan.targetOrigin);
      const safeOrigin =
        originCheck.valid && originCheck.url
          ? originCheck.url.origin
          : "http://localhost:3000";

      const record: PersistedSecurityScanRecord = {
        schemaVersion: SECURITY_STORAGE_SCHEMA_VERSION,
        scanId: SAFE_SCAN_ID_PATTERN.test(scan.scanId)
          ? scan.scanId
          : `scan_sanitized_${Date.now()}`,
        scope: scan.scope,
        workspaceId,
        workspaceFolder: scan.workspaceFolder.slice(0, 512),
        targetOrigin: safeOrigin,
        status: scan.status,
        startedAt: isValidIsoTimestamp(scan.startedAt)
          ? scan.startedAt
          : new Date().toISOString(),
        completedAt: isValidIsoTimestamp(scan.completedAt)
          ? scan.completedAt
          : new Date().toISOString(),
        durationMs: Math.max(0, Math.floor(scan.durationMs)),
        allowMutatingMethods: Boolean(scan.allowMutatingMethods),
        planTruncated: Boolean(scan.planTruncated),
        budgetTruncated: Boolean(scan.budgetTruncated),
        findingsTruncated,
        checkResultsTruncated,
        scopeUnknown: Boolean(scan.scopeUnknown),
        endpointFingerprints: scan.endpointFingerprints,
        httpRequestsUsed: Math.max(0, Math.floor(scan.httpRequestsUsed)),
        httpRequestBudget: Math.max(1, Math.floor(scan.httpRequestBudget)),
        counts: scan.counts,
        scoreSummary: calculateObservedSecurityScore(scan, {
          findingsTruncated: findingsTruncated || checkResultsTruncated,
        }),
        diagnosticCodes: scan.diagnostics.map((d) => d.code).slice(0, 64),
        results: retainedResults,
        findings: retainedFindings,
      };

      const nextScans = [
        record,
        ...state.scans.filter((s) => s.scanId !== record.scanId),
      ];
      let evictedCount = 0;
      if (nextScans.length > this.maxScans) {
        evictedCount += nextScans.length - this.maxScans;
        nextScans.length = this.maxScans;
      }

      const nextState: PersistedSecurityStorageState = {
        schemaVersion: SECURITY_STORAGE_SCHEMA_VERSION,
        workspaceId,
        scans: nextScans,
      };

      while (
        Buffer.byteLength(JSON.stringify(nextState), "utf8") > this.maxFileBytes &&
        nextState.scans.length > 1
      ) {
        nextState.scans.pop();
        evictedCount += 1;
      }

      if (evictedCount > 0) {
        diagnostics.push({
          code: "SECURITY_STORAGE_EVICTED_OLDEST",
          severity: "info",
          message: `Evicted ${evictedCount} oldest security scan(s) to remain within retention limits.`,
        });
      }

      if (Buffer.byteLength(JSON.stringify(nextState), "utf8") > this.maxFileBytes) {
        diagnostics.push({
          code: "SECURITY_STORAGE_WRITE_FAILED",
          severity: "error",
          message: `Single scan record exceeds max storage file limit (${this.maxFileBytes} bytes).`,
        });
        return { saved: false, record, diagnostics };
      }

      try {
        await this.storage.writeJsonFile(this.getFilename(workspaceId), nextState);
        return { saved: true, record, diagnostics };
      } catch {
        diagnostics.push({
          code: "SECURITY_STORAGE_WRITE_FAILED",
          severity: "error",
          message: "Failed to persist security scan record to workspace storage.",
        });
        return { saved: false, record, diagnostics };
      }
    });
  }

  public async loadScanHistory(
    workspaceId: string,
    options?: {
      targetOrigin?: string;
      workspaceFolder?: string;
      endpointSignatures?: ReadonlyMap<string, EndpointSignature>;
    }
  ): Promise<{
    scans: PersistedSecurityScanRecord[];
    diagnostics: SecurityStorageDiagnostic[];
  }> {
    return this.enqueue(workspaceId, async () => {
      const { state, diagnostics } = await this.readNormalizedState(
        workspaceId,
        options?.endpointSignatures
      );

      let normalizedTarget: string | undefined;
      if (options?.targetOrigin) {
        const chk = validateLoopbackBaseUrl(options.targetOrigin);
        if (!chk.valid || !chk.url) {
          return { scans: [], diagnostics };
        }
        normalizedTarget = chk.url.origin;
      }

      const filtered = state.scans.filter((scan) => {
        if (normalizedTarget && scan.targetOrigin !== normalizedTarget) {
          return false;
        }
        if (options?.workspaceFolder && scan.workspaceFolder !== options.workspaceFolder) {
          return false;
        }
        return true;
      });

      return { scans: filtered, diagnostics };
    });
  }

  public async loadLatestScanForTarget(
    workspaceId: string,
    targetOrigin: string,
    workspaceFolder?: string,
    endpointSignatures?: ReadonlyMap<string, EndpointSignature>
  ): Promise<{
    scan: PersistedSecurityScanRecord | undefined;
    diagnostics: SecurityStorageDiagnostic[];
  }> {
    const res = await this.loadScanHistory(workspaceId, {
      targetOrigin,
      workspaceFolder,
      endpointSignatures,
    });
    return {
      scan: res.scans[0],
      diagnostics: res.diagnostics,
    };
  }

  public async loadSanitizedFindings(
    workspaceId: string,
    options?: {
      targetOrigin?: string;
      workspaceFolder?: string;
      scanId?: string;
    }
  ): Promise<{
    findings: SecurityFinding[];
    diagnostics: SecurityStorageDiagnostic[];
  }> {
    const history = await this.loadScanHistory(workspaceId, {
      targetOrigin: options?.targetOrigin,
      workspaceFolder: options?.workspaceFolder,
    });

    const targetScans = options?.scanId
      ? history.scans.filter((s) => s.scanId === options.scanId)
      : history.scans.slice(0, 1);

    const out: SecurityFinding[] = [];
    for (const scan of targetScans) {
      for (const f of scan.findings) {
        out.push(reconstructSecurityFinding(f));
      }
    }
    return { findings: out, diagnostics: history.diagnostics };
  }

  public async clearSecurityHistory(
    workspaceId: string,
    options?: { targetOrigin?: string }
  ): Promise<void> {
    await this.enqueue(workspaceId, async () => {
      if (!options?.targetOrigin) {
        await this.storage.writeJsonFile(
          this.getFilename(workspaceId),
          this.createEmptyState(workspaceId)
        );
        return;
      }

      const chk = validateLoopbackBaseUrl(options.targetOrigin);
      const normalizedTarget = chk.valid && chk.url ? chk.url.origin : undefined;
      const { state } = await this.readNormalizedState(workspaceId);
      const remaining = normalizedTarget
        ? state.scans.filter((s) => s.targetOrigin !== normalizedTarget)
        : state.scans;
      await this.storage.writeJsonFile(this.getFilename(workspaceId), {
        schemaVersion: SECURITY_STORAGE_SCHEMA_VERSION,
        workspaceId,
        scans: remaining,
      });
    });
  }
}
