import type {
  AuthenticationConfiguration,
  DiscoveredEndpoint,
  HttpMethod,
  RequestExecutionErrorCode,
} from "./api";
import type { GeneratedTestCase } from "./testing";

export type SecurityCheckId =
  | "auth.missing-credentials"
  | "auth.invalid-credentials"
  | "authz.dual-identity-boundary"
  | "validation.negative-contract"
  | "error.sensitive-disclosure"
  | "headers.transport-and-cors"
  | "tls.transport-hygiene";

export type SecurityCheckCategory =
  | "authentication"
  | "authorization"
  | "input-validation"
  | "error-disclosure"
  | "security-headers"
  | "tls-transport";

export type SecurityCheckOutcome =
  | "passed"
  | "finding"
  | "inconclusive"
  | "untested"
  | "skipped"
  | "not-applicable"
  | "cancelled"
  | "error";

export type SecuritySeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "informational";

export type SecurityConfidence = "confirmed" | "suspected" | "informational";

export type SecurityEvidenceCode =
  | "AUTH_REJECTED_401_403"
  | "UNAUTHENTICATED_2XX_OBSERVED"
  | "UNAUTHENTICATED_LOGIN_OR_ERROR_2XX"
  | "AUTH_REDIRECT_3XX"
  | "AUTH_NOT_FOUND_404"
  | "AUTH_SERVER_ERROR_5XX"
  | "PUBLIC_ENDPOINT_NO_AUTH_REQUIRED"
  | "UNKNOWN_AUTH_REQUIREMENT"
  | "UNSUPPORTED_AUTH_SCHEME"
  | "COMBINED_AUTH_UNSUPPORTED"
  | "DUAL_IDENTITY_CONFIG_MISSING"
  | "AUTHZ_OWNERSHIP_POLICY_MISSING"
  | "VALIDATION_4XX_OBSERVED"
  | "INPUT_VALIDATION_5XX_CRASH"
  | "UNEXPECTED_INVALID_INPUT_2XX"
  | "VALIDATION_BEHAVIOR_UNDOCUMENTED"
  | "STACK_TRACE_INDICATOR"
  | "DATABASE_ERROR_INDICATOR"
  | "INTERNAL_PATH_INDICATOR"
  | "DEVELOPMENT_DEBUG_INDICATOR"
  | "NO_ERROR_DISCLOSURE_INDICATORS"
  | "MISSING_X_CONTENT_TYPE_OPTIONS"
  | "SENSITIVE_CACHE_CONTROL_WEAK"
  | "PERMISSIVE_CORS_WITH_CREDENTIALS"
  | "CORS_WILDCARD_ALLOW_ORIGIN"
  | "LOCAL_HTTP_HSTS_NOT_APPLICABLE"
  | "HEADERS_CONTEXT_ACCEPTABLE"
  | "TLS_VERIFICATION_FAILED"
  | "TLS_HOSTNAME_MISMATCH"
  | "LOCAL_HTTP_PLAIN_TRANSPORT"
  | "HTTPS_TLS_VERIFIED"
  | "TRANSPORT_ERROR"
  | "MUTATING_EXCLUDED"
  | "MISSING_REQUIRED_CONFIG"
  | "BUDGET_LIMIT_REACHED"
  | "SCAN_CANCELLED";

export interface SecurityObservationIndicator {
  code: SecurityEvidenceCode;
  count: number;
  detail?: string;
}

export interface SecurityFinding {
  findingId: string;
  endpointId: string;
  endpointPath: string;
  method: HttpMethod;
  checkId: SecurityCheckId;
  category: SecurityCheckCategory;
  outcome: "finding";
  severity: SecuritySeverity;
  confidence: SecurityConfidence;
  evidenceCode: SecurityEvidenceCode;
  observations: SecurityObservationIndicator[];
  httpStatus: number | null;
  explanation: string;
  recommendation: string;
  localDevContext: string;
  timestamp: string;
}

export type PlannedCheckApplicability =
  | "applicable"
  | "not-applicable"
  | "untested"
  | "skipped";

export interface PlannedSecurityCheck {
  planId: string;
  checkId: SecurityCheckId;
  category: SecurityCheckCategory;
  endpointId: string;
  workspaceFolder: string;
  method: HttpMethod;
  pathTemplate: string;
  mutatingMethod: boolean;
  applicability: PlannedCheckApplicability;
  applicabilityReason: string;
  evidenceCodeIfStatic?: SecurityEvidenceCode;
  /**
   * For active probes, optional prebuilt safe input case derived from Phase 3B.
   */
  probeTestCase?: GeneratedTestCase;
  /**
   * Optional endpoint contract reference kept in host memory during orchestration.
   */
  endpointRef?: DiscoveredEndpoint;
}

export interface SecurityCheckPlan {
  plannedAt: string;
  workspaceFolder: string;
  targetOrigin: string;
  candidateChecks: number;
  candidateApplicableChecks: number;
  omittedDueToLimits: number;
  omittedApplicableChecks: number;
  omittedTotalByCategory?: Partial<Record<SecurityCheckCategory, number>>;
  omittedApplicableByCategory?: Partial<Record<SecurityCheckCategory, number>>;
  checks: PlannedSecurityCheck[];
  planTruncated: boolean;
  diagnostics: SecurityScanDiagnostic[];
}

export interface DualIdentityAuthzConfig {
  primaryAuth?: AuthenticationConfiguration;
  secondaryAuth?: AuthenticationConfiguration;
  distinctIdentitiesConfirmed?: boolean;
  disposableFixtureConfirmed?: boolean;
  resourceIdsByEndpoint?: Record<string, Record<string, string>>;
  ownershipMap?: Record<string, string>;
  expectedAccessPolicy?: Record<string, "deny-secondary" | "allow-secondary">;
}

export interface SecurityCheckExecutionResult {
  planId: string;
  checkId: SecurityCheckId;
  category: SecurityCheckCategory;
  endpointId: string;
  method: HttpMethod;
  pathTemplate: string;
  outcome: SecurityCheckOutcome;
  executedNetworkRequest: boolean;
  conclusive: boolean;
  severity?: SecuritySeverity;
  confidence?: SecurityConfidence;
  evidenceCodes: SecurityEvidenceCode[];
  observations: SecurityObservationIndicator[];
  findingIds: string[];
  httpStatus: number | null;
  transportErrorCode?: RequestExecutionErrorCode;
  durationMs: number;
  note: string;
}

export interface SecurityScanDiagnostic {
  code:
    | "SCAN_LIMIT_CHECK_CAP"
    | "SCAN_LIMIT_HTTP_BUDGET"
    | "MUTATING_CHECKS_EXCLUDED"
    | "MUTATING_CONFIRMATION_DECLINED"
    | "WORKSPACE_UNTRUSTED"
    | "UNAPPROVED_ORIGIN"
    | "SCAN_CANCELLED"
    | "AGGREGATE_TIMEOUT_REACHED"
    | "CONCURRENT_SCAN_BLOCKED"
    | "AUTHZ_UNTESTED_MISSING_CONFIG"
    | "TLS_LOCAL_CONTEXT"
    | "INFERRED_ENDPOINT_CONSERVATIVE";
  severity: "info" | "warning" | "error";
  message: string;
  endpointId?: string;
  checkId?: SecurityCheckId;
}

export interface SecurityScanCounts {
  candidateChecks: number;
  planned: number;
  omittedDueToLimits: number;
  omittedTotalByCategory?: Partial<Record<SecurityCheckCategory, number>>;
  omittedApplicableByCategory?: Partial<Record<SecurityCheckCategory, number>>;
  applicable: number;
  executed: number;
  conclusive: number;
  passed: number;
  findings: number;
  checksWithFindings: number;
  uniqueFindings: number;
  inconclusive: number;
  untested: number;
  skipped: number;
  notApplicable: number;
  cancelled: number;
  errors: number;
}

export interface SecurityScanProgress extends SecurityScanCounts {
  scanId: string;
  status: "running" | "completed" | "cancelled" | "failed" | "limit-reached";
  httpRequestsUsed: number;
  httpRequestBudget: number;
  currentEndpointId?: string;
  currentCheckId?: SecurityCheckId;
}

export interface SecurityScanSummary {
  scanId: string;
  scope: "endpoint" | "selected" | "workspace";
  workspaceId: string;
  workspaceFolder: string;
  targetOrigin: string;
  baseUrl: string;
  status: "completed" | "cancelled" | "failed" | "limit-reached";
  startedAt: string;
  completedAt: string;
  durationMs: number;
  allowMutatingMethods: boolean;
  planTruncated: boolean;
  budgetTruncated: boolean;
  scopeUnknown?: boolean;
  endpointFingerprints?: Record<string, string>;
  httpRequestsUsed: number;
  httpRequestBudget: number;
  counts: SecurityScanCounts;
  results: SecurityCheckExecutionResult[];
  findings: SecurityFinding[];
  diagnostics: SecurityScanDiagnostic[];
}

// ============================================================================
// Phase 3E: Coverage, Conservative Scoring & Sanitized Security Storage
// ============================================================================

export type SecurityScoreStatus =
  | "unscanned"
  | "insufficient-evidence"
  | "partial"
  | "scored";

export type SecurityScoreWithholdingReason =
  | "UNSCANNED"
  | "NO_APPLICABLE_CHECKS"
  | "NO_CONCLUSIVE_CHECKS"
  | "COVERAGE_BELOW_THRESHOLD"
  | "MIN_CONCLUSIVE_CHECKS_NOT_MET"
  | "UNKNOWN_CANDIDATE_SCOPE"
  | "SCAN_TRUNCATED"
  | "SCAN_CANCELLED"
  | "SCAN_FAILED_OR_INCOMPLETE"
  | "INCOMPLETE_PERSISTED_FINDINGS";

export interface SecurityCategoryCoverage {
  category: SecurityCheckCategory;
  candidateChecks: number;
  plannedChecks: number;
  omittedDueToLimits: number;
  applicableChecks: number;
  attemptedChecks: number;
  conclusiveChecks: number;
  passedChecks: number;
  checksWithFindings: number;
  inconclusiveChecks: number;
  untestedChecks: number;
  skippedChecks: number;
  cancelledChecks: number;
  notApplicableChecks: number;
  errorChecks: number;
  conclusiveCoveragePercent: number | null;
  attemptedCoveragePercent: number | null;
}

export interface SecurityCoverageSummary {
  candidateChecks: number;
  plannedChecks: number;
  omittedDueToLimits: number;
  applicableChecks: number;
  attemptedChecks: number;
  conclusiveChecks: number;
  passedChecks: number;
  checksWithFindings: number;
  uniqueFindingsCount: number;
  inconclusiveChecks: number;
  untestedChecks: number;
  skippedChecks: number;
  cancelledChecks: number;
  notApplicableChecks: number;
  errorChecks: number;
  conclusiveCoveragePercent: number | null;
  attemptedCoveragePercent: number | null;
  partialCoverage: boolean;
  scopeUnknown: boolean;
  untestedCategories: SecurityCheckCategory[];
  byCategory: Record<SecurityCheckCategory, SecurityCategoryCoverage>;
}

export interface SecurityScoringPolicy {
  version: string;
  coverageThresholdPercent: number;
  minConclusiveChecks: number;
  confirmedDeductions: Record<SecuritySeverity, number>;
  suspectedDeductions: Record<SecuritySeverity, number>;
}

export interface SecurityScoreDeduction {
  findingId: string;
  checkId: SecurityCheckId;
  category: SecurityCheckCategory;
  evidenceCode: SecurityEvidenceCode;
  severity: SecuritySeverity;
  confidence: SecurityConfidence;
  classification: "confirmed-weakness" | "suspected-weakness" | "contextual-observation" | "informational";
  pointsDeducted: number;
  reason: string;
}

export interface SecurityScoreSummary {
  policyVersion: string;
  status: SecurityScoreStatus;
  score: number | null;
  scoreLabel: string;
  isObservedLocalScore: true;
  coverage: SecurityCoverageSummary;
  uniqueFindingCount: number;
  deductions: SecurityScoreDeduction[];
  totalPointsDeducted: number;
  untestedCategories: SecurityCheckCategory[];
  withholdingReasons: SecurityScoreWithholdingReason[];
  scanScope?: SecurityScanSummary["scope"];
  targetOrigin?: string;
  scanTimestamp?: string;
  limitations: string[];
}

export interface PersistedSecurityObservation {
  code: SecurityEvidenceCode;
  count: number;
}

export interface PersistedSecurityFinding {
  findingId: string;
  endpointId: string;
  endpointPath: string;
  method: HttpMethod;
  checkId: SecurityCheckId;
  category: SecurityCheckCategory;
  outcome: "finding";
  severity: SecuritySeverity;
  confidence: SecurityConfidence;
  evidenceCode: SecurityEvidenceCode;
  observations: PersistedSecurityObservation[];
  httpStatus: number | null;
  explanationTemplateId: SecurityEvidenceCode;
  recommendationTemplateId: SecurityEvidenceCode;
  timestamp: string;
}

export interface PersistedSecurityCheckRecord {
  planId: string;
  checkId: SecurityCheckId;
  category: SecurityCheckCategory;
  endpointId: string;
  method: HttpMethod;
  pathTemplate: string;
  outcome: SecurityCheckOutcome;
  executedNetworkRequest: boolean;
  conclusive: boolean;
  severity?: SecuritySeverity;
  confidence?: SecurityConfidence;
  evidenceCodes: SecurityEvidenceCode[];
  httpStatus: number | null;
  transportErrorCode?: RequestExecutionErrorCode;
  durationMs: number;
}

export interface PersistedSecurityScanRecord {
  schemaVersion: number;
  scanId: string;
  scope: SecurityScanSummary["scope"];
  workspaceId: string;
  workspaceFolder: string;
  targetOrigin: string;
  status: SecurityScanSummary["status"];
  startedAt: string;
  completedAt: string;
  durationMs: number;
  allowMutatingMethods: boolean;
  planTruncated: boolean;
  budgetTruncated: boolean;
  findingsTruncated: boolean;
  checkResultsTruncated: boolean;
  scopeUnknown: boolean;
  endpointFingerprints?: Record<string, string>;
  httpRequestsUsed: number;
  httpRequestBudget: number;
  counts: SecurityScanCounts;
  scoreSummary: SecurityScoreSummary;
  diagnosticCodes: Array<SecurityScanDiagnostic["code"]>;
  results: PersistedSecurityCheckRecord[];
  findings: PersistedSecurityFinding[];
  stale?: boolean;
}

export interface PersistedSecurityStorageState {
  schemaVersion: number;
  workspaceId: string;
  scans: PersistedSecurityScanRecord[];
}

export interface SecurityScanOptions {
  scope: "endpoint" | "selected" | "workspace";
  baseUrl: string;
  workspaceId: string;
  workspaceFolder: string;
  categories?: SecurityCheckCategory[];
  allowMutatingMethods?: boolean;
  configuredInputsByEndpoint?: Record<string, Record<string, string>>;
  endpointAuthPolicies?: Record<string, "required" | "public">;
  configuredAuth?: AuthenticationConfiguration;
  endpointAuthOverrides?: Record<string, AuthenticationConfiguration>;
  sensitiveEndpoints?: Record<string, boolean>;
  dualIdentityConfig?: DualIdentityAuthzConfig;
  maxPlannedChecks?: number;
  maxHttpRequests?: number;
  readOnlyConcurrency?: number;
  perRequestTimeoutMs?: number;
  aggregateTimeoutMs?: number;
  trustedCa?: string | Uint8Array | Array<string | Uint8Array>;
  signal?: AbortSignal;
  onProgress?: (progress: SecurityScanProgress) => void;
}
