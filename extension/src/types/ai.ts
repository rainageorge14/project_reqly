import type {
  DiscoveredEndpoint,
  HttpMethod,
  MetadataConfidence,
  RequestExecutionErrorCode,
} from "./api";
import type {
  SecurityCheckCategory,
  SecurityConfidence,
  SecurityEvidenceCode,
  SecurityFinding,
  SecuritySeverity,
} from "./security";
import type {
  AssertionDiagnosticCode,
  AssertionOutcome,
  AssertionProvenance,
  ResponseAssertion,
  ResponseAssertionType,
  TestCaseExecutionResult,
  TestCaseVariant,
  TestCategory,
  TestGenerationConfidence,
} from "./testing";

export type AiProviderId = "gemini";

export type AiModelVerificationState = "unverified" | "verified" | "invalid";

export type AiErrorCode =
  | "AI_KEY_MISSING"
  | "AI_KEY_INVALID"
  | "AI_ACCESS_DENIED"
  | "AI_MODEL_UNSUPPORTED"
  | "AI_RATE_LIMITED"
  | "AI_QUOTA_EXHAUSTED"
  | "AI_TIMEOUT"
  | "AI_NETWORK_ERROR"
  | "AI_CANCELLED"
  | "AI_MALFORMED_RESPONSE"
  | "AI_CONCURRENT_BLOCKED"
  | "AI_PROVIDER_UNAVAILABLE"
  | "AI_RESPONSE_TOO_LARGE"
  | "AI_CONSENT_INVALID"
  | "AI_STALE_TARGET"
  | "AI_INVALID_CONTEXT"
  | "AI_INVALID_EVIDENCE_REF"
  | "AI_INVALID_RESPONSE"
  | "AI_DEADLINE_EXCEEDED";

export interface AiProviderError {
  code: AiErrorCode;
  provider: AiProviderId;
  message: string;
  httpStatus?: number;
  retryAfterSeconds?: number;
  retryable: boolean;
}

export interface AiModelMetadata {
  id: string;
  displayName: string;
  description?: string;
  supportedGenerationMethods: string[];
  inputTokenLimit?: number;
  outputTokenLimit?: number;
  supportsGenerateContent: boolean;
  /**
   * Model metadata confirms endpoint/operation support only — never available quota.
   */
  metadataVerifiedOnly: true;
}

export interface AiModelVerificationResult {
  provider: AiProviderId;
  model: string;
  status: AiModelVerificationState;
  verifiedAt?: string;
  modelMetadata?: AiModelMetadata;
  error?: AiProviderError;
}

/**
 * Safe webview-projectable AI provider state. Never contains raw API keys.
 */
export interface AiProviderStatus {
  provider: AiProviderId;
  hasApiKey: boolean;
  selectedModel: string;
  modelStatus: AiModelVerificationState;
  credentialRevision: string;
  availableModelsCount?: number;
  lastVerifiedAt?: string;
  lastErrorCode?: AiErrorCode;
}

export interface AiProviderRequest {
  model: string;
  systemInstruction: string;
  prompt: string;
  responseMimeType?: "application/json";
  responseSchema?: Record<string, unknown>;
  temperature?: number;
  maxOutputTokens?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface AiProviderResponse {
  provider: AiProviderId;
  model: string;
  text: string;
  finishReason?: string;
  usageMetadata?: {
    promptTokenCount?: number;
    candidatesTokenCount?: number;
    totalTokenCount?: number;
  };
  latencyMs: number;
}

export interface AiProvider {
  readonly providerId: AiProviderId;

  listModels(options?: {
    signal?: AbortSignal;
    timeoutMs?: number;
    maxModels?: number;
  }): Promise<
    | { ok: true; models: AiModelMetadata[] }
    | { ok: false; error: AiProviderError }
  >;

  verifyModel(
    model: string,
    options?: {
      signal?: AbortSignal;
      timeoutMs?: number;
    }
  ): Promise<AiModelVerificationResult>;

  generateContent(
    request: AiProviderRequest
  ): Promise<
    | { ok: true; response: AiProviderResponse }
    | { ok: false; error: AiProviderError }
  >;
}

// ============================================================================
// Phase 4C: Privacy-First Redaction, Grounded Prompt & Advisory Output Contracts
// ============================================================================

export const AI_DIGEST_SCHEMA_VERSION = "1.0.0";
export const AI_PROMPT_SCHEMA_VERSION = "1.1.0";
export const AI_RESPONSE_SCHEMA_VERSION = "1.0.0";

export const AI_ADVISORY_NOTICE =
  "AI-generated failure analysis is strictly advisory, may be inaccurate or incomplete, and requires developer verification. Deterministic test results, security findings, and scores remain authoritative.";

export type AiAnalysisTargetKind =
  | "failed-test"
  | "security-finding"
  | "manual-response";

export interface AiManualResponseSnapshot {
  snapshotId: string;
  capturedAt: string;
  method: HttpMethod;
  pathTemplate: string;
  status: number;
  latencyMs: number;
  sizeBytes: number;
  contentType?: string;
  truncated: boolean;
  redirected?: boolean;
  transportErrorCode?: RequestExecutionErrorCode;
}

export type AiDiagnosticInput =
  | {
      kind: "failed-test";
      testResult: TestCaseExecutionResult;
      endpoint?: DiscoveredEndpoint;
      assertionsMeta?: ResponseAssertion[];
      openapiVersionHint?: "3.0" | "3.1";
    }
  | {
      kind: "security-finding";
      finding: SecurityFinding;
      endpoint?: DiscoveredEndpoint;
    }
  | {
      kind: "manual-response";
      snapshot: AiManualResponseSnapshot;
      endpoint?: DiscoveredEndpoint;
    };

export type AiNormalizedMediaType =
  | "application/json"
  | "text/plain"
  | "text/html"
  | "application/xml"
  | "application/x-www-form-urlencoded"
  | "multipart/form-data"
  | "other"
  | "none";

export interface AiNormalizedAssertionRecord {
  type: ResponseAssertionType;
  provenance: AssertionProvenance;
  strict: boolean;
  outcome: AssertionOutcome;
  diagnosticCodes: Array<AssertionDiagnosticCode | "UNSUPPORTED_DIAGNOSTIC">;
  structuralPaths: string[];
  partialValidation: boolean;
}

export interface SanitizedTestDiagnosticMeta {
  category: TestCategory;
  variant: TestCaseVariant;
  confidence: TestGenerationConfidence;
  status: "failed" | "error" | "inconclusive";
  expectedStatuses?: number[];
  schemaConstraints?: {
    expectedTypes: string[];
    requiredFieldsCount: number;
    hasNumericBounds: boolean;
    hasStringLengthBounds: boolean;
    hasEnumConstraint: boolean;
    hasPartialSchema: boolean;
  };
  assertions: AiNormalizedAssertionRecord[];
}

export interface SanitizedSecurityDiagnosticMeta {
  checkCategory: SecurityCheckCategory;
  severity: SecuritySeverity;
  confidence: SecurityConfidence;
  evidenceCode: SecurityEvidenceCode | "UNSUPPORTED_EVIDENCE";
  observationCodes: Array<{
    code: SecurityEvidenceCode | "UNSUPPORTED_EVIDENCE";
    count: number;
  }>;
  isInformationalObservation: boolean;
  localDevContextNote: "local-dev-context" | "loopback-plain-http" | "standard";
  confidenceStatus:
    | "confirmed-observation"
    | "suspected-observation"
    | "informational-observation";
}

export interface SanitizedManualDiagnosticMeta {
  snapshotCapturedAt: string;
  redirected?: boolean;
  endpointConfidence?: MetadataConfidence;
}

export interface SanitizedFailureDigest {
  schemaVersion: string;
  targetKind: AiAnalysisTargetKind;
  method: HttpMethod;
  endpointLabel: string;
  observedHttpStatus: number | null;
  statusClass: "2xx" | "3xx" | "4xx" | "5xx" | "none";
  mediaType: AiNormalizedMediaType;
  latencyMs: number | null;
  responseSizeBytes: number | null;
  truncated?: boolean;
  transportErrorCode?: RequestExecutionErrorCode | "UNKNOWN_TRANSPORT_ERROR";
  testMetadata?: SanitizedTestDiagnosticMeta;
  securityMetadata?: SanitizedSecurityDiagnosticMeta;
  manualMetadata?: SanitizedManualDiagnosticMeta;
  omittedDueToLimits: boolean;
  intentionalInformationLosses: string[];
  limitations: string[];
}

export type AiFailureCategory =
  | "Request Configuration"
  | "Authentication / Authorization"
  | "Validation"
  | "Server Error"
  | "Network / Timeout"
  | "Unexpected Response"
  | "Unknown Cause";

export type AiConfidenceLevel = "LOW" | "MEDIUM" | "HIGH";

export interface AiEvidenceCatalogEntry {
  evidenceId: string;
  sourceKind:
    | "status"
    | "assertion"
    | "transport"
    | "security-evidence"
    | "limitation";
  code: string;
  summary: string;
}

export interface AiObservedEvidenceReference {
  evidenceId: string;
  sourceKind:
    | "status"
    | "assertion"
    | "transport"
    | "security-evidence"
    | "limitation";
  code: string;
  summary: string;
}

export interface AiStructuredModelOutput {
  summary: string;
  citedEvidenceIds: string[];
  possibleCauses: string[];
  category: AiFailureCategory;
  confidence: AiConfidenceLevel;
  recommendedFixes: string[];
  verificationSteps: string[];
  limitations: string[];
}

export interface AiFailureAnalysisOutput {
  summary: string;
  observedEvidence: AiObservedEvidenceReference[];
  possibleCauses: string[];
  category: AiFailureCategory;
  confidence: AiConfidenceLevel;
  recommendedFixes: string[];
  verificationSteps: string[];
  limitations: string[];
  advisoryNotice: string;
}

export interface AiFailureAnalysisResult {
  analysisId: string;
  target: AiConsentTargetBinding;
  workspaceScope: string;
  provider: AiProviderId;
  model: string;
  generatedAt: string;
  digestFingerprint: string;
  digestSchemaVersion: string;
  promptSchemaVersion: string;
  responseSchemaVersion: string;
  credentialRevision: string;
  cached: boolean;
  advisoryNotice: string;
  deterministicEvidence: AiEvidenceCatalogEntry[];
  analysis: AiFailureAnalysisOutput;
  usage?: {
    promptTokenCount?: number;
    candidatesTokenCount?: number;
    totalTokenCount?: number;
    latencyMs: number;
  };
}

export type AiAnalysisProgressStage =
  | "preparing"
  | "validating-consent"
  | "checking-cache"
  | "contacting-provider"
  | "retrying"
  | "validating-response"
  | "completed"
  | "cancelled"
  | "error";

export interface AiAnalysisProgressEvent {
  jobId: string;
  stage: AiAnalysisProgressStage;
  message: string;
  attempt?: number;
  maxAttempts?: number;
}

export interface AiHostIssuedApproval {
  approvalId: string;
  binding: AiConsentApprovalBinding;
  seal: string;
}

export interface AiPreparedAnalysis {
  preparedId: string;
  workspaceScope: string;
  target: AiConsentTargetBinding;
  provider: AiProviderId;
  model: string;
  credentialRevision: string;
  modelStatus: AiModelVerificationState;
  hasApiKey: boolean;
  promptPackage: GroundedAiPromptPackage;
  createdAt: string;
  expiresAt?: string;
}

export interface GroundedAiPromptPackage {
  promptSchemaVersion: string;
  digestFingerprint: string;
  targetKind: AiAnalysisTargetKind;
  systemInstruction: string;
  userPrompt: string;
  serializedContextJson: string;
  contextPreview: string;
  evidenceCatalog: AiEvidenceCatalogEntry[];
  systemInstructionBytes: number;
  contextBytes: number;
  totalPromptBytes: number;
  truncated: boolean;
  digest: SanitizedFailureDigest;
}

export const DEFAULT_AI_CONSENT_TTL_MS = 5 * 60 * 1000;
export const MAX_AI_CONSENT_TTL_MS = 15 * 60 * 1000;

export interface AiConsentTargetBinding {
  targetKind: AiAnalysisTargetKind;
  targetId: string;
}

/**
 * Consent binding contract for Phase 4E external AI confirmation.
 * Host rejects stale consent if digest fingerprint, schema version, credential revision,
 * provider, model, target identity, workspace scope, trust state, or expiry changes.
 */
export interface AiConsentApprovalBinding {
  digestFingerprint: string;
  promptSchemaVersion: string;
  provider: AiProviderId;
  model: string;
  credentialRevision: string;
  target: AiConsentTargetBinding;
  workspaceScope: string;
  approvedAt: string;
  expiresAt: string;
}
