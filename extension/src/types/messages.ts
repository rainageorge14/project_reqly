import type {
  AiAnalysisProgressStage,
  AiAnalysisTargetKind,
  AiErrorCode,
  AiEvidenceCatalogEntry,
  AiFailureAnalysisOutput,
  AiModelVerificationState,
  AiProviderId,
} from "./ai";
import {
  AuthenticationConfiguration,
  AuthSecretStatus,
  DiscoveryDiagnostic,
  DiscoveryResult,
  DiscoveredEndpoint,
  HTTP_METHODS,
  HttpMethod,
  HttpResponse,
  KeyValueEntry,
  RequestBodyContentType,
  RequestConfiguration,
  RequestExecutionError,
  RequestExecutionErrorCode,
  RequestHistoryEntry,
} from "./api";
import type {
  PersistedSecurityCheckRecord,
  PersistedSecurityScanRecord,
  SecurityCheckCategory,
  SecurityFinding,
  SecurityScanCounts,
  SecurityScanDiagnostic,
  SecurityScanProgress,
  SecurityScoreSummary,
} from "./security";
import type {
  AssertionProvenance,
  MissingRequiredInput,
  PersistedTestRunRecord,
  ResponseAssertionType,
  TestCaseExecutionResult,
  TestCaseVariant,
  TestCategory,
  TestGenerationConfidence,
  TestGenerationDiagnostic,
  TestGenerationSummary,
  TestRunDiagnostic,
  TestRunProgress,
  TestRunScope,
  UnsupportedMetadataNotice,
} from "./testing";

export type DashboardSectionId =
  | "request-builder"
  | "automated-tests"
  | "security"
  | "ai-analysis";

export type ActiveJobKind =
  | "manual-request"
  | "discovery"
  | "automated-tests"
  | "security-scan";

export interface ActiveJobState {
  kind: ActiveJobKind;
  jobId: string;
  status: "running" | "cancelling";
  label: string;
  testProgress?: TestRunProgress;
  securityProgress?: SecurityScanProgress;
}

export interface TestCaseAssertionView {
  id: string;
  type: ResponseAssertionType;
  provenance: AssertionProvenance;
  strict: boolean;
  description: string;
  partialValidation?: boolean;
}

export interface TestCaseViewItem {
  id: string;
  endpointId: string;
  method: HttpMethod;
  pathTemplate: string;
  name: string;
  description: string;
  category: TestCategory;
  variant: TestCaseVariant;
  confidence: TestGenerationConfidence;
  mutatingMethod: boolean;
  requiresExecutionAuthorization: boolean;
  requiresConfiguration: boolean;
  readyForExecution: boolean;
  authReadiness?: "not-required" | "configured" | "missing" | "unsupported";
  missingRequiredInputs: MissingRequiredInput[];
  unsupportedMetadata: UnsupportedMetadataNotice[];
  contractWarnings: string[];
  hasConfiguredInputs: boolean;
  assertions: TestCaseAssertionView[];
}

export interface TestRunViewSummary {
  runId: string;
  scope: TestRunScope;
  workspaceFolder: string;
  targetOrigin: string;
  status: "completed" | "cancelled" | "failed" | "limit-reached";
  startedAt: string;
  completedAt: string;
  durationMs: number;
  allowMutatingMethods: boolean;
  totalSelected: number;
  totalExecutableLimitReached: boolean;
  counts: {
    total: number;
    passed: number;
    failed: number;
    skipped: number;
    cancelled: number;
    error: number;
    inconclusive: number;
  };
  diagnostics: TestRunDiagnostic[];
  results: TestCaseExecutionResult[];
  isHistorical?: boolean;
  staleEndpointIds?: string[];
}

export interface SecurityScanViewSummary {
  scanId: string;
  scope: "endpoint" | "selected" | "workspace";
  workspaceFolder: string;
  targetOrigin: string;
  status: "completed" | "cancelled" | "failed" | "limit-reached";
  startedAt: string;
  completedAt: string;
  durationMs: number;
  allowMutatingMethods: boolean;
  planTruncated: boolean;
  budgetTruncated: boolean;
  scopeUnknown: boolean;
  httpRequestsUsed: number;
  httpRequestBudget: number;
  counts: SecurityScanCounts;
  results: PersistedSecurityCheckRecord[];
  findings: SecurityFinding[];
  diagnostics: SecurityScanDiagnostic[];
  scoreSummary: SecurityScoreSummary;
  stale?: boolean;
  isHistorical?: boolean;
  findingsTruncated?: boolean;
  checkResultsTruncated?: boolean;
}

export type SurfaceKind = "sidebar" | "panel";

export type DiscoveryPhaseStatus =
  | "idle"
  | "scanning"
  | "completed"
  | "cancelled"
  | "failed";

export interface PublicAiModelOption {
  id: string;
  displayName: string;
  description?: string;
  supportsGenerateContent: true;
  metadataVerifiedOnly: true;
}

export interface PublicAiProviderConfigView {
  provider: AiProviderId;
  hasApiKey: boolean;
  selectedModel: string;
  modelStatus: AiModelVerificationState;
  availableModels: PublicAiModelOption[];
  isDiscoveringModels: boolean;
  isVerifyingModel: boolean;
  lastVerifiedAt?: string;
  lastError?: { code: AiErrorCode; message: string };
}

export interface PublicAiPreparedTargetView {
  targetKind: AiAnalysisTargetKind;
  targetId: string;
  method: HttpMethod;
  localPathTemplate: string;
  sourceSummary: string;
  observedStatus: number | null;
  outcomeSummary: string;
}

export interface PublicAiPreparedPreview {
  preparedId: string;
  provider: AiProviderId;
  model: string;
  destinationHost: string;
  target: PublicAiPreparedTargetView;
  digestFingerprint: string;
  promptSchemaVersion: string;
  contextPreviewJson: string;
  evidenceCatalog: AiEvidenceCatalogEntry[];
  systemInstruction: string;
  exactUserPrompt: string;
  totalPromptBytes: number;
  truncated: boolean;
  forceRefresh?: boolean;
  createdAt: string;
  expiresAt?: string;
}

export interface PublicAiActiveJobView {
  jobId: string;
  stage: AiAnalysisProgressStage;
  message: string;
  attempt?: number;
  maxAttempts?: number;
}

export interface PublicAiAnalysisResultView {
  analysisId: string;
  targetKind: AiAnalysisTargetKind;
  targetId: string;
  runId?: string;
  scanId?: string;
  targetLabel: string;
  provider: AiProviderId;
  model: string;
  generatedAt: string;
  digestFingerprint: string;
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

export interface ManualAnalysisCandidateView {
  snapshotId: string;
  endpointId?: string;
  method: HttpMethod;
  localPath: string;
  status: number | null;
  transportErrorCode?: RequestExecutionErrorCode;
  capturedAt: string;
}

export interface PublicAiExtensionState {
  providerConfig: PublicAiProviderConfigView;
  preparedPreview?: PublicAiPreparedPreview;
  activeJob?: PublicAiActiveJobView;
  latestResult?: PublicAiAnalysisResultView;
  selectedSessionAnalysisId?: string;
  sessionHistory: PublicAiAnalysisResultView[];
  lastError?: { code: string; message: string };
}

export interface ExtensionViewState {
  workspaceTrusted: boolean;
  hasWorkspace: boolean;
  workspaceNames: string[];
  scanStatus: DiscoveryPhaseStatus;
  scannedFiles: number;
  baseUrl: string;
  endpoints: DiscoveredEndpoint[];
  diagnostics: DiscoveryDiagnostic[];
  selectedEndpointId?: string;
  isScanning: boolean;
  activeRequestId?: string;
  requestConfig: RequestConfiguration;
  lastResponse?: HttpResponse;
  lastResponseEndpointId?: string;
  lastRequestError?: RequestExecutionError;
  history: RequestHistoryEntry[];
  authSecretStatuses: AuthSecretStatus[];
  // Phase 3F host-synchronized projections (bounded & sanitized)
  activeSection?: DashboardSectionId;
  activeJob?: ActiveJobState;
  generatedTests?: TestCaseViewItem[];
  testGenerationSummary?: TestGenerationSummary;
  testGenerationDiagnostics?: TestGenerationDiagnostic[];
  configuredTestInputsByEndpoint?: Record<string, Record<string, string>>;
  latestTestRun?: TestRunViewSummary;
  testRunHistory?: PersistedTestRunRecord[];
  selectedHistoricalTestRunId?: string;
  latestSecurityScan?: SecurityScanViewSummary;
  securityScore?: SecurityScoreSummary;
  securityScanHistory?: PersistedSecurityScanRecord[];
  selectedHistoricalSecurityScanId?: string;
  endpointAuthPolicies?: Record<string, "required" | "public">;
  sensitiveEndpointIds?: string[];
  // Phase 4E host-synchronized public AI projections (zero credentials/revisions/seals)
  aiState?: PublicAiExtensionState;
  latestManualAnalysisCandidate?: ManualAnalysisCandidateView;
}

export type WebviewToHostMessage =
  | { type: "ready" }
  | { type: "openDashboardPanel" }
  | { type: "scanWorkspace" }
  | { type: "cancelScan" }
  | { type: "importOpenApi" }
  | { type: "updateBaseUrl"; payload: { baseUrl: string } }
  | { type: "selectEndpoint"; payload: { endpointId: string } }
  | { type: "updateRequestConfig"; payload: { config: RequestConfiguration } }
  | {
      type: "saveAuthSecret";
      payload: {
        scopeKey: string;
        authType: "bearer" | "apiKey" | "basic";
        headerName?: string;
        location?: "header" | "query";
        username?: string;
      };
    }
  | { type: "clearAuthSecret"; payload: { scopeKey: string } }
  | {
      type: "executeRequest";
      payload: { requestId: string; config: RequestConfiguration };
    }
  | { type: "cancelRequest"; payload: { requestId: string } }
  | { type: "loadHistory" }
  | { type: "clearHistory" }
  | { type: "requestCurrentState" }
  | { type: "openTestsView" }
  | { type: "openSecurityView" }
  | {
      type: "setDashboardSection";
      payload: { section: DashboardSectionId };
    }
  | {
      type: "selectHistoricalRun";
      payload: { kind: "test" | "security"; runId: string };
    }
  | {
      type: "generateTests";
      payload: {
        scope: "endpoint" | "selected" | "workspace";
        endpointIds?: string[];
      };
    }
  | {
      type: "configureTestInputs";
      payload: {
        endpointId: string;
        inputs: Record<string, string>;
        regenerate?: boolean;
      };
    }
  | {
      type: "runTests";
      payload: {
        scope: TestRunScope;
        endpointId?: string;
        endpointIds?: string[];
        testIds?: string[];
        allowMutatingMethods?: boolean;
        configuredAuth?: AuthenticationConfiguration;
        maxLatencyMs?: number;
      };
    }
  | { type: "cancelTestRun" }
  | { type: "loadTestResults" }
  | { type: "loadTestHistory" }
  | { type: "clearTestHistory" }
  | {
      type: "runSecurityScan";
      payload: {
        scope: "endpoint" | "selected" | "workspace";
        endpointId?: string;
        endpointIds?: string[];
        categories?: SecurityCheckCategory[];
        allowMutatingMethods?: boolean;
        configuredAuth?: AuthenticationConfiguration;
      };
    }
  | { type: "cancelSecurityScan" }
  | { type: "loadSecuritySummary" }
  | { type: "loadSecurityHistory" }
  | {
      type: "loadSecurityFindings";
      payload?: { scanId?: string };
    }
  | { type: "clearSecurityHistory" }
  | {
      type: "setEndpointSecurityPolicy";
      payload: {
        endpointId: string;
        authPolicy?: "required" | "public" | "auto";
        sensitive?: boolean;
      };
    }
  | { type: "openAiAnalysisView" }
  | {
      type: "configureAiApiKey";
      payload?: { mode?: "configure" | "replace" };
    }
  | { type: "clearAiApiKey" }
  | { type: "discoverAiModels" }
  | {
      type: "selectAiModel";
      payload: { model: string };
    }
  | {
      type: "verifyAiModel";
      payload?: { model?: string };
    }
  | {
      type: "prepareAiAnalysis";
      payload: {
        targetKind: AiAnalysisTargetKind;
        targetId: string;
        runId?: string;
        scanId?: string;
        forceRefresh?: boolean;
      };
    }
  | {
      type: "confirmAiAnalysis";
      payload: {
        preparedId: string;
        forceRefresh?: boolean;
      };
    }
  | {
      type: "declineAiAnalysis";
      payload: { preparedId: string };
    }
  | { type: "cancelAiAnalysis" }
  | { type: "clearAiCache" }
  | {
      type: "selectAiSessionResult";
      payload: { analysisId: string };
    };

export type HostToWebviewMessage =
  | {
      type: "init";
      payload: {
        version: string;
        surface: SurfaceKind;
        workspaceTrusted: boolean;
        iconUri: string;
        state?: ExtensionViewState;
      };
    }
  | { type: "stateSync"; payload: { state: ExtensionViewState } }
  | { type: "scanStarted" }
  | {
      type: "scanProgress";
      payload: { scannedFiles: number; discoveredCount: number };
    }
  | { type: "scanCompleted"; payload: { result: DiscoveryResult } }
  | { type: "scanCancelled"; payload: { scannedFiles: number } }
  | { type: "scanError"; payload: { message: string } }
  | { type: "requestStarted"; payload: { requestId: string } }
  | {
      type: "requestCompleted";
      payload: { requestId: string; response: HttpResponse };
    }
  | { type: "requestFailed"; payload: { error: RequestExecutionError } }
  | { type: "historyUpdated"; payload: { history: RequestHistoryEntry[] } }
  | { type: "authStatusUpdated"; payload: { status: AuthSecretStatus } }
  | { type: "testProgressUpdated"; payload: { progress: TestRunProgress } }
  | { type: "securityProgressUpdated"; payload: { progress: SecurityScanProgress } }
  | { type: "aiProgressUpdated"; payload: { job: PublicAiActiveJobView } }
  | { type: "error"; payload: { code: string; message: string } };

export const PROTOCOL_LIMITS = {
  MIN_TIMEOUT_MS: 100,
  MAX_TIMEOUT_MS: 30_000,
  MAX_ID_LENGTH: 128,
  MAX_BASE_URL_LENGTH: 512,
  MAX_PATH_LENGTH: 2048,
  MAX_KEY_LENGTH: 256,
  MAX_VALUE_LENGTH: 8192,
  MAX_PARAM_ENTRIES: 100,
  MAX_PATH_PARAM_ENTRIES: 50,
  MAX_BODY_LENGTH: 1_048_576, // 1 MB
  MAX_SECRET_LENGTH: 16_384,
  MAX_HEADER_NAME_LENGTH: 128,
  MAX_USERNAME_LENGTH: 256,
  MAX_SELECTION_IDS: 200,
  MAX_TEST_INPUT_ENTRIES: 50,
  MAX_TEST_INPUT_VALUE_LENGTH: 1024,
} as const;

const DASHBOARD_SECTIONS: ReadonlySet<string> = new Set<DashboardSectionId>([
  "request-builder",
  "automated-tests",
  "security",
  "ai-analysis",
]);
const AI_TARGET_KINDS: ReadonlySet<string> = new Set<AiAnalysisTargetKind>([
  "failed-test",
  "security-finding",
  "manual-response",
]);
const SAFE_MODEL_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$/;
const TEST_GENERATION_SCOPES: ReadonlySet<string> = new Set([
  "endpoint",
  "selected",
  "workspace",
]);
const TEST_RUN_SCOPES: ReadonlySet<string> = new Set<TestRunScope>([
  "single",
  "selected",
  "endpoint",
  "workspace",
]);
const SECURITY_CATEGORIES_SET: ReadonlySet<string> = new Set<SecurityCheckCategory>([
  "authentication",
  "authorization",
  "input-validation",
  "error-disclosure",
  "security-headers",
  "tls-transport",
]);
const SENSITIVE_INPUT_KEY_PATTERN =
  /(authorization|proxy-authorization|bearer|cookie|set-cookie|password|passwd|pwd|secret|token|api[-_]?key|apikey|credential|private[-_]?key)/i;

function rejectUnexpectedKeys(
  obj: Record<string, unknown>,
  allowedKeys: readonly string[],
  label: string
): string | null {
  const allowed = new Set(allowedKeys);
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      return `Unexpected field "${key}" in ${label}.`;
    }
  }
  return null;
}

function validateSafeIdList(
  value: unknown,
  label: string
): { valid: true; ids: string[] } | { valid: false; reason: string } {
  if (!Array.isArray(value)) {
    return { valid: false, reason: `${label} must be an array.` };
  }
  if (value.length > PROTOCOL_LIMITS.MAX_SELECTION_IDS) {
    return {
      valid: false,
      reason: `${label} cannot exceed ${PROTOCOL_LIMITS.MAX_SELECTION_IDS} items.`,
    };
  }
  const ids: string[] = [];
  for (let i = 0; i < value.length; i++) {
    const err = validateSafeIdentifier(value[i], `${label}[${i}]`);
    if (err) return { valid: false, reason: err };
    ids.push(value[i] as string);
  }
  return { valid: true, ids };
}

const SAFE_ID_PATTERN = /^[a-zA-Z0-9._:@/-]{1,128}$/;
const SAFE_REQUEST_ID_PATTERN = /^[a-zA-Z0-9._:-]{1,128}$/;
const HEADER_NAME_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/;
const HTTP_METHOD_SET: ReadonlySet<string> = new Set(HTTP_METHODS);
const BODY_CONTENT_TYPES: ReadonlySet<string> = new Set<RequestBodyContentType>([
  "application/json",
  "text/plain",
  "none",
]);

export type MessageValidationResult =
  | { valid: true; message: WebviewToHostMessage }
  | { valid: false; reason: string };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isNonEmptyString(value: unknown, maxLength: number): value is string {
  return (
    typeof value === "string" &&
    value.trim().length > 0 &&
    value.length <= maxLength
  );
}

function isBoundedString(value: unknown, maxLength: number): value is string {
  return typeof value === "string" && value.length <= maxLength;
}

function validateSafeRequestId(value: unknown, label: string): string | null {
  if (typeof value !== "string" || !SAFE_REQUEST_ID_PATTERN.test(value)) {
    return `${label} must be a non-empty identifier (1-${PROTOCOL_LIMITS.MAX_ID_LENGTH} safe chars).`;
  }
  return null;
}

function validateSafeIdentifier(value: unknown, label: string): string | null {
  if (
    typeof value !== "string" ||
    !SAFE_ID_PATTERN.test(value) ||
    value.includes("..")
  ) {
    return `${label} must be a valid identifier (1-${PROTOCOL_LIMITS.MAX_ID_LENGTH} chars).`;
  }
  return null;
}

function validateKeyValueList(
  value: unknown,
  label: string
): { valid: true; entries: KeyValueEntry[] } | { valid: false; reason: string } {
  if (!Array.isArray(value)) {
    return { valid: false, reason: `${label} must be an array.` };
  }
  if (value.length > PROTOCOL_LIMITS.MAX_PARAM_ENTRIES) {
    return {
      valid: false,
      reason: `${label} cannot exceed ${PROTOCOL_LIMITS.MAX_PARAM_ENTRIES} entries.`,
    };
  }

  const entries: KeyValueEntry[] = [];
  for (let i = 0; i < value.length; i++) {
    const item = value[i];
    if (!isPlainObject(item)) {
      return { valid: false, reason: `${label}[${i}] must be an object.` };
    }
    if (
      !isBoundedString(item.key, PROTOCOL_LIMITS.MAX_KEY_LENGTH) ||
      !isBoundedString(item.value, PROTOCOL_LIMITS.MAX_VALUE_LENGTH) ||
      typeof item.enabled !== "boolean"
    ) {
      return {
        valid: false,
        reason: `${label}[${i}] must contain bounded string key/value and boolean enabled.`,
      };
    }
    entries.push({
      key: item.key,
      value: item.value,
      enabled: item.enabled,
    });
  }

  return { valid: true, entries };
}

function validatePathParams(
  value: unknown
): { valid: true; pathParams: Record<string, string> } | { valid: false; reason: string } {
  if (!isPlainObject(value)) {
    return { valid: false, reason: "pathParams must be a plain object." };
  }
  const entries = Object.entries(value);
  if (entries.length > PROTOCOL_LIMITS.MAX_PATH_PARAM_ENTRIES) {
    return {
      valid: false,
      reason: `pathParams cannot exceed ${PROTOCOL_LIMITS.MAX_PATH_PARAM_ENTRIES} entries.`,
    };
  }

  const pathParams: Record<string, string> = {};
  for (const [k, v] of entries) {
    if (!isNonEmptyString(k, PROTOCOL_LIMITS.MAX_ID_LENGTH)) {
      return { valid: false, reason: "pathParams contains an invalid parameter key." };
    }
    if (!isBoundedString(v, 1024)) {
      return {
        valid: false,
        reason: `pathParams["${k}"] must be a string <= 1024 chars.`,
      };
    }
    pathParams[k] = v;
  }

  return { valid: true, pathParams };
}

function validateAuthConfiguration(
  value: unknown
): { valid: true; auth: AuthenticationConfiguration } | { valid: false; reason: string } {
  if (!isPlainObject(value)) {
    return { valid: false, reason: "auth configuration must be an object." };
  }

  // Reject any accidental raw credential properties inside persistent auth config
  if ("token" in value || "password" in value || "apiKey" in value || "secret" in value) {
    return {
      valid: false,
      reason: "auth configuration must reference a secretKeyId, not raw credentials.",
    };
  }

  switch (value.type) {
    case "none":
      return { valid: true, auth: { type: "none" } };
    case "bearer": {
      const err = validateSafeRequestId(value.secretKeyId, "auth.secretKeyId");
      if (err) return { valid: false, reason: err };
      return {
        valid: true,
        auth: { type: "bearer", secretKeyId: value.secretKeyId as string },
      };
    }
    case "apiKey": {
      if (
        typeof value.headerName !== "string" ||
        !HEADER_NAME_PATTERN.test(value.headerName)
      ) {
        return {
          valid: false,
          reason: "auth.headerName must be a valid HTTP header/query key name.",
        };
      }
      if (value.location !== "header" && value.location !== "query") {
        return {
          valid: false,
          reason: "auth.location must be 'header' or 'query'.",
        };
      }
      const err = validateSafeRequestId(value.secretKeyId, "auth.secretKeyId");
      if (err) return { valid: false, reason: err };
      return {
        valid: true,
        auth: {
          type: "apiKey",
          headerName: value.headerName,
          location: value.location,
          secretKeyId: value.secretKeyId as string,
        },
      };
    }
    case "basic": {
      if (!isNonEmptyString(value.username, PROTOCOL_LIMITS.MAX_USERNAME_LENGTH)) {
        return {
          valid: false,
          reason: "auth.username must be a non-empty string.",
        };
      }
      const err = validateSafeRequestId(value.secretKeyId, "auth.secretKeyId");
      if (err) return { valid: false, reason: err };
      return {
        valid: true,
        auth: {
          type: "basic",
          username: value.username,
          secretKeyId: value.secretKeyId as string,
        },
      };
    }
    default:
      return { valid: false, reason: "Unsupported auth.type." };
  }
}

function validateRequestConfiguration(
  value: unknown
): { valid: true; config: RequestConfiguration } | { valid: false; reason: string } {
  if (!isPlainObject(value)) {
    return { valid: false, reason: "config must be an object." };
  }

  if (value.endpointId !== undefined) {
    const idErr = validateSafeIdentifier(value.endpointId, "config.endpointId");
    if (idErr) return { valid: false, reason: idErr };
  }

  if (typeof value.method !== "string" || !HTTP_METHOD_SET.has(value.method)) {
    return { valid: false, reason: "config.method is not an allowed HTTP method." };
  }

  if (!isNonEmptyString(value.baseUrl, PROTOCOL_LIMITS.MAX_BASE_URL_LENGTH)) {
    return { valid: false, reason: "config.baseUrl must be a non-empty bounded string." };
  }

  if (!isNonEmptyString(value.path, PROTOCOL_LIMITS.MAX_PATH_LENGTH)) {
    return { valid: false, reason: "config.path must be a non-empty bounded string." };
  }

  const pathParamsRes = validatePathParams(value.pathParams);
  if (!pathParamsRes.valid) return pathParamsRes;

  const queryParamsRes = validateKeyValueList(value.queryParams, "config.queryParams");
  if (!queryParamsRes.valid) return queryParamsRes;

  const headersRes = validateKeyValueList(value.headers, "config.headers");
  if (!headersRes.valid) return headersRes;

  if (!isBoundedString(value.body, PROTOCOL_LIMITS.MAX_BODY_LENGTH)) {
    return {
      valid: false,
      reason: `config.body must be a string <= ${PROTOCOL_LIMITS.MAX_BODY_LENGTH} bytes.`,
    };
  }

  if (
    typeof value.bodyContentType !== "string" ||
    !BODY_CONTENT_TYPES.has(value.bodyContentType)
  ) {
    return { valid: false, reason: "config.bodyContentType is invalid." };
  }

  const authRes = validateAuthConfiguration(value.auth);
  if (!authRes.valid) return authRes;

  if (
    typeof value.timeoutMs !== "number" ||
    !Number.isFinite(value.timeoutMs) ||
    !Number.isInteger(value.timeoutMs) ||
    value.timeoutMs < PROTOCOL_LIMITS.MIN_TIMEOUT_MS ||
    value.timeoutMs > PROTOCOL_LIMITS.MAX_TIMEOUT_MS
  ) {
    return {
      valid: false,
      reason: `config.timeoutMs must be an integer between ${PROTOCOL_LIMITS.MIN_TIMEOUT_MS} and ${PROTOCOL_LIMITS.MAX_TIMEOUT_MS}.`,
    };
  }

  return {
    valid: true,
    config: {
      endpointId: value.endpointId as string | undefined,
      method: value.method as HttpMethod,
      baseUrl: value.baseUrl,
      path: value.path,
      pathParams: pathParamsRes.pathParams,
      queryParams: queryParamsRes.entries,
      headers: headersRes.entries,
      body: value.body,
      bodyContentType: value.bodyContentType as RequestBodyContentType,
      auth: authRes.auth,
      timeoutMs: value.timeoutMs,
    },
  };
}

/**
 * Strictly validates every incoming message from the webview at runtime.
 * Unknown, malformed, or out-of-bounds payloads are rejected before dispatch.
 */
export function validateWebviewToHostMessage(
  raw: unknown
): MessageValidationResult {
  if (!isPlainObject(raw)) {
    return { valid: false, reason: "Message must be a plain object." };
  }

  if (typeof raw.type !== "string" || raw.type.length === 0) {
    return { valid: false, reason: "Message must include a string 'type'." };
  }

  switch (raw.type) {
    case "ready":
    case "openDashboardPanel":
    case "scanWorkspace":
    case "cancelScan":
    case "importOpenApi":
    case "loadHistory":
    case "clearHistory":
    case "requestCurrentState":
    case "openTestsView":
    case "openSecurityView":
    case "openAiAnalysisView":
    case "clearAiApiKey":
    case "discoverAiModels":
    case "cancelAiAnalysis":
    case "clearAiCache":
    case "cancelTestRun":
    case "loadTestResults":
    case "loadTestHistory":
    case "clearTestHistory":
    case "cancelSecurityScan":
    case "loadSecuritySummary":
    case "loadSecurityHistory":
    case "clearSecurityHistory": {
      const extraErr = rejectUnexpectedKeys(raw, ["type"], "message");
      if (extraErr) return { valid: false, reason: extraErr };
      return { valid: true, message: { type: raw.type } };
    }

    case "setDashboardSection": {
      const topErr = rejectUnexpectedKeys(raw, ["type", "payload"], "setDashboardSection");
      if (topErr) return { valid: false, reason: topErr };
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "setDashboardSection requires a payload object." };
      }
      const pErr = rejectUnexpectedKeys(raw.payload, ["section"], "payload");
      if (pErr) return { valid: false, reason: pErr };
      if (
        typeof raw.payload.section !== "string" ||
        !DASHBOARD_SECTIONS.has(raw.payload.section)
      ) {
        return { valid: false, reason: "payload.section is invalid." };
      }
      return {
        valid: true,
        message: {
          type: "setDashboardSection",
          payload: { section: raw.payload.section as DashboardSectionId },
        },
      };
    }

    case "configureAiApiKey": {
      const topErr = rejectUnexpectedKeys(raw, ["type", "payload"], "configureAiApiKey");
      if (topErr) return { valid: false, reason: topErr };
      if (raw.payload === undefined) {
        return { valid: true, message: { type: "configureAiApiKey" } };
      }
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "configureAiApiKey.payload must be an object." };
      }
      const pErr = rejectUnexpectedKeys(raw.payload, ["mode"], "payload");
      if (pErr) return { valid: false, reason: pErr };
      if (
        raw.payload.mode !== undefined &&
        raw.payload.mode !== "configure" &&
        raw.payload.mode !== "replace"
      ) {
        return { valid: false, reason: "payload.mode must be 'configure' or 'replace'." };
      }
      return {
        valid: true,
        message: {
          type: "configureAiApiKey",
          payload: { mode: raw.payload.mode as "configure" | "replace" | undefined },
        },
      };
    }

    case "selectAiModel": {
      const topErr = rejectUnexpectedKeys(raw, ["type", "payload"], "selectAiModel");
      if (topErr) return { valid: false, reason: topErr };
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "selectAiModel requires a payload object." };
      }
      const pErr = rejectUnexpectedKeys(raw.payload, ["model"], "payload");
      if (pErr) return { valid: false, reason: pErr };
      if (
        typeof raw.payload.model !== "string" ||
        raw.payload.model.includes("..") ||
        !SAFE_MODEL_ID_PATTERN.test(raw.payload.model)
      ) {
        return { valid: false, reason: "payload.model must be a valid Gemini model identifier." };
      }
      return {
        valid: true,
        message: {
          type: "selectAiModel",
          payload: { model: raw.payload.model },
        },
      };
    }

    case "verifyAiModel": {
      const topErr = rejectUnexpectedKeys(raw, ["type", "payload"], "verifyAiModel");
      if (topErr) return { valid: false, reason: topErr };
      if (raw.payload === undefined) {
        return { valid: true, message: { type: "verifyAiModel" } };
      }
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "verifyAiModel.payload must be an object." };
      }
      const pErr = rejectUnexpectedKeys(raw.payload, ["model"], "payload");
      if (pErr) return { valid: false, reason: pErr };
      if (raw.payload.model !== undefined) {
        if (
          typeof raw.payload.model !== "string" ||
          raw.payload.model.includes("..") ||
          !SAFE_MODEL_ID_PATTERN.test(raw.payload.model)
        ) {
          return { valid: false, reason: "payload.model must be a valid Gemini model identifier." };
        }
      }
      return {
        valid: true,
        message: {
          type: "verifyAiModel",
          payload: { model: raw.payload.model as string | undefined },
        },
      };
    }

    case "prepareAiAnalysis": {
      const topErr = rejectUnexpectedKeys(raw, ["type", "payload"], "prepareAiAnalysis");
      if (topErr) return { valid: false, reason: topErr };
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "prepareAiAnalysis requires a payload object." };
      }
      const pErr = rejectUnexpectedKeys(
        raw.payload,
        ["targetKind", "targetId", "runId", "scanId", "forceRefresh"],
        "payload"
      );
      if (pErr) return { valid: false, reason: pErr };
      if (
        typeof raw.payload.targetKind !== "string" ||
        !AI_TARGET_KINDS.has(raw.payload.targetKind)
      ) {
        return {
          valid: false,
          reason: "payload.targetKind must be 'failed-test', 'security-finding', or 'manual-response'.",
        };
      }
      const targetErr = validateSafeRequestId(raw.payload.targetId, "payload.targetId");
      if (targetErr) return { valid: false, reason: targetErr };
      if (raw.payload.runId !== undefined) {
        const err = validateSafeRequestId(raw.payload.runId, "payload.runId");
        if (err) return { valid: false, reason: err };
      }
      if (raw.payload.scanId !== undefined) {
        const err = validateSafeRequestId(raw.payload.scanId, "payload.scanId");
        if (err) return { valid: false, reason: err };
      }
      if (
        raw.payload.forceRefresh !== undefined &&
        typeof raw.payload.forceRefresh !== "boolean"
      ) {
        return { valid: false, reason: "payload.forceRefresh must be boolean." };
      }
      return {
        valid: true,
        message: {
          type: "prepareAiAnalysis",
          payload: {
            targetKind: raw.payload.targetKind as AiAnalysisTargetKind,
            targetId: raw.payload.targetId as string,
            runId: raw.payload.runId as string | undefined,
            scanId: raw.payload.scanId as string | undefined,
            forceRefresh: raw.payload.forceRefresh,
          },
        },
      };
    }

    case "confirmAiAnalysis": {
      const topErr = rejectUnexpectedKeys(raw, ["type", "payload"], "confirmAiAnalysis");
      if (topErr) return { valid: false, reason: topErr };
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "confirmAiAnalysis requires a payload object." };
      }
      const pErr = rejectUnexpectedKeys(
        raw.payload,
        ["preparedId", "forceRefresh"],
        "payload"
      );
      if (pErr) return { valid: false, reason: pErr };
      const idErr = validateSafeRequestId(raw.payload.preparedId, "payload.preparedId");
      if (idErr) return { valid: false, reason: idErr };
      if (
        raw.payload.forceRefresh !== undefined &&
        typeof raw.payload.forceRefresh !== "boolean"
      ) {
        return { valid: false, reason: "payload.forceRefresh must be boolean." };
      }
      return {
        valid: true,
        message: {
          type: "confirmAiAnalysis",
          payload: {
            preparedId: raw.payload.preparedId as string,
            forceRefresh: raw.payload.forceRefresh,
          },
        },
      };
    }

    case "declineAiAnalysis": {
      const topErr = rejectUnexpectedKeys(raw, ["type", "payload"], "declineAiAnalysis");
      if (topErr) return { valid: false, reason: topErr };
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "declineAiAnalysis requires a payload object." };
      }
      const pErr = rejectUnexpectedKeys(raw.payload, ["preparedId"], "payload");
      if (pErr) return { valid: false, reason: pErr };
      const idErr = validateSafeRequestId(raw.payload.preparedId, "payload.preparedId");
      if (idErr) return { valid: false, reason: idErr };
      return {
        valid: true,
        message: {
          type: "declineAiAnalysis",
          payload: { preparedId: raw.payload.preparedId as string },
        },
      };
    }

    case "selectAiSessionResult": {
      const topErr = rejectUnexpectedKeys(raw, ["type", "payload"], "selectAiSessionResult");
      if (topErr) return { valid: false, reason: topErr };
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "selectAiSessionResult requires a payload object." };
      }
      const pErr = rejectUnexpectedKeys(raw.payload, ["analysisId"], "payload");
      if (pErr) return { valid: false, reason: pErr };
      const idErr = validateSafeRequestId(raw.payload.analysisId, "payload.analysisId");
      if (idErr) return { valid: false, reason: idErr };
      return {
        valid: true,
        message: {
          type: "selectAiSessionResult",
          payload: { analysisId: raw.payload.analysisId as string },
        },
      };
    }

    case "selectHistoricalRun": {
      const topErr = rejectUnexpectedKeys(raw, ["type", "payload"], "selectHistoricalRun");
      if (topErr) return { valid: false, reason: topErr };
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "selectHistoricalRun requires a payload object." };
      }
      const pErr = rejectUnexpectedKeys(raw.payload, ["kind", "runId"], "payload");
      if (pErr) return { valid: false, reason: pErr };
      if (raw.payload.kind !== "test" && raw.payload.kind !== "security") {
        return { valid: false, reason: "payload.kind must be 'test' or 'security'." };
      }
      const idErr = validateSafeRequestId(raw.payload.runId, "payload.runId");
      if (idErr) return { valid: false, reason: idErr };
      return {
        valid: true,
        message: {
          type: "selectHistoricalRun",
          payload: {
            kind: raw.payload.kind,
            runId: raw.payload.runId as string,
          },
        },
      };
    }

    case "generateTests": {
      const topErr = rejectUnexpectedKeys(raw, ["type", "payload"], "generateTests");
      if (topErr) return { valid: false, reason: topErr };
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "generateTests requires a payload object." };
      }
      const pErr = rejectUnexpectedKeys(raw.payload, ["scope", "endpointIds"], "payload");
      if (pErr) return { valid: false, reason: pErr };
      if (
        typeof raw.payload.scope !== "string" ||
        !TEST_GENERATION_SCOPES.has(raw.payload.scope)
      ) {
        return { valid: false, reason: "payload.scope must be endpoint, selected, or workspace." };
      }
      let endpointIds: string[] | undefined;
      if (raw.payload.endpointIds !== undefined) {
        const listRes = validateSafeIdList(raw.payload.endpointIds, "payload.endpointIds");
        if (!listRes.valid) return listRes;
        endpointIds = listRes.ids;
      }
      return {
        valid: true,
        message: {
          type: "generateTests",
          payload: {
            scope: raw.payload.scope as "endpoint" | "selected" | "workspace",
            endpointIds,
          },
        },
      };
    }

    case "configureTestInputs": {
      const topErr = rejectUnexpectedKeys(raw, ["type", "payload"], "configureTestInputs");
      if (topErr) return { valid: false, reason: topErr };
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "configureTestInputs requires a payload object." };
      }
      const pErr = rejectUnexpectedKeys(
        raw.payload,
        ["endpointId", "inputs", "regenerate"],
        "payload"
      );
      if (pErr) return { valid: false, reason: pErr };
      const idErr = validateSafeIdentifier(raw.payload.endpointId, "payload.endpointId");
      if (idErr) return { valid: false, reason: idErr };
      if (!isPlainObject(raw.payload.inputs)) {
        return { valid: false, reason: "payload.inputs must be a plain object." };
      }
      const entries = Object.entries(raw.payload.inputs);
      if (entries.length > PROTOCOL_LIMITS.MAX_TEST_INPUT_ENTRIES) {
        return {
          valid: false,
          reason: `payload.inputs cannot exceed ${PROTOCOL_LIMITS.MAX_TEST_INPUT_ENTRIES} entries.`,
        };
      }
      const cleanInputs: Record<string, string> = {};
      for (const [k, v] of entries) {
        if (!isNonEmptyString(k, PROTOCOL_LIMITS.MAX_KEY_LENGTH)) {
          return { valid: false, reason: "Input key must be a non-empty bounded string." };
        }
        if (SENSITIVE_INPUT_KEY_PATTERN.test(k.trim())) {
          return {
            valid: false,
            reason: `Credential/secret field "${k}" cannot be configured via configureTestInputs; use SecretStorage prompts.`,
          };
        }
        if (!isBoundedString(v, PROTOCOL_LIMITS.MAX_TEST_INPUT_VALUE_LENGTH) || /[\r\n\0]/.test(v)) {
          return {
            valid: false,
            reason: `Input value for "${k}" exceeds bounds or contains control characters.`,
          };
        }
        cleanInputs[k.trim()] = v;
      }
      if (
        raw.payload.regenerate !== undefined &&
        typeof raw.payload.regenerate !== "boolean"
      ) {
        return { valid: false, reason: "payload.regenerate must be a boolean." };
      }
      return {
        valid: true,
        message: {
          type: "configureTestInputs",
          payload: {
            endpointId: raw.payload.endpointId as string,
            inputs: cleanInputs,
            regenerate: raw.payload.regenerate,
          },
        },
      };
    }

    case "runTests": {
      const topErr = rejectUnexpectedKeys(raw, ["type", "payload"], "runTests");
      if (topErr) return { valid: false, reason: topErr };
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "runTests requires a payload object." };
      }
      const pErr = rejectUnexpectedKeys(
        raw.payload,
        [
          "scope",
          "endpointId",
          "endpointIds",
          "testIds",
          "allowMutatingMethods",
          "configuredAuth",
          "maxLatencyMs",
        ],
        "payload"
      );
      if (pErr) return { valid: false, reason: pErr };
      if (typeof raw.payload.scope !== "string" || !TEST_RUN_SCOPES.has(raw.payload.scope)) {
        return { valid: false, reason: "payload.scope is invalid." };
      }
      if (raw.payload.endpointId !== undefined) {
        const err = validateSafeIdentifier(raw.payload.endpointId, "payload.endpointId");
        if (err) return { valid: false, reason: err };
      }
      let endpointIds: string[] | undefined;
      if (raw.payload.endpointIds !== undefined) {
        const res = validateSafeIdList(raw.payload.endpointIds, "payload.endpointIds");
        if (!res.valid) return res;
        endpointIds = res.ids;
      }
      let testIds: string[] | undefined;
      if (raw.payload.testIds !== undefined) {
        const res = validateSafeIdList(raw.payload.testIds, "payload.testIds");
        if (!res.valid) return res;
        testIds = res.ids;
      }
      if (
        raw.payload.allowMutatingMethods !== undefined &&
        typeof raw.payload.allowMutatingMethods !== "boolean"
      ) {
        return { valid: false, reason: "payload.allowMutatingMethods must be boolean." };
      }
      let configuredAuth: AuthenticationConfiguration | undefined;
      if (raw.payload.configuredAuth !== undefined) {
        const authRes = validateAuthConfiguration(raw.payload.configuredAuth);
        if (!authRes.valid) return authRes;
        configuredAuth = authRes.auth;
      }
      if (raw.payload.maxLatencyMs !== undefined) {
        if (
          typeof raw.payload.maxLatencyMs !== "number" ||
          !Number.isInteger(raw.payload.maxLatencyMs) ||
          raw.payload.maxLatencyMs < 10 ||
          raw.payload.maxLatencyMs > 60_000
        ) {
          return {
            valid: false,
            reason: "payload.maxLatencyMs must be an integer between 10 and 60000.",
          };
        }
      }
      return {
        valid: true,
        message: {
          type: "runTests",
          payload: {
            scope: raw.payload.scope as TestRunScope,
            endpointId: raw.payload.endpointId as string | undefined,
            endpointIds,
            testIds,
            allowMutatingMethods: raw.payload.allowMutatingMethods,
            configuredAuth,
            maxLatencyMs: raw.payload.maxLatencyMs as number | undefined,
          },
        },
      };
    }

    case "runSecurityScan": {
      const topErr = rejectUnexpectedKeys(raw, ["type", "payload"], "runSecurityScan");
      if (topErr) return { valid: false, reason: topErr };
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "runSecurityScan requires a payload object." };
      }
      const pErr = rejectUnexpectedKeys(
        raw.payload,
        [
          "scope",
          "endpointId",
          "endpointIds",
          "categories",
          "allowMutatingMethods",
          "configuredAuth",
        ],
        "payload"
      );
      if (pErr) return { valid: false, reason: pErr };
      if (
        typeof raw.payload.scope !== "string" ||
        !TEST_GENERATION_SCOPES.has(raw.payload.scope)
      ) {
        return { valid: false, reason: "payload.scope must be endpoint, selected, or workspace." };
      }
      if (raw.payload.endpointId !== undefined) {
        const err = validateSafeIdentifier(raw.payload.endpointId, "payload.endpointId");
        if (err) return { valid: false, reason: err };
      }
      let endpointIds: string[] | undefined;
      if (raw.payload.endpointIds !== undefined) {
        const res = validateSafeIdList(raw.payload.endpointIds, "payload.endpointIds");
        if (!res.valid) return res;
        endpointIds = res.ids;
      }
      let categories: SecurityCheckCategory[] | undefined;
      if (raw.payload.categories !== undefined) {
        if (!Array.isArray(raw.payload.categories) || raw.payload.categories.length > 6) {
          return { valid: false, reason: "payload.categories must be a valid category array." };
        }
        for (const cat of raw.payload.categories) {
          if (typeof cat !== "string" || !SECURITY_CATEGORIES_SET.has(cat)) {
            return { valid: false, reason: `Unsupported security category "${String(cat)}".` };
          }
        }
        categories = raw.payload.categories as SecurityCheckCategory[];
      }
      if (
        raw.payload.allowMutatingMethods !== undefined &&
        typeof raw.payload.allowMutatingMethods !== "boolean"
      ) {
        return { valid: false, reason: "payload.allowMutatingMethods must be boolean." };
      }
      let configuredAuth: AuthenticationConfiguration | undefined;
      if (raw.payload.configuredAuth !== undefined) {
        const authRes = validateAuthConfiguration(raw.payload.configuredAuth);
        if (!authRes.valid) return authRes;
        configuredAuth = authRes.auth;
      }
      return {
        valid: true,
        message: {
          type: "runSecurityScan",
          payload: {
            scope: raw.payload.scope as "endpoint" | "selected" | "workspace",
            endpointId: raw.payload.endpointId as string | undefined,
            endpointIds,
            categories,
            allowMutatingMethods: raw.payload.allowMutatingMethods,
            configuredAuth,
          },
        },
      };
    }

    case "loadSecurityFindings": {
      const topErr = rejectUnexpectedKeys(raw, ["type", "payload"], "loadSecurityFindings");
      if (topErr) return { valid: false, reason: topErr };
      if (raw.payload === undefined) {
        return { valid: true, message: { type: "loadSecurityFindings" } };
      }
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "loadSecurityFindings.payload must be an object." };
      }
      const pErr = rejectUnexpectedKeys(raw.payload, ["scanId"], "payload");
      if (pErr) return { valid: false, reason: pErr };
      if (raw.payload.scanId !== undefined) {
        const err = validateSafeRequestId(raw.payload.scanId, "payload.scanId");
        if (err) return { valid: false, reason: err };
      }
      return {
        valid: true,
        message: {
          type: "loadSecurityFindings",
          payload: { scanId: raw.payload.scanId as string | undefined },
        },
      };
    }

    case "setEndpointSecurityPolicy": {
      const topErr = rejectUnexpectedKeys(
        raw,
        ["type", "payload"],
        "setEndpointSecurityPolicy"
      );
      if (topErr) return { valid: false, reason: topErr };
      if (!isPlainObject(raw.payload)) {
        return {
          valid: false,
          reason: "setEndpointSecurityPolicy requires a payload object.",
        };
      }
      const pErr = rejectUnexpectedKeys(
        raw.payload,
        ["endpointId", "authPolicy", "sensitive"],
        "payload"
      );
      if (pErr) return { valid: false, reason: pErr };
      const idErr = validateSafeIdentifier(raw.payload.endpointId, "payload.endpointId");
      if (idErr) return { valid: false, reason: idErr };
      if (
        raw.payload.authPolicy !== undefined &&
        raw.payload.authPolicy !== "required" &&
        raw.payload.authPolicy !== "public" &&
        raw.payload.authPolicy !== "auto"
      ) {
        return {
          valid: false,
          reason: "payload.authPolicy must be 'required', 'public', or 'auto'.",
        };
      }
      if (
        raw.payload.sensitive !== undefined &&
        typeof raw.payload.sensitive !== "boolean"
      ) {
        return { valid: false, reason: "payload.sensitive must be boolean." };
      }
      return {
        valid: true,
        message: {
          type: "setEndpointSecurityPolicy",
          payload: {
            endpointId: raw.payload.endpointId as string,
            authPolicy: raw.payload.authPolicy as "required" | "public" | "auto" | undefined,
            sensitive: raw.payload.sensitive,
          },
        },
      };
    }

    case "updateBaseUrl": {
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "updateBaseUrl requires a payload object." };
      }
      if (!isNonEmptyString(raw.payload.baseUrl, PROTOCOL_LIMITS.MAX_BASE_URL_LENGTH)) {
        return { valid: false, reason: "payload.baseUrl must be a non-empty bounded string." };
      }
      return {
        valid: true,
        message: {
          type: "updateBaseUrl",
          payload: { baseUrl: raw.payload.baseUrl },
        },
      };
    }

    case "selectEndpoint": {
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "selectEndpoint requires a payload object." };
      }
      const idErr = validateSafeIdentifier(raw.payload.endpointId, "payload.endpointId");
      if (idErr) return { valid: false, reason: idErr };
      return {
        valid: true,
        message: {
          type: "selectEndpoint",
          payload: { endpointId: raw.payload.endpointId as string },
        },
      };
    }

    case "updateRequestConfig": {
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "updateRequestConfig requires a payload object." };
      }
      const cfgRes = validateRequestConfiguration(raw.payload.config);
      if (!cfgRes.valid) return cfgRes;
      return {
        valid: true,
        message: {
          type: "updateRequestConfig",
          payload: { config: cfgRes.config },
        },
      };
    }

    case "saveAuthSecret": {
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "saveAuthSecret requires a payload object." };
      }
      const p = raw.payload;
      if (
        "value" in p ||
        "secret" in p ||
        "token" in p ||
        "password" in p ||
        "apiKey" in p
      ) {
        return {
          valid: false,
          reason:
            "saveAuthSecret must not contain raw credentials; use native host masked prompts.",
        };
      }

      const keyErr = validateSafeRequestId(p.scopeKey, "payload.scopeKey");
      if (keyErr) return { valid: false, reason: keyErr };

      if (p.authType !== "bearer" && p.authType !== "apiKey" && p.authType !== "basic") {
        return { valid: false, reason: "payload.authType must be bearer, apiKey, or basic." };
      }

      if (p.authType === "apiKey") {
        if (
          typeof p.headerName !== "string" ||
          !HEADER_NAME_PATTERN.test(p.headerName)
        ) {
          return {
            valid: false,
            reason: "apiKey secret requires a valid payload.headerName.",
          };
        }
        if (p.location !== "header" && p.location !== "query") {
          return {
            valid: false,
            reason: "apiKey secret requires payload.location ('header' | 'query').",
          };
        }
      }

      if (
        p.authType === "basic" &&
        !isNonEmptyString(p.username, PROTOCOL_LIMITS.MAX_USERNAME_LENGTH)
      ) {
        return {
          valid: false,
          reason: "basic secret requires a non-empty payload.username.",
        };
      }

      return {
        valid: true,
        message: {
          type: "saveAuthSecret",
          payload: {
            scopeKey: p.scopeKey as string,
            authType: p.authType,
            headerName: typeof p.headerName === "string" ? p.headerName : undefined,
            location:
              p.location === "header" || p.location === "query"
                ? p.location
                : undefined,
            username: typeof p.username === "string" ? p.username : undefined,
          },
        },
      };
    }

    case "clearAuthSecret": {
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "clearAuthSecret requires a payload object." };
      }
      const keyErr = validateSafeRequestId(raw.payload.scopeKey, "payload.scopeKey");
      if (keyErr) return { valid: false, reason: keyErr };
      return {
        valid: true,
        message: {
          type: "clearAuthSecret",
          payload: { scopeKey: raw.payload.scopeKey as string },
        },
      };
    }

    case "executeRequest": {
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "executeRequest requires a payload object." };
      }
      const idErr = validateSafeRequestId(raw.payload.requestId, "payload.requestId");
      if (idErr) return { valid: false, reason: idErr };
      const cfgRes = validateRequestConfiguration(raw.payload.config);
      if (!cfgRes.valid) return cfgRes;
      return {
        valid: true,
        message: {
          type: "executeRequest",
          payload: {
            requestId: raw.payload.requestId as string,
            config: cfgRes.config,
          },
        },
      };
    }

    case "cancelRequest": {
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "cancelRequest requires a payload object." };
      }
      const idErr = validateSafeRequestId(raw.payload.requestId, "payload.requestId");
      if (idErr) return { valid: false, reason: idErr };
      return {
        valid: true,
        message: {
          type: "cancelRequest",
          payload: { requestId: raw.payload.requestId as string },
        },
      };
    }

    default:
      return { valid: false, reason: `Unsupported message type "${raw.type}".` };
  }
}
