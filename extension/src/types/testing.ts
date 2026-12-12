import type {
  AuthenticationConfiguration,
  CompactOpenApiSchema,
  EndpointSource,
  HttpMethod,
  KeyValueEntry,
  MetadataConfidence,
  RequestBodyContentType,
  RequestExecutionErrorCode,
} from "./api";

export type TestCategory =
  | "valid-baseline"
  | "smoke-inferred"
  | "missing-required-query"
  | "missing-required-header"
  | "invalid-param-type"
  | "invalid-enum-value"
  | "missing-body-field"
  | "invalid-body-field-type"
  | "missing-auth"
  | "invalid-auth"
  | "boundary-numeric-violation"
  | "boundary-string-violation";

export type TestGenerationConfidence = MetadataConfidence;

export type AssertionProvenance =
  | "documented"
  | "user-configured"
  | "heuristic";

export type TestCaseVariant = "positive" | "negative" | "boundary" | "smoke";

export type ResponseAssertionType =
  | "status-in"
  | "status-non-5xx"
  | "content-type"
  | "json-schema"
  | "required-fields"
  | "header-present"
  | "header-match"
  | "latency-max";

export interface ResponseAssertion {
  id: string;
  type: ResponseAssertionType;
  provenance: AssertionProvenance;
  strict: boolean;
  description: string;
  expectedStatuses?: number[];
  expectedStatusRange?: { min: number; max: number };
  expectedContentType?: string;
  expectedHeaderName?: string;
  expectedHeaderValue?: string;
  maxLatencyMs?: number;
  expectedSchema?: CompactOpenApiSchema;
  expectedSchemaByStatus?: Record<string, CompactOpenApiSchema>;
  requiredFields?: string[];
  partialValidation?: boolean;
  unsupportedKeywords?: string[];
}

export type MissingInputKind =
  | "path-parameter"
  | "query-parameter"
  | "header-parameter"
  | "request-body"
  | "auth-credential"
  | "schema-constraint";

export interface MissingRequiredInput {
  kind: MissingInputKind;
  name: string;
  reason: string;
}

export interface UnsupportedMetadataNotice {
  location: string;
  reason: string;
  keywords?: string[];
}

export interface SyntheticAuthDescriptor {
  mode: "none" | "synthetic-invalid";
  schemeType?: "bearer" | "basic" | "api-key-header" | "api-key-query";
  headerName?: string;
  queryParamName?: string;
  /**
   * Synthetic test marker description only — never a real credential or SecretStorage ref.
   */
  syntheticValueLabel?: string;
}

export interface GeneratedTestRequest {
  method: HttpMethod;
  pathTemplate: string;
  pathParams: Record<string, string>;
  queryParams: KeyValueEntry[];
  headers: KeyValueEntry[];
  bodyType: RequestBodyContentType;
  bodyText: string;
  omitAuth: boolean;
  useConfiguredAuth: boolean;
  syntheticAuth?: SyntheticAuthDescriptor;
}

export interface GeneratedTestCase {
  id: string;
  endpointId: string;
  workspaceFolder: string;
  specId?: string;
  endpointSource: EndpointSource;
  method: HttpMethod;
  path: string;
  name: string;
  description: string;
  category: TestCategory;
  variant: TestCaseVariant;
  confidence: TestGenerationConfidence;
  runtimeVerified: false;
  mutatingMethod: boolean;
  requiresExecutionAuthorization: boolean;
  requiresConfiguration: boolean;
  readyForExecution: boolean;
  missingRequiredInputs: MissingRequiredInput[];
  unsupportedMetadata: UnsupportedMetadataNotice[];
  request: GeneratedTestRequest;
  assertions: ResponseAssertion[];
  contractWarnings: string[];
}

export type TestGenerationDiagnosticSeverity = "info" | "warning" | "error";

export type TestGenerationDiagnosticCode =
  | "INFERRED_ENDPOINT_LIMITED_GENERATION"
  | "MISSING_REQUIRED_INPUT_CONFIGURATION"
  | "UNSUPPORTED_OPENAPI_SCHEMA"
  | "CONTRACT_TRUNCATED"
  | "NO_DOCUMENTED_ASSERTIONS"
  | "DUPLICATE_TEST_CASE_SKIPPED"
  | "GENERATION_LIMIT_REACHED"
  | "AUTH_CONFIG_AMBIGUOUS";

export interface TestGenerationDiagnostic {
  code: TestGenerationDiagnosticCode;
  severity: TestGenerationDiagnosticSeverity;
  message: string;
  endpointId?: string;
  testCaseId?: string;
}

export interface TestGenerationLimits {
  maxTotalCases: number;
  maxCasesPerEndpoint: number;
  maxAssertionsPerTest: number;
  maxBodyBytes: number;
  maxBoundaryStringLength: number;
}

export interface TestGenerationOptions {
  /**
   * Optional user-supplied path/query/header parameter values mapped by endpointId -> paramName.
   */
  configuredInputsByEndpoint?: Record<string, Record<string, string>>;
  limits?: Partial<TestGenerationLimits>;
}

export interface TestGenerationSummary {
  totalEndpointsProcessed: number;
  totalTestsGenerated: number;
  readyForExecutionCount: number;
  requiresConfigurationCount: number;
  mutatingMethodTestCount: number;
  confirmedConfidenceCount: number;
  inferredConfidenceCount: number;
  truncated: boolean;
  byCategory: Record<TestCategory, number>;
}

export interface TestGenerationResult {
  generatedAt: string;
  tests: GeneratedTestCase[];
  diagnostics: TestGenerationDiagnostic[];
  summary: TestGenerationSummary;
}

// ============================================================================
// Phase 3C: Response Assertion Evaluation, Automated Execution & Persistence
// ============================================================================

export type AssertionOutcome =
  | "passed"
  | "failed"
  | "warning"
  | "unverified"
  | "not-applicable";

export type AssertionDiagnosticSeverity = "info" | "warning" | "error";

export type AssertionDiagnosticCode =
  | "STATUS_MISMATCH"
  | "CONTENT_TYPE_MISMATCH"
  | "MISSING_CONTENT_TYPE"
  | "HEADER_MISSING"
  | "HEADER_VALUE_MISMATCH"
  | "JSON_PARSE_FAILED"
  | "BODY_TRUNCATED"
  | "BODY_EMPTY"
  | "SCHEMA_VIOLATION"
  | "REQUIRED_FIELD_MISSING"
  | "UNSUPPORTED_SCHEMA_KEYWORD"
  | "CIRCULAR_OR_TRUNCATED_SCHEMA"
  | "NO_CONTRACT_FOR_STATUS"
  | "NO_CONTRACT_FOR_MEDIA_TYPE"
  | "LATENCY_EXCEEDED"
  | "SCHEMA_LIMIT_REACHED"
  | "HEURISTIC_MISMATCH";

export interface AssertionDiagnostic {
  code: AssertionDiagnosticCode;
  severity: AssertionDiagnosticSeverity;
  message: string;
  jsonPath?: string;
}

export interface AssertionEvaluationResult {
  assertionId: string;
  type: ResponseAssertionType;
  provenance: AssertionProvenance;
  strict: boolean;
  outcome: AssertionOutcome;
  message: string;
  diagnostics: AssertionDiagnostic[];
  partialValidation?: boolean;
}

export interface ResponseContractSelection {
  matchedBy: "exact-status" | "status-range" | "default" | "none";
  statusCode: number;
  mediaType?: string;
  matchedMediaType?: string;
  schema?: CompactOpenApiSchema;
  hasExplicitResponseContract: boolean;
}

export interface AssertionEvaluationReport {
  transportSucceeded: true;
  overallValid: boolean;
  hasMandatoryFailure: boolean;
  hasMandatoryUnverified: boolean;
  hasWarnings: boolean;
  contractSelection: ResponseContractSelection;
  assertions: AssertionEvaluationResult[];
  diagnostics: AssertionDiagnostic[];
}

export type TestExecutionStatus =
  | "passed"
  | "failed"
  | "skipped"
  | "cancelled"
  | "error"
  | "inconclusive";

export type TestSkipCode =
  | "MISSING_REQUIRED_PATH_PARAM"
  | "MISSING_REQUIRED_QUERY_PARAM"
  | "MISSING_REQUIRED_HEADER"
  | "MISSING_REQUIRED_BODY"
  | "MISSING_AUTH_CONFIG"
  | "UNSUPPORTED_AUTH_SCHEME"
  | "UNSUPPORTED_COMBINED_AUTH"
  | "AUTH_ISOLATION_FAILED"
  | "STALE_ENDPOINT"
  | "WRONG_WORKSPACE"
  | "UNAPPROVED_ORIGIN"
  | "UNTRUSTED_WORKSPACE"
  | "MUTATING_EXCLUDED_BY_DEFAULT"
  | "INSUFFICIENT_CONTRACT_METADATA"
  | "AGGREGATE_LIMIT_EXCEEDED";

export interface TestEligibilityResult {
  eligible: boolean;
  skipCode?: TestSkipCode;
  reason?: string;
}

export type TestRunScope = "single" | "selected" | "endpoint" | "workspace";

export interface TestRunDiagnostic {
  code:
    | "MUTATING_METHODS_EXCLUDED"
    | "MUTATING_CONFIRMATION_DECLINED"
    | "RUN_CANCELLED"
    | "AGGREGATE_TIMEOUT_REACHED"
    | "EXECUTABLE_LIMIT_REACHED"
    | "CONCURRENT_RUN_BLOCKED"
    | "WORKSPACE_UNTRUSTED"
    | "AUTH_ISOLATION_WARNING";
  severity: "info" | "warning" | "error";
  message: string;
  endpointId?: string;
  testCaseId?: string;
}

export interface TestRunProgress {
  runId: string;
  status: "running" | "completed" | "cancelled" | "failed" | "limit-reached";
  totalPlanned: number;
  completedCount: number;
  passedCount: number;
  failedCount: number;
  skippedCount: number;
  cancelledCount: number;
  errorCount: number;
  inconclusiveCount: number;
  currentEndpointId?: string;
  currentTestCaseId?: string;
}

export interface TestCaseExecutionResult {
  testCaseId: string;
  endpointId: string;
  workspaceFolder: string;
  specId?: string;
  method: HttpMethod;
  pathTemplate: string;
  category: TestCategory;
  variant: TestCaseVariant;
  confidence: TestGenerationConfidence;
  status: TestExecutionStatus;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  httpStatus: number | null;
  httpLatencyMs: number | null;
  responseSizeBytes: number | null;
  skipCode?: TestSkipCode;
  skipReason?: string;
  transportErrorCode?: RequestExecutionErrorCode;
  assertionSummary: {
    total: number;
    passed: number;
    failed: number;
    warning: number;
    unverified: number;
    notApplicable: number;
  };
  assertions: AssertionEvaluationResult[];
  diagnostics: AssertionDiagnostic[];
}

export interface TestRunSummary {
  runId: string;
  scope: TestRunScope;
  workspaceId: string;
  workspaceFolder: string;
  targetOrigin: string;
  baseUrl: string;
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
}

export interface TestExecutionOptions {
  scope: TestRunScope;
  baseUrl: string;
  workspaceId: string;
  workspaceFolder: string;
  allowMutatingMethods?: boolean;
  configuredAuth?: AuthenticationConfiguration;
  endpointAuthOverrides?: Record<string, AuthenticationConfiguration>;
  /**
   * Non-auth custom headers (e.g. X-Correlation-Id) used during automated tests.
   */
  customHeaders?: KeyValueEntry[];
  extraAssertionsByTestId?: Record<string, ResponseAssertion[]>;
  maxLatencyMs?: number;
  perRequestTimeoutMs?: number;
  aggregateTimeoutMs?: number;
  concurrency?: number;
  maxExecutableCases?: number;
  openapiVersionHint?: "3.0" | "3.1";
  /**
   * Optional CA certificates (PEM strings or byte buffers) for controlled local HTTPS tests.
   */
  trustedCa?: string | Uint8Array | Array<string | Uint8Array>;
  signal?: AbortSignal;
  onProgress?: (progress: TestRunProgress) => void;
}

export interface PersistedTestSuiteMetadata {
  workspaceFolder: string;
  specId?: string;
  totalGenerated: number;
  generatedAt: string;
}

export interface PersistedTestCaseReference {
  id: string;
  endpointId: string;
  workspaceFolder: string;
  specId?: string;
  endpointSource: EndpointSource;
  method: HttpMethod;
  pathTemplate: string;
  category: TestCategory;
  variant: TestCaseVariant;
  confidence: TestGenerationConfidence;
  mutatingMethod: boolean;
  requiresConfiguration: boolean;
  readyForExecution: boolean;
  staleEndpoint?: boolean;
}

export interface PersistedTestAssertionRecord {
  assertionId: string;
  type: ResponseAssertionType;
  provenance: AssertionProvenance;
  strict: boolean;
  outcome: AssertionOutcome;
  diagnosticCodes: AssertionDiagnosticCode[];
}

export interface PersistedTestResultRecord {
  testCaseId: string;
  endpointId: string;
  method: HttpMethod;
  pathTemplate: string;
  category: TestCategory;
  variant: TestCaseVariant;
  confidence: TestGenerationConfidence;
  status: TestExecutionStatus;
  durationMs: number;
  httpStatus: number | null;
  httpLatencyMs: number | null;
  responseSizeBytes: number | null;
  skipCode?: TestSkipCode;
  transportErrorCode?: RequestExecutionErrorCode;
  assertionSummary: TestCaseExecutionResult["assertionSummary"];
  assertions: PersistedTestAssertionRecord[];
}

export interface PersistedTestRunRecord {
  runId: string;
  scope: TestRunScope;
  workspaceId: string;
  workspaceFolder: string;
  targetOrigin: string;
  status: TestRunSummary["status"];
  startedAt: string;
  completedAt: string;
  durationMs: number;
  allowMutatingMethods: boolean;
  totalExecutableLimitReached: boolean;
  counts: TestRunSummary["counts"];
  diagnosticCodes: Array<TestRunDiagnostic["code"]>;
  results: PersistedTestResultRecord[];
}

export interface PersistedTestStorageState {
  schemaVersion: number;
  workspaceId: string;
  suiteMetadata: PersistedTestSuiteMetadata[];
  testReferences: PersistedTestCaseReference[];
  runs: PersistedTestRunRecord[];
}
