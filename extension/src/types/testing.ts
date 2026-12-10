import type {
  CompactOpenApiSchema,
  EndpointSource,
  HttpMethod,
  KeyValueEntry,
  MetadataConfidence,
  RequestBodyContentType,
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
  | "required-fields";

export interface ResponseAssertion {
  id: string;
  type: ResponseAssertionType;
  provenance: AssertionProvenance;
  strict: boolean;
  description: string;
  expectedStatuses?: number[];
  expectedContentType?: string;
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
