/**
 * Shared TypeScript data models for Reqly 2.0 extension host and webview.
 * Intentionally decoupled from VS Code APIs, Prisma, Next.js, Node APIs, and React.
 */

export const HTTP_METHODS = [
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "HEAD",
  "OPTIONS",
] as const;

export type HttpMethod = (typeof HTTP_METHODS)[number];

export const STATE_CHANGING_METHODS: ReadonlySet<HttpMethod> = new Set([
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
]);

export type EndpointSource = "openapi" | "nextjs-app-router";

/**
 * Distinguishes schema-declared OpenAPI metadata ("confirmed") from
 * static source-code analysis ("inferred"). Neither implies runtime existence.
 */
export type MetadataConfidence = "confirmed" | "inferred";

export type PathParameterKind = "normal" | "catch-all" | "optional-catch-all";

export type ParameterLocation = "path" | "query" | "header";

export interface RequestParameter {
  name: string;
  location: ParameterLocation;
  required: boolean;
  pathKind?: PathParameterKind;
  schemaType?: string;
  defaultValue?: string;
  description?: string;
  enabled: boolean;
  value: string;
}

/**
 * Preserves provenance including workspace folder and OpenAPI specification identity
 * so endpoints from unrelated applications are never accidentally merged.
 */
export interface EndpointSourceReference {
  source: EndpointSource;
  confidence: MetadataConfidence;
  workspaceFolder: string;
  specId?: string;
  specTitle?: string;
  sourceFile: string;
  lineNumber?: number;
}

export type OpenApiSchemaPrimitiveType =
  | "string"
  | "number"
  | "integer"
  | "boolean"
  | "object"
  | "array"
  | "null";

export interface CompactOpenApiSchema {
  type?: OpenApiSchemaPrimitiveType;
  format?: string;
  nullable?: boolean;
  enum?: Array<string | number | boolean | null>;
  minimum?: number;
  maximum?: number;
  exclusiveMinimum?: number;
  exclusiveMaximum?: number;
  minLength?: number;
  maxLength?: number;
  minItems?: number;
  maxItems?: number;
  required?: string[];
  properties?: Record<string, CompactOpenApiSchema>;
  items?: CompactOpenApiSchema;
  additionalPropertiesBoolean?: boolean;
  example?: unknown;
  defaultValue?: unknown;
  unsupportedKeywords?: string[];
  truncated?: boolean;
}

export interface OpenApiParameterContract {
  name: string;
  location: ParameterLocation;
  required: boolean;
  schema?: CompactOpenApiSchema;
  example?: unknown;
  defaultValue?: unknown;
}

export interface OpenApiRequestBodyContract {
  required: boolean;
  contentType: string;
  supportedContentTypes: string[];
  schema?: CompactOpenApiSchema;
  example?: unknown;
}

export interface OpenApiResponseContract {
  statusCode: number;
  description?: string;
  contentType?: string;
  supportedContentTypes?: string[];
  schema?: CompactOpenApiSchema;
  example?: unknown;
}

export interface OpenApiSecuritySchemeRef {
  name: string;
  type: string;
  in?: string;
  scheme?: string;
  headerOrParamName?: string;
  scopes?: string[];
}

export interface OpenApiOperationContract {
  operationId?: string;
  parameters: OpenApiParameterContract[];
  requestBody?: OpenApiRequestBodyContract;
  responses: OpenApiResponseContract[];
  /**
   * Alternative security requirements (OR across outer entries, AND within each alternative).
   * Empty sub-array or securityExplicitlyPublic means an empty `{}` or `security: []` override.
   */
  securityAlternatives: OpenApiSecuritySchemeRef[][];
  securityRequired: boolean;
  securityExplicitlyPublic: boolean;
  contractTruncated?: boolean;
  contractWarnings?: string[];
}

export interface DiscoveredEndpoint {
  id: string;
  workspaceFolder: string;
  specId?: string;
  method: HttpMethod;
  path: string;
  primarySource: EndpointSource;
  confidence: MetadataConfidence;
  /**
   * Discovery inspects static files only; OpenAPI docs never prove runtime availability.
   */
  runtimeVerified: false;
  sources: EndpointSourceReference[];
  summary?: string;
  description?: string;
  tags: string[];
  parameters: RequestParameter[];
  requestBodyTemplate?: {
    required: boolean;
    contentType: string;
    exampleJson?: string;
  };
  expectedStatuses?: number[];
  securityHints?: string[];
  warnings?: string[];
  openapiContract?: OpenApiOperationContract;
}

/**
 * Persistent authentication configuration stores ONLY SecretStorage key references
 * (never raw tokens, API keys, or passwords).
 */
export type AuthenticationConfiguration =
  | { type: "none" }
  | { type: "bearer"; secretKeyId: string }
  | {
      type: "apiKey";
      headerName: string;
      location: "header" | "query";
      secretKeyId: string;
    }
  | { type: "basic"; username: string; secretKeyId: string };

/**
 * Non-secret status descriptor sent to the webview so UI can show whether a
 * credential is stored without ever receiving the secret value.
 */
export interface AuthSecretStatus {
  scopeKey: string;
  type: AuthenticationConfiguration["type"];
  hasSecret: boolean;
  targetOrigin?: string;
  headerName?: string;
  location?: "header" | "query";
  username?: string;
}

export interface KeyValueEntry {
  key: string;
  value: string;
  enabled: boolean;
}

export type RequestBodyContentType = "application/json" | "text/plain" | "none";

export interface RequestConfiguration {
  endpointId?: string;
  method: HttpMethod;
  baseUrl: string;
  path: string;
  pathParams: Record<string, string>;
  queryParams: KeyValueEntry[];
  headers: KeyValueEntry[];
  body: string;
  bodyContentType: RequestBodyContentType;
  auth: AuthenticationConfiguration;
  timeoutMs: number;
}

export interface HttpResponse {
  requestId: string;
  status: number;
  statusText: string;
  latencyMs: number;
  sizeBytes: number;
  truncated: boolean;
  headers: Record<string, string>;
  contentType: string;
  bodyText: string;
  formattedJson?: string;
  isJson: boolean;
  redirected?: boolean;
  redirectLocation?: string;
}

export type RequestExecutionErrorCode =
  | "UNTRUSTED_WORKSPACE"
  | "POLICY_VIOLATION"
  | "INVALID_REQUEST"
  | "MISSING_CREDENTIALS"
  | "USER_CANCELLED"
  | "ABORTED"
  | "TIMEOUT"
  | "CONNECTION_REFUSED"
  | "CONNECTION_RESET"
  | "DNS_ERROR"
  | "TLS_ERROR"
  | "RESPONSE_TOO_LARGE"
  | "UNSUPPORTED_ENCODING"
  | "CONCURRENCY_LIMIT"
  | "NETWORK_ERROR"
  | "RESPONSE_ERROR";

export interface RequestExecutionError {
  requestId: string;
  code: RequestExecutionErrorCode;
  message: string;
  cancelled: boolean;
  latencyMs?: number;
}

/**
 * Sanitized execution record persisted in extension local storage.
 * Excludes raw auth headers, cookies, tokens, and raw request/response bodies by default.
 */
export interface RequestHistoryEntry {
  id: string;
  timestamp: string;
  method: HttpMethod;
  url: string;
  endpointId?: string;
  status: number | null;
  statusText: string;
  latencyMs: number | null;
  sizeBytes: number | null;
  error?: string;
  redactedSummary: {
    hadAuth: boolean;
    headersRedacted: number;
    queryParamsRedacted: number;
    bodyOmitted: true;
  };
}

export type DiscoveryDiagnosticSeverity = "info" | "warning" | "error";

export type DiscoveryDiagnosticCode =
  | "UNSUPPORTED_ROUTE_PATTERN"
  | "AMBIGUOUS_EXPORTS"
  | "INVALID_SPEC"
  | "FILE_TOO_LARGE"
  | "SCAN_LIMIT_REACHED"
  | "SYMLINK_OUTSIDE_WORKSPACE"
  | "UNREADABLE_FILE";

export interface DiscoveryDiagnostic {
  severity: DiscoveryDiagnosticSeverity;
  code: DiscoveryDiagnosticCode;
  message: string;
  sourceFile?: string;
  lineNumber?: number;
}

export type DiscoveryStatus = "completed" | "cancelled" | "failed";

export interface DiscoveryResult {
  status: DiscoveryStatus;
  workspaceFolder?: string;
  scannedFiles: number;
  endpoints: DiscoveredEndpoint[];
  diagnostics: DiscoveryDiagnostic[];
  startedAt: string;
  completedAt: string;
  error?: string;
}
