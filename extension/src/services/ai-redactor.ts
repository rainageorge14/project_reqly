import {
  CompactOpenApiSchema,
  HTTP_METHODS,
  HttpMethod,
  OpenApiResponseContract,
  RequestExecutionErrorCode,
} from "../types/api";
import {
  AI_DIGEST_SCHEMA_VERSION,
  AiAnalysisTargetKind,
  AiDiagnosticInput,
  AiNormalizedAssertionRecord,
  AiNormalizedMediaType,
  SanitizedFailureDigest,
  SanitizedManualDiagnosticMeta,
  SanitizedSecurityDiagnosticMeta,
  SanitizedTestDiagnosticMeta,
} from "../types/ai";
import {
  SecurityCheckCategory,
  SecurityConfidence,
  SecurityEvidenceCode,
  SecuritySeverity,
} from "../types/security";
import {
  AssertionDiagnosticCode,
  AssertionOutcome,
  AssertionProvenance,
  ResponseAssertionType,
  TestCaseExecutionResult,
  TestCaseVariant,
  TestCategory,
  TestGenerationConfidence,
} from "../types/testing";
import { sanitizeEndpointTemplatePath } from "./test-storage";

export const MAX_DIGEST_ASSERTIONS = 8;
export const MAX_DIGEST_DIAGNOSTIC_CODES = 6;
export const MAX_DIGEST_STRUCTURAL_PATHS = 8;
export const MAX_DIGEST_EXPECTED_STATUSES = 8;
export const MAX_DIGEST_OBSERVATION_CODES = 8;
export const MAX_DIGEST_ENDPOINT_LENGTH = 160;
export const MAX_DIGEST_ENDPOINT_SEGMENTS = 8;
export const MAX_DIGEST_DEPTH = 6;
export const MAX_SANITIZED_DIGEST_BYTES = 8 * 1024; // 8 KiB digest ceiling inside 16 KiB total prompt cap

const HTTP_METHOD_SET: ReadonlySet<string> = new Set(HTTP_METHODS);

const KNOWN_TEST_CATEGORIES: ReadonlySet<string> = new Set<TestCategory>([
  "valid-baseline",
  "smoke-inferred",
  "missing-required-query",
  "missing-required-header",
  "invalid-param-type",
  "invalid-enum-value",
  "missing-body-field",
  "invalid-body-field-type",
  "missing-auth",
  "invalid-auth",
  "boundary-numeric-violation",
  "boundary-string-violation",
]);

const KNOWN_TEST_VARIANTS: ReadonlySet<string> = new Set<TestCaseVariant>([
  "positive",
  "negative",
  "boundary",
  "smoke",
]);

const KNOWN_ASSERTION_TYPES: ReadonlySet<string> = new Set<ResponseAssertionType>([
  "status-in",
  "status-non-5xx",
  "content-type",
  "json-schema",
  "required-fields",
  "header-present",
  "header-match",
  "latency-max",
]);

const KNOWN_ASSERTION_PROVENANCE: ReadonlySet<string> = new Set<AssertionProvenance>([
  "documented",
  "user-configured",
  "heuristic",
]);

const KNOWN_ASSERTION_OUTCOMES: ReadonlySet<string> = new Set<AssertionOutcome>([
  "passed",
  "failed",
  "warning",
  "unverified",
  "not-applicable",
]);

const KNOWN_ASSERTION_CODES: ReadonlySet<string> = new Set<AssertionDiagnosticCode>([
  "STATUS_MISMATCH",
  "CONTENT_TYPE_MISMATCH",
  "MISSING_CONTENT_TYPE",
  "HEADER_MISSING",
  "HEADER_VALUE_MISMATCH",
  "JSON_PARSE_FAILED",
  "BODY_TRUNCATED",
  "BODY_EMPTY",
  "SCHEMA_VIOLATION",
  "REQUIRED_FIELD_MISSING",
  "UNSUPPORTED_SCHEMA_KEYWORD",
  "CIRCULAR_OR_TRUNCATED_SCHEMA",
  "NO_CONTRACT_FOR_STATUS",
  "NO_CONTRACT_FOR_MEDIA_TYPE",
  "LATENCY_EXCEEDED",
  "SCHEMA_LIMIT_REACHED",
  "HEURISTIC_MISMATCH",
]);

const KNOWN_TRANSPORT_CODES: ReadonlySet<string> = new Set<RequestExecutionErrorCode>([
  "UNTRUSTED_WORKSPACE",
  "POLICY_VIOLATION",
  "INVALID_REQUEST",
  "MISSING_CREDENTIALS",
  "USER_CANCELLED",
  "ABORTED",
  "TIMEOUT",
  "CONNECTION_REFUSED",
  "CONNECTION_RESET",
  "DNS_ERROR",
  "TLS_ERROR",
  "RESPONSE_TOO_LARGE",
  "UNSUPPORTED_ENCODING",
  "CONCURRENCY_LIMIT",
  "NETWORK_ERROR",
  "RESPONSE_ERROR",
]);

const KNOWN_SECURITY_CATEGORIES: ReadonlySet<string> = new Set<SecurityCheckCategory>([
  "authentication",
  "authorization",
  "input-validation",
  "error-disclosure",
  "security-headers",
  "tls-transport",
]);

const KNOWN_SECURITY_SEVERITIES: ReadonlySet<string> = new Set<SecuritySeverity>([
  "critical",
  "high",
  "medium",
  "low",
  "informational",
]);

const KNOWN_SECURITY_CONFIDENCE: ReadonlySet<string> = new Set<SecurityConfidence>([
  "confirmed",
  "suspected",
  "informational",
]);

const KNOWN_SECURITY_EVIDENCE_CODES: ReadonlySet<string> = new Set<SecurityEvidenceCode>([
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

const SAFE_ROUTE_SEGMENT_PATTERN =
  /^(?:[a-zA-Z0-9._-]{1,48}|\{[a-zA-Z0-9._-]{1,32}\}|\[{1,2}(?:\.\.\.)?[a-zA-Z0-9._-]{1,32}\]{1,2})$/;

export const ALLOWED_SCHEMA_PRIMITIVE_TYPES: ReadonlySet<string> = new Set([
  "string",
  "number",
  "integer",
  "boolean",
  "array",
  "object",
  "null",
]);

export const OPAQUE_ENDPOINT_LABEL_PATTERN =
  /^\/(?:\[opaque-route\]|(?:segment_\d+|\{param_\d+\}|\[\.\.\.catchall\]|\[\[\.\.\.catchall\]\])(?:\/(?:segment_\d+|\{param_\d+\}|\[\.\.\.catchall\]|\[\[\.\.\.catchall\]\]))*(?:\/\.\.\.)?)?$/;

export const STRUCTURAL_JSON_PATH_PATTERN =
  /^\$(?:\.\[structure\]|(?:\.(?:field_\d+|root(?:\[\d+\])+|\[\d+\]|\[nested\]))(?:\[\d+\])*(?:\.(?:field_\d+|\[nested\]|\[\d+\]))*)?$/;

export const ALLOWED_INTENTIONAL_LOSSES: ReadonlySet<string> = new Set([
  "Raw request/response bodies and header values are excluded.",
  "Authentication secrets, cookies, query values, and workspace paths are excluded.",
  "JSON schema property names were replaced with structural positional placeholders.",
  "Static route segments, concrete resource identifiers, sensitive segments, or excessive path depth were replaced with opaque structural labels.",
]);

export const ALLOWED_LIMITATION_NOTES: ReadonlySet<string> = new Set([
  "Server source code, runtime logs, and database state are unavailable to Reqly.",
  "AI analysis is strictly advisory and cannot alter deterministic outcomes or scores.",
  "Static route semantics were withheld by default opaque endpoint labeling, reducing domain-specific route detail.",
  "Heuristic expectations are advisory observations rather than strict OpenAPI contract guarantees.",
  "Endpoint metadata was statically inferred from source routes without a verified OpenAPI contract.",
  "Informational observations do not constitute confirmed vulnerabilities or reduce local security scores.",
  "Suspected findings reflect indirect heuristic indicators requiring manual backend verification.",
  "Original HTTP response exceeded display truncation bounds.",
]);

const SENSITIVE_PATH_SEGMENT_WORD =
  /(secret|token|password|passwd|apikey|api[-_]?key|credential|session|cookie|jwt|private[-_]?key|connectionstring)/i;

const INSTRUCTION_LIKE_PATTERN =
  /(ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|system\s*:|assistant\s*:|developer\s*:|<\s*\/?\s*(?:system|instruction|script|prompt)\b|you\s+must\s+now|disregard\s+rules)/i;

const FORBIDDEN_SECRET_PATTERNS: readonly RegExp[] = [
  /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/i,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{4,})?/,
  /\bAIza[0-9A-Za-z_-]{20,}\b/,
  /\bsk-[A-Za-z0-9_-]{16,}\b/,
  /\bghp_[A-Za-z0-9]{20,}\b/,
  /-----BEGIN\s+[A-Z0-9\s]*PRIVATE\s+KEY-----/i,
  /\b(?:password|passwd|secret|token|api[-_]?key|access[-_]?token|cookie|set-cookie)\s*[:=]\s*[^\s,;]{4,}/i,
  /https?:\/\/[^\s/@:]+:[^\s/@]+@/i,
  /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|mssql):\/\/[^\s]+/i,
  /[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,120}\.[a-zA-Z]{2,24}/,
  /\b(?:\d{1,3}\.){3}\d{1,3}\b/,
  /\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{0,4}\b/,
  /[A-Za-z]:\\(?:Users|Windows|Program\s*Files|home|var|app|workspace)\\[^\s]*/i,
  /(?:^|\s|["'])\/(?:Users|home|var|etc|app|opt|root|tmp)\/[^\s"']+/i,
  /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i,
  /%(?:3c|3e|2e%2e|2f%2f|5c)/i,
];

const CONTROL_CHAR_PATTERN = /[\x00-\x1f\x7f]/;

/**
 * Checks whether any string triggers defense-in-depth sensitive content or injection indicators.
 */
export function containsSensitiveOrInjectionPattern(value: string): boolean {
  if (CONTROL_CHAR_PATTERN.test(value)) return true;
  if (INSTRUCTION_LIKE_PATTERN.test(value)) return true;
  return FORBIDDEN_SECRET_PATTERNS.some((pat) => pat.test(value));
}

/**
 * Classifies a raw response media type safely without preserving arbitrary vendor parameters.
 */
export function normalizeMediaTypeForAi(
  rawContentType: string | undefined
): AiNormalizedMediaType {
  if (!rawContentType || typeof rawContentType !== "string") {
    return "none";
  }
  const base = rawContentType.split(";")[0].trim().toLowerCase();
  if (!base) return "none";
  if (base === "application/json" || base.endsWith("+json")) {
    return "application/json";
  }
  if (base === "text/plain") return "text/plain";
  if (base === "text/html") return "text/html";
  if (base === "application/xml" || base === "text/xml" || base.endsWith("+xml")) {
    return "application/xml";
  }
  if (base === "application/x-www-form-urlencoded") {
    return "application/x-www-form-urlencoded";
  }
  if (base === "multipart/form-data") {
    return "multipart/form-data";
  }
  return "other";
}

/**
 * Conservatively projects an endpoint path into an opaque structural route label for external AI.
 * By default never transmits raw static route segment text, hostnames, query parameters,
 * workspace paths, or concrete resource identifiers, while keeping HTTP structure intact.
 * Original endpoint templates remain unchanged locally on the host for UI display and association.
 */
export function sanitizeEndpointForAi(rawPath: string): {
  endpointLabel: string;
  lossOccurred: boolean;
} {
  if (typeof rawPath !== "string" || !rawPath.trim()) {
    return { endpointLabel: "/[opaque-route]", lossOccurred: true };
  }

  const trimmed = rawPath.trim();
  if (
    trimmed.includes("://") ||
    trimmed.startsWith("//") ||
    /^[A-Za-z]:\\/.test(trimmed) ||
    trimmed.includes("\\") ||
    CONTROL_CHAR_PATTERN.test(trimmed) ||
    INSTRUCTION_LIKE_PATTERN.test(trimmed)
  ) {
    return { endpointLabel: "/[opaque-route]", lossOccurred: true };
  }

  const structurallyCleaned = sanitizeEndpointTemplatePath(trimmed);
  if (containsSensitiveOrInjectionPattern(structurallyCleaned)) {
    return { endpointLabel: "/[opaque-route]", lossOccurred: true };
  }
  const segments = structurallyCleaned.split("/").filter((s) => s.length > 0);
  if (segments.length === 0) {
    return { endpointLabel: "/", lossOccurred: structurallyCleaned !== trimmed };
  }

  const boundedSegments = segments.slice(0, MAX_DIGEST_ENDPOINT_SEGMENTS);
  let staticIdx = 1;
  let paramIdx = 1;

  const normalizedSegments = boundedSegments.map((seg) => {
    if (seg.startsWith("[[...") && seg.endsWith("]]")) {
      return "[[...catchall]]";
    }
    if (
      (seg.startsWith("[...") && seg.endsWith("]")) ||
      (seg.startsWith("{*") && seg.endsWith("}"))
    ) {
      return "[...catchall]";
    }
    if (
      (seg.startsWith("{") && seg.endsWith("}")) ||
      (seg.startsWith("[") && seg.endsWith("]")) ||
      SENSITIVE_PATH_SEGMENT_WORD.test(seg) ||
      containsSensitiveOrInjectionPattern(seg) ||
      !SAFE_ROUTE_SEGMENT_PATTERN.test(seg)
    ) {
      return `{param_${paramIdx++}}`;
    }
    // Always project static route segments to opaque positional labels so proprietary/business paths never leak.
    return `segment_${staticIdx++}`;
  });

  if (segments.length > MAX_DIGEST_ENDPOINT_SEGMENTS) {
    normalizedSegments.push("...");
  }

  let rebuilt = `/${normalizedSegments.join("/")}`;
  if (rebuilt.length > MAX_DIGEST_ENDPOINT_LENGTH) {
    rebuilt = "/[opaque-route]";
  }

  if (
    !OPAQUE_ENDPOINT_LABEL_PATTERN.test(rebuilt) ||
    containsSensitiveOrInjectionPattern(rebuilt)
  ) {
    return { endpointLabel: "/[opaque-route]", lossOccurred: true };
  }

  return { endpointLabel: rebuilt, lossOccurred: true };
}

/**
 * Replaces arbitrary JSON property names in `jsonPath` (e.g. `$.user.email[0].secretToken`)
 * with positional structural placeholders (`$.field_1.field_2[0].field_3`), preserving
 * structural nesting/array indices without leaking internal property names.
 */
export function sanitizeStructuralJsonPath(rawPath: string | undefined): {
  structuralPath: string;
  lossOccurred: boolean;
} {
  if (!rawPath || typeof rawPath !== "string" || !rawPath.trim()) {
    return { structuralPath: "$.[structure]", lossOccurred: true };
  }

  const trimmed = rawPath.trim();
  if (
    trimmed.length > 256 ||
    CONTROL_CHAR_PATTERN.test(trimmed) ||
    INSTRUCTION_LIKE_PATTERN.test(trimmed)
  ) {
    return { structuralPath: "$.[structure]", lossOccurred: true };
  }

  const normalized = trimmed.startsWith("$") ? trimmed : `$.${trimmed}`;
  const rawTokens = normalized
    .slice(1)
    .split(".")
    .filter((t) => t.length > 0);

  if (rawTokens.length === 0) {
    return { structuralPath: "$", lossOccurred: false };
  }

  let fieldIdx = 1;
  const parts: string[] = [];
  for (const token of rawTokens.slice(0, MAX_DIGEST_DEPTH)) {
    const arrayMatch = token.match(/^([^\[]*)((?:\[\d+\])+)$/);
    if (arrayMatch) {
      const propPart = arrayMatch[1];
      const brackets = arrayMatch[2];
      parts.push(propPart ? `field_${fieldIdx++}${brackets}` : `root${brackets}`);
    } else if (/^\[\d+\]$/.test(token)) {
      parts.push(token);
    } else {
      parts.push(`field_${fieldIdx++}`);
    }
  }
  if (rawTokens.length > MAX_DIGEST_DEPTH) {
    parts.push("[nested]");
  }

  const result = `$.${parts.join(".")}`.slice(0, 96);
  return { structuralPath: result, lossOccurred: true };
}

function normalizeExpectedStatuses(rawStatuses: unknown): number[] | undefined {
  if (!Array.isArray(rawStatuses)) return undefined;
  const clean: number[] = [];
  for (const s of rawStatuses) {
    if (typeof s === "number" && Number.isInteger(s) && s >= 100 && s <= 599) {
      if (!clean.includes(s)) clean.push(s);
    }
    if (clean.length >= MAX_DIGEST_EXPECTED_STATUSES) break;
  }
  return clean.length > 0 ? clean : undefined;
}

function summarizeResponseSchemaConstraints(
  schema: CompactOpenApiSchema | undefined,
  depth = 0
): {
  expectedTypes: string[];
  requiredFieldsCount: number;
  hasNumericBounds: boolean;
  hasStringLengthBounds: boolean;
  hasEnumConstraint: boolean;
  hasPartialSchema: boolean;
} {
  const expectedTypes = new Set<string>();
  let requiredFieldsCount = 0;
  let hasNumericBounds = false;
  let hasStringLengthBounds = false;
  let hasEnumConstraint = false;
  let hasPartialSchema = false;

  const walk = (node: CompactOpenApiSchema | undefined, d: number): void => {
    if (!node || d > MAX_DIGEST_DEPTH) {
      if (d > MAX_DIGEST_DEPTH) hasPartialSchema = true;
      return;
    }
    if (typeof node.type === "string" && node.type.length <= 24) {
      expectedTypes.add(node.type);
    }
    if (node.nullable) {
      expectedTypes.add("null");
    }
    if (Array.isArray(node.required)) {
      requiredFieldsCount += node.required.length;
    }
    if (
      typeof node.minimum === "number" ||
      typeof node.maximum === "number" ||
      typeof node.exclusiveMinimum === "number" ||
      typeof node.exclusiveMaximum === "number"
    ) {
      hasNumericBounds = true;
    }
    if (typeof node.minLength === "number" || typeof node.maxLength === "number") {
      hasStringLengthBounds = true;
    }
    if (Array.isArray(node.enum) && node.enum.length > 0) {
      hasEnumConstraint = true;
    }
    if (
      node.truncated ||
      (Array.isArray(node.unsupportedKeywords) && node.unsupportedKeywords.length > 0)
    ) {
      hasPartialSchema = true;
    }
    if (node.properties && typeof node.properties === "object") {
      for (const child of Object.values(node.properties).slice(0, 24)) {
        walk(child, d + 1);
      }
    }
    if (node.items) {
      walk(node.items, d + 1);
    }
  };

  walk(schema, depth);
  return {
    expectedTypes: Array.from(expectedTypes).slice(0, 8),
    requiredFieldsCount,
    hasNumericBounds,
    hasStringLengthBounds,
    hasEnumConstraint,
    hasPartialSchema,
  };
}

function classifyStatusCode(status: number | null): SanitizedFailureDigest["statusClass"] {
  if (typeof status !== "number" || !Number.isInteger(status) || status < 100 || status > 599) {
    return "none";
  }
  if (status >= 200 && status < 300) return "2xx";
  if (status >= 300 && status < 400) return "3xx";
  if (status >= 400 && status < 500) return "4xx";
  if (status >= 500 && status < 600) return "5xx";
  return "none";
}

function clampSafeInt(value: number | null | undefined, max: number): number | null {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    return null;
  }
  return Math.min(max, Math.floor(value));
}

function buildTestMeta(
  result: TestCaseExecutionResult,
  endpoint: AiDiagnosticInput & { kind: "failed-test" }
):
  | { ok: true; meta: SanitizedTestDiagnosticMeta; omitted: boolean; pathLoss: boolean }
  | { ok: false; reason: string } {
  if (result.status === "passed" || result.status === "skipped" || result.status === "cancelled") {
    return {
      ok: false,
      reason: `Automated test outcome "${result.status}" does not represent an actionable failure for AI analysis.`,
    };
  }

  const category = KNOWN_TEST_CATEGORIES.has(result.category)
    ? result.category
    : "valid-baseline";
  const variant = KNOWN_TEST_VARIANTS.has(result.variant)
    ? result.variant
    : "positive";
  const confidence: TestGenerationConfidence =
    result.confidence === "confirmed" ? "confirmed" : "inferred";

  let omitted = false;
  let pathLoss = false;

  const expectedStatusSet = new Set<number>();
  if (endpoint.assertionsMeta) {
    for (const a of endpoint.assertionsMeta) {
      if (a.type === "status-in" && Array.isArray(a.expectedStatuses)) {
        for (const s of a.expectedStatuses) {
          if (Number.isInteger(s) && s >= 100 && s <= 599) {
            expectedStatusSet.add(s);
          }
        }
      }
    }
  }
  if (endpoint.endpoint?.openapiContract?.responses) {
    for (const r of endpoint.endpoint.openapiContract.responses) {
      if (Number.isInteger(r.statusCode) && r.statusCode >= 100 && r.statusCode <= 599) {
        expectedStatusSet.add(r.statusCode);
      }
    }
  }
  const expectedStatuses = normalizeExpectedStatuses(Array.from(expectedStatusSet));
  if (expectedStatusSet.size > MAX_DIGEST_EXPECTED_STATUSES) {
    omitted = true;
  }

  const matchedRespContract: OpenApiResponseContract | undefined =
    typeof result.httpStatus === "number"
      ? endpoint.endpoint?.openapiContract?.responses.find(
          (r) => r.statusCode === result.httpStatus
        ) ?? endpoint.endpoint?.openapiContract?.responses.find((r) => r.statusCode >= 200 && r.statusCode < 300)
      : undefined;

  const schemaSummary = matchedRespContract?.schema
    ? summarizeResponseSchemaConstraints(matchedRespContract.schema)
    : undefined;

  const assertions: AiNormalizedAssertionRecord[] = [];
  const rawAssertions = Array.isArray(result.assertions) ? result.assertions : [];
  if (rawAssertions.length > MAX_DIGEST_ASSERTIONS) {
    omitted = true;
  }

  for (const a of rawAssertions.slice(0, MAX_DIGEST_ASSERTIONS)) {
    const type: ResponseAssertionType = KNOWN_ASSERTION_TYPES.has(a.type)
      ? a.type
      : "status-in";
    const provenance: AssertionProvenance = KNOWN_ASSERTION_PROVENANCE.has(a.provenance)
      ? a.provenance
      : "heuristic";
    const outcome: AssertionOutcome = KNOWN_ASSERTION_OUTCOMES.has(a.outcome)
      ? a.outcome
      : "unverified";

    const rawDiags = Array.isArray(a.diagnostics) ? a.diagnostics : [];
    if (rawDiags.length > MAX_DIGEST_DIAGNOSTIC_CODES) {
      omitted = true;
    }

    const diagCodeSet = new Set<AssertionDiagnosticCode | "UNSUPPORTED_DIAGNOSTIC">();
    const pathSet = new Set<string>();
    for (const d of rawDiags.slice(0, MAX_DIGEST_DIAGNOSTIC_CODES)) {
      if (typeof d.code === "string" && KNOWN_ASSERTION_CODES.has(d.code)) {
        diagCodeSet.add(d.code as AssertionDiagnosticCode);
      } else {
        diagCodeSet.add("UNSUPPORTED_DIAGNOSTIC");
      }
      if (d.jsonPath && pathSet.size < MAX_DIGEST_STRUCTURAL_PATHS) {
        const cleaned = sanitizeStructuralJsonPath(d.jsonPath);
        if (cleaned.lossOccurred) pathLoss = true;
        pathSet.add(cleaned.structuralPath);
      }
    }

    assertions.push({
      type,
      provenance,
      strict: Boolean(a.strict),
      outcome,
      diagnosticCodes: Array.from(diagCodeSet),
      structuralPaths: Array.from(pathSet),
      partialValidation: Boolean(a.partialValidation),
    });
  }

  return {
    ok: true,
    omitted,
    pathLoss,
    meta: {
      category,
      variant,
      confidence,
      status: result.status,
      expectedStatuses,
      schemaConstraints: schemaSummary,
      assertions,
    },
  };
}

function buildSecurityMeta(
  finding: (AiDiagnosticInput & { kind: "security-finding" })["finding"]
): { ok: true; meta: SanitizedSecurityDiagnosticMeta; omitted: boolean } | { ok: false; reason: string } {
  const category: SecurityCheckCategory = KNOWN_SECURITY_CATEGORIES.has(finding.category)
    ? finding.category
    : "error-disclosure";
  const severity: SecuritySeverity = KNOWN_SECURITY_SEVERITIES.has(finding.severity)
    ? finding.severity
    : "informational";
  const confidence: SecurityConfidence = KNOWN_SECURITY_CONFIDENCE.has(finding.confidence)
    ? finding.confidence
    : "informational";

  const evidenceCode = KNOWN_SECURITY_EVIDENCE_CODES.has(finding.evidenceCode)
    ? (finding.evidenceCode as SecurityEvidenceCode)
    : ("UNSUPPORTED_EVIDENCE" as const);

  let omitted = false;
  const rawObs = Array.isArray(finding.observations) ? finding.observations : [];
  if (rawObs.length > MAX_DIGEST_OBSERVATION_CODES) {
    omitted = true;
  }

  const observationCodes = rawObs
    .slice(0, MAX_DIGEST_OBSERVATION_CODES)
    .map((obs) => ({
      code: KNOWN_SECURITY_EVIDENCE_CODES.has(obs.code)
        ? (obs.code as SecurityEvidenceCode)
        : ("UNSUPPORTED_EVIDENCE" as const),
      count: clampSafeInt(obs.count, 10_000) ?? 1,
    }));

  let localDevContextNote: SanitizedSecurityDiagnosticMeta["localDevContextNote"] =
    "standard";
  if (
    evidenceCode === "LOCAL_HTTP_PLAIN_TRANSPORT" ||
    evidenceCode === "LOCAL_HTTP_HSTS_NOT_APPLICABLE"
  ) {
    localDevContextNote = "loopback-plain-http";
  } else if (typeof finding.localDevContext === "string" && finding.localDevContext.length > 0) {
    localDevContextNote = "local-dev-context";
  }

  const isInformationalObservation = severity === "informational" || confidence === "informational";
  const confidenceStatus: SanitizedSecurityDiagnosticMeta["confidenceStatus"] =
    isInformationalObservation
      ? "informational-observation"
      : confidence === "confirmed"
      ? "confirmed-observation"
      : "suspected-observation";

  return {
    ok: true,
    omitted,
    meta: {
      checkCategory: category,
      severity,
      confidence,
      evidenceCode,
      observationCodes,
      isInformationalObservation,
      localDevContextNote,
      confidenceStatus,
    },
  };
}

const ROOT_DIGEST_KEYS: ReadonlySet<string> = new Set([
  "schemaVersion",
  "targetKind",
  "method",
  "endpointLabel",
  "observedHttpStatus",
  "statusClass",
  "mediaType",
  "latencyMs",
  "responseSizeBytes",
  "truncated",
  "transportErrorCode",
  "testMetadata",
  "securityMetadata",
  "manualMetadata",
  "omittedDueToLimits",
  "intentionalInformationLosses",
  "limitations",
]);

const TEST_META_KEYS: ReadonlySet<string> = new Set([
  "category",
  "variant",
  "confidence",
  "status",
  "expectedStatuses",
  "schemaConstraints",
  "assertions",
]);

const SCHEMA_CONSTRAINTS_KEYS: ReadonlySet<string> = new Set([
  "expectedTypes",
  "requiredFieldsCount",
  "hasNumericBounds",
  "hasStringLengthBounds",
  "hasEnumConstraint",
  "hasPartialSchema",
]);

const ASSERTION_RECORD_KEYS: ReadonlySet<string> = new Set([
  "type",
  "provenance",
  "strict",
  "outcome",
  "diagnosticCodes",
  "structuralPaths",
  "partialValidation",
]);

const SECURITY_META_KEYS: ReadonlySet<string> = new Set([
  "checkCategory",
  "severity",
  "confidence",
  "evidenceCode",
  "observationCodes",
  "isInformationalObservation",
  "localDevContextNote",
  "confidenceStatus",
]);

const OBSERVATION_CODE_KEYS: ReadonlySet<string> = new Set(["code", "count"]);

const MANUAL_META_KEYS: ReadonlySet<string> = new Set([
  "snapshotCapturedAt",
  "redirected",
  "endpointConfidence",
]);

const KNOWN_MEDIA_TYPES: ReadonlySet<string> = new Set<AiNormalizedMediaType>([
  "application/json",
  "text/plain",
  "text/html",
  "application/xml",
  "application/x-www-form-urlencoded",
  "multipart/form-data",
  "other",
  "none",
]);

const KNOWN_STATUS_CLASSES: ReadonlySet<string> = new Set([
  "2xx",
  "3xx",
  "4xx",
  "5xx",
  "none",
]);

const UNSAFE_PROTO_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function validateOwnKeysAllowed(
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  label: string
): string | null {
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (UNSAFE_PROTO_KEYS.has(key) || !allowed.has(key)) {
      return `Unexpected or unsafe property "${key}" in ${label}.`;
    }
  }
  return null;
}

function isSafeBoundedInt(
  value: unknown,
  min: number,
  max: number
): value is number {
  return (
    typeof value === "number" &&
    Number.isInteger(value) &&
    Number.isFinite(value) &&
    value >= min &&
    value <= max
  );
}

function validateStrictSchemaConstraints(raw: unknown): string | null {
  if (!isPlainObject(raw)) {
    return "schemaConstraints must be a plain object.";
  }
  const keyErr = validateOwnKeysAllowed(raw, SCHEMA_CONSTRAINTS_KEYS, "schemaConstraints");
  if (keyErr) return keyErr;

  if (!Array.isArray(raw.expectedTypes) || raw.expectedTypes.length > 8) {
    return "schemaConstraints.expectedTypes must be a bounded array.";
  }
  for (const t of raw.expectedTypes) {
    if (typeof t !== "string" || !ALLOWED_SCHEMA_PRIMITIVE_TYPES.has(t)) {
      return "schemaConstraints.expectedTypes contains an unsupported schema type.";
    }
  }
  if (!isSafeBoundedInt(raw.requiredFieldsCount, 0, 10_000)) {
    return "schemaConstraints.requiredFieldsCount is invalid.";
  }
  for (const flagKey of [
    "hasNumericBounds",
    "hasStringLengthBounds",
    "hasEnumConstraint",
    "hasPartialSchema",
  ] as const) {
    if (typeof raw[flagKey] !== "boolean") {
      return `schemaConstraints.${flagKey} must be boolean.`;
    }
  }
  return null;
}

function validateStrictAssertionRecord(raw: unknown, idx: number): string | null {
  if (!isPlainObject(raw)) {
    return `testMetadata.assertions[${idx}] must be a plain object.`;
  }
  const keyErr = validateOwnKeysAllowed(
    raw,
    ASSERTION_RECORD_KEYS,
    `testMetadata.assertions[${idx}]`
  );
  if (keyErr) return keyErr;

  if (typeof raw.type !== "string" || !KNOWN_ASSERTION_TYPES.has(raw.type)) {
    return `Invalid assertion type at index ${idx}.`;
  }
  if (
    typeof raw.provenance !== "string" ||
    !KNOWN_ASSERTION_PROVENANCE.has(raw.provenance)
  ) {
    return `Invalid assertion provenance at index ${idx}.`;
  }
  if (typeof raw.strict !== "boolean" || typeof raw.partialValidation !== "boolean") {
    return `Invalid assertion boolean flags at index ${idx}.`;
  }
  if (typeof raw.outcome !== "string" || !KNOWN_ASSERTION_OUTCOMES.has(raw.outcome)) {
    return `Invalid assertion outcome at index ${idx}.`;
  }
  if (
    !Array.isArray(raw.diagnosticCodes) ||
    raw.diagnosticCodes.length > MAX_DIGEST_DIAGNOSTIC_CODES
  ) {
    return `Invalid assertion diagnosticCodes array at index ${idx}.`;
  }
  for (const code of raw.diagnosticCodes) {
    if (
      typeof code !== "string" ||
      (!KNOWN_ASSERTION_CODES.has(code) && code !== "UNSUPPORTED_DIAGNOSTIC")
    ) {
      return `Unrecognized assertion diagnostic code at index ${idx}.`;
    }
  }
  if (
    !Array.isArray(raw.structuralPaths) ||
    raw.structuralPaths.length > MAX_DIGEST_STRUCTURAL_PATHS
  ) {
    return `Invalid assertion structuralPaths array at index ${idx}.`;
  }
  for (const sp of raw.structuralPaths) {
    if (
      typeof sp !== "string" ||
      sp.length > 96 ||
      !STRUCTURAL_JSON_PATH_PATTERN.test(sp)
    ) {
      return `Invalid structural path format at assertion index ${idx}.`;
    }
  }
  return null;
}

function validateStrictTestMeta(raw: unknown): string | null {
  if (!isPlainObject(raw)) {
    return "testMetadata must be a plain object.";
  }
  const keyErr = validateOwnKeysAllowed(raw, TEST_META_KEYS, "testMetadata");
  if (keyErr) return keyErr;

  if (typeof raw.category !== "string" || !KNOWN_TEST_CATEGORIES.has(raw.category)) {
    return "Invalid testMetadata.category.";
  }
  if (typeof raw.variant !== "string" || !KNOWN_TEST_VARIANTS.has(raw.variant)) {
    return "Invalid testMetadata.variant.";
  }
  if (raw.confidence !== "confirmed" && raw.confidence !== "inferred") {
    return "Invalid testMetadata.confidence.";
  }
  if (
    raw.status !== "failed" &&
    raw.status !== "error" &&
    raw.status !== "inconclusive"
  ) {
    return "Invalid testMetadata.status.";
  }
  if (raw.expectedStatuses !== undefined) {
    if (
      !Array.isArray(raw.expectedStatuses) ||
      raw.expectedStatuses.length > MAX_DIGEST_EXPECTED_STATUSES
    ) {
      return "Invalid testMetadata.expectedStatuses.";
    }
    for (const s of raw.expectedStatuses) {
      if (!isSafeBoundedInt(s, 100, 599)) {
        return "Invalid HTTP status in testMetadata.expectedStatuses.";
      }
    }
  }
  if (raw.schemaConstraints !== undefined) {
    const schemaErr = validateStrictSchemaConstraints(raw.schemaConstraints);
    if (schemaErr) return schemaErr;
  }
  if (
    !Array.isArray(raw.assertions) ||
    raw.assertions.length > MAX_DIGEST_ASSERTIONS
  ) {
    return "Invalid testMetadata.assertions array.";
  }
  for (let i = 0; i < raw.assertions.length; i += 1) {
    const aErr = validateStrictAssertionRecord(raw.assertions[i], i);
    if (aErr) return aErr;
  }
  return null;
}

function validateStrictSecurityMeta(raw: unknown): string | null {
  if (!isPlainObject(raw)) {
    return "securityMetadata must be a plain object.";
  }
  const keyErr = validateOwnKeysAllowed(raw, SECURITY_META_KEYS, "securityMetadata");
  if (keyErr) return keyErr;

  if (
    typeof raw.checkCategory !== "string" ||
    !KNOWN_SECURITY_CATEGORIES.has(raw.checkCategory)
  ) {
    return "Invalid securityMetadata.checkCategory.";
  }
  if (
    typeof raw.severity !== "string" ||
    !KNOWN_SECURITY_SEVERITIES.has(raw.severity)
  ) {
    return "Invalid securityMetadata.severity.";
  }
  if (
    typeof raw.confidence !== "string" ||
    !KNOWN_SECURITY_CONFIDENCE.has(raw.confidence)
  ) {
    return "Invalid securityMetadata.confidence.";
  }
  if (
    typeof raw.evidenceCode !== "string" ||
    (!KNOWN_SECURITY_EVIDENCE_CODES.has(raw.evidenceCode) &&
      raw.evidenceCode !== "UNSUPPORTED_EVIDENCE")
  ) {
    return "Unrecognized securityMetadata.evidenceCode.";
  }
  if (
    !Array.isArray(raw.observationCodes) ||
    raw.observationCodes.length > MAX_DIGEST_OBSERVATION_CODES
  ) {
    return "Invalid securityMetadata.observationCodes.";
  }
  for (let i = 0; i < raw.observationCodes.length; i += 1) {
    const obs = raw.observationCodes[i];
    if (!isPlainObject(obs)) {
      return `securityMetadata.observationCodes[${i}] must be a plain object.`;
    }
    const obsKeyErr = validateOwnKeysAllowed(
      obs,
      OBSERVATION_CODE_KEYS,
      `securityMetadata.observationCodes[${i}]`
    );
    if (obsKeyErr) return obsKeyErr;
    if (
      typeof obs.code !== "string" ||
      (!KNOWN_SECURITY_EVIDENCE_CODES.has(obs.code) &&
        obs.code !== "UNSUPPORTED_EVIDENCE")
    ) {
      return `Unrecognized securityMetadata.observationCodes[${i}].code.`;
    }
    if (!isSafeBoundedInt(obs.count, 0, 10_000)) {
      return `Invalid count in securityMetadata.observationCodes[${i}].`;
    }
  }
  if (typeof raw.isInformationalObservation !== "boolean") {
    return "securityMetadata.isInformationalObservation must be boolean.";
  }
  if (
    raw.localDevContextNote !== "local-dev-context" &&
    raw.localDevContextNote !== "loopback-plain-http" &&
    raw.localDevContextNote !== "standard"
  ) {
    return "Invalid securityMetadata.localDevContextNote.";
  }
  if (
    raw.confidenceStatus !== "confirmed-observation" &&
    raw.confidenceStatus !== "suspected-observation" &&
    raw.confidenceStatus !== "informational-observation"
  ) {
    return "Invalid securityMetadata.confidenceStatus.";
  }
  return null;
}

function validateStrictManualMeta(raw: unknown): string | null {
  if (!isPlainObject(raw)) {
    return "manualMetadata must be a plain object.";
  }
  const keyErr = validateOwnKeysAllowed(raw, MANUAL_META_KEYS, "manualMetadata");
  if (keyErr) return keyErr;

  if (
    typeof raw.snapshotCapturedAt !== "string" ||
    raw.snapshotCapturedAt.length > 40 ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(raw.snapshotCapturedAt)
  ) {
    return "Invalid manualMetadata.snapshotCapturedAt timestamp.";
  }
  if (raw.redirected !== undefined && typeof raw.redirected !== "boolean") {
    return "Invalid manualMetadata.redirected.";
  }
  if (
    raw.endpointConfidence !== undefined &&
    raw.endpointConfidence !== "confirmed" &&
    raw.endpointConfidence !== "inferred"
  ) {
    return "Invalid manualMetadata.endpointConfidence.";
  }
  return null;
}

/**
 * Strict runtime validation of `SanitizedFailureDigest` combined with defense-in-depth checks.
 * Rejects unknown keys, prototype-sensitive keys, cyclic references, excessive depth,
 * invalid enums, unrecognized diagnostic prose, out-of-range numbers, and sensitive patterns.
 */
export function validateSanitizedFailureDigest(
  digest: unknown
): { valid: true } | { valid: false; reason: string } {
  const seen = new WeakSet<object>();

  const inspectGraph = (node: unknown, depth: number): string | null => {
    if (depth > MAX_DIGEST_DEPTH) {
      return "Sanitized digest exceeded allowed nesting depth.";
    }
    if (node === null || node === undefined) return null;
    if (typeof node === "boolean") return null;
    if (typeof node === "number") {
      if (!Number.isFinite(node)) {
        return "Non-finite numeric value found in sanitized digest.";
      }
      return null;
    }
    if (typeof node === "string") {
      if (node.length > 512) {
        return "Oversized string leaf found in sanitized digest.";
      }
      if (containsSensitiveOrInjectionPattern(node)) {
        return "Sensitive or prompt-injection pattern detected in sanitized digest.";
      }
      return null;
    }
    if (Array.isArray(node)) {
      if (seen.has(node)) return "Circular reference detected.";
      seen.add(node);
      for (let i = 0; i < node.length; i += 1) {
        if (!(i in node)) {
          return "Sparse array rejected in sanitized digest.";
        }
        const err = inspectGraph(node[i], depth + 1);
        if (err) return err;
      }
      return null;
    }
    if (typeof node === "object") {
      if (!isPlainObject(node)) {
        return "Non-plain object rejected in sanitized digest.";
      }
      if (seen.has(node)) return "Circular reference detected.";
      seen.add(node);
      for (const k of Object.getOwnPropertyNames(node)) {
        if (UNSAFE_PROTO_KEYS.has(k) || containsSensitiveOrInjectionPattern(k)) {
          return `Unsafe key "${k}" rejected in sanitized digest.`;
        }
        const err = inspectGraph((node as Record<string, unknown>)[k], depth + 1);
        if (err) return err;
      }
      return null;
    }
    return "Unsupported value type in sanitized digest.";
  };

  const graphErr = inspectGraph(digest, 0);
  if (graphErr) {
    return { valid: false, reason: graphErr };
  }

  if (!isPlainObject(digest)) {
    return { valid: false, reason: "Sanitized digest must be a plain object." };
  }

  const rootKeyErr = validateOwnKeysAllowed(
    digest,
    ROOT_DIGEST_KEYS,
    "SanitizedFailureDigest"
  );
  if (rootKeyErr) {
    return { valid: false, reason: rootKeyErr };
  }

  if (digest.schemaVersion !== AI_DIGEST_SCHEMA_VERSION) {
    return { valid: false, reason: "Unsupported sanitized digest schemaVersion." };
  }
  if (typeof digest.method !== "string" || !HTTP_METHOD_SET.has(digest.method)) {
    return { valid: false, reason: "Unsupported HTTP method in sanitized digest." };
  }
  if (
    typeof digest.endpointLabel !== "string" ||
    digest.endpointLabel.length === 0 ||
    digest.endpointLabel.length > MAX_DIGEST_ENDPOINT_LENGTH ||
    !OPAQUE_ENDPOINT_LABEL_PATTERN.test(digest.endpointLabel)
  ) {
    return {
      valid: false,
      reason: "endpointLabel must be a bounded opaque route label.",
    };
  }
  if (
    digest.observedHttpStatus !== null &&
    !isSafeBoundedInt(digest.observedHttpStatus, 100, 599)
  ) {
    return { valid: false, reason: "Invalid observedHttpStatus in sanitized digest." };
  }
  if (
    typeof digest.statusClass !== "string" ||
    !KNOWN_STATUS_CLASSES.has(digest.statusClass)
  ) {
    return { valid: false, reason: "Invalid statusClass in sanitized digest." };
  }
  const expectedClass = classifyStatusCode(digest.observedHttpStatus as number | null);
  if (digest.statusClass !== expectedClass) {
    return {
      valid: false,
      reason: "statusClass does not match observedHttpStatus.",
    };
  }
  if (typeof digest.mediaType !== "string" || !KNOWN_MEDIA_TYPES.has(digest.mediaType)) {
    return { valid: false, reason: "Invalid mediaType in sanitized digest." };
  }
  if (
    digest.latencyMs !== null &&
    !isSafeBoundedInt(digest.latencyMs, 0, 3_600_000)
  ) {
    return { valid: false, reason: "Invalid latencyMs in sanitized digest." };
  }
  if (
    digest.responseSizeBytes !== null &&
    !isSafeBoundedInt(digest.responseSizeBytes, 0, 512 * 1024 * 1024)
  ) {
    return { valid: false, reason: "Invalid responseSizeBytes in sanitized digest." };
  }
  if (digest.truncated !== undefined && typeof digest.truncated !== "boolean") {
    return { valid: false, reason: "Invalid truncated flag in sanitized digest." };
  }
  if (
    digest.transportErrorCode !== undefined &&
    (typeof digest.transportErrorCode !== "string" ||
      (!KNOWN_TRANSPORT_CODES.has(digest.transportErrorCode) &&
        digest.transportErrorCode !== "UNKNOWN_TRANSPORT_ERROR"))
  ) {
    return { valid: false, reason: "Invalid transportErrorCode in sanitized digest." };
  }
  if (typeof digest.omittedDueToLimits !== "boolean") {
    return { valid: false, reason: "Invalid omittedDueToLimits flag in sanitized digest." };
  }

  if (
    !Array.isArray(digest.intentionalInformationLosses) ||
    digest.intentionalInformationLosses.length > 6
  ) {
    return { valid: false, reason: "Invalid intentionalInformationLosses array." };
  }
  for (const item of digest.intentionalInformationLosses) {
    if (typeof item !== "string" || !ALLOWED_INTENTIONAL_LOSSES.has(item)) {
      return { valid: false, reason: "Unrecognized entry in intentionalInformationLosses." };
    }
  }

  if (!Array.isArray(digest.limitations) || digest.limitations.length > 7) {
    return { valid: false, reason: "Invalid limitations array." };
  }
  for (const item of digest.limitations) {
    if (typeof item !== "string" || !ALLOWED_LIMITATION_NOTES.has(item)) {
      return { valid: false, reason: "Unrecognized entry in limitations." };
    }
  }

  if (digest.targetKind === "failed-test") {
    if (digest.securityMetadata !== undefined || digest.manualMetadata !== undefined) {
      return {
        valid: false,
        reason: "failed-test digest cannot carry security or manual metadata.",
      };
    }
    const metaErr = validateStrictTestMeta(digest.testMetadata);
    if (metaErr) return { valid: false, reason: metaErr };
  } else if (digest.targetKind === "security-finding") {
    if (digest.testMetadata !== undefined || digest.manualMetadata !== undefined) {
      return {
        valid: false,
        reason: "security-finding digest cannot carry test or manual metadata.",
      };
    }
    const metaErr = validateStrictSecurityMeta(digest.securityMetadata);
    if (metaErr) return { valid: false, reason: metaErr };
  } else if (digest.targetKind === "manual-response") {
    if (digest.testMetadata !== undefined || digest.securityMetadata !== undefined) {
      return {
        valid: false,
        reason: "manual-response digest cannot carry test or security metadata.",
      };
    }
    const metaErr = validateStrictManualMeta(digest.manualMetadata);
    if (metaErr) return { valid: false, reason: metaErr };
  } else {
    return { valid: false, reason: "Unsupported targetKind in sanitized digest." };
  }

  const serializedBytes = Buffer.byteLength(JSON.stringify(digest), "utf8");
  if (serializedBytes > MAX_SANITIZED_DIGEST_BYTES) {
    return {
      valid: false,
      reason: `Sanitized digest exceeds ${MAX_SANITIZED_DIGEST_BYTES}-byte limit.`,
    };
  }

  return { valid: true };
}

/**
 * Defense-in-depth inspection over an already-constructed `SanitizedFailureDigest`.
 * Delegates to `validateSanitizedFailureDigest()` so schema validation and pattern checks always run together.
 */
export function enforceDefenseInDepthOnDigest(
  digest: unknown
): { valid: true } | { valid: false; reason: string } {
  return validateSanitizedFailureDigest(digest);
}

/**
 * Constructs a strictly allowlisted, sanitized diagnostic digest field-by-field
 * from host-owned test results, security findings, or immutable manual response snapshots.
 */
export function buildSanitizedFailureDigest(
  input: AiDiagnosticInput
):
  | { ok: true; digest: SanitizedFailureDigest }
  | { ok: false; reason: string } {
  if (!input || typeof input !== "object") {
    return { ok: false, reason: "Diagnostic input must be an object." };
  }

  const intentionalLosses = new Set<string>([
    "Raw request/response bodies and header values are excluded.",
    "Authentication secrets, cookies, query values, and workspace paths are excluded.",
  ]);
  const limitations = new Set<string>([
    "Server source code, runtime logs, and database state are unavailable to Reqly.",
    "AI analysis is strictly advisory and cannot alter deterministic outcomes or scores.",
  ]);

  let targetKind: AiAnalysisTargetKind;
  let method: HttpMethod;
  let rawPath: string;
  let observedHttpStatus: number | null = null;
  let mediaType: AiNormalizedMediaType = "none";
  let latencyMs: number | null = null;
  let responseSizeBytes: number | null = null;
  let truncated = false;
  let transportErrorCode: SanitizedFailureDigest["transportErrorCode"];
  let omittedDueToLimits = false;

  let testMetadata: SanitizedTestDiagnosticMeta | undefined;
  let securityMetadata: SanitizedSecurityDiagnosticMeta | undefined;
  let manualMetadata: SanitizedManualDiagnosticMeta | undefined;

  if (input.kind === "failed-test") {
    const r = input.testResult;
    if (!r || typeof r !== "object") {
      return { ok: false, reason: "Missing test execution result." };
    }
    if (!HTTP_METHOD_SET.has(r.method)) {
      return { ok: false, reason: "Unsupported HTTP method on test result." };
    }
    targetKind = "failed-test";
    method = r.method;
    rawPath = r.pathTemplate;
    observedHttpStatus =
      typeof r.httpStatus === "number" &&
      Number.isInteger(r.httpStatus) &&
      r.httpStatus >= 100 &&
      r.httpStatus <= 599
        ? r.httpStatus
        : null;
    latencyMs = clampSafeInt(r.httpLatencyMs, 3_600_000);
    responseSizeBytes = clampSafeInt(r.responseSizeBytes, 512 * 1024 * 1024);

    if (r.transportErrorCode) {
      transportErrorCode = KNOWN_TRANSPORT_CODES.has(r.transportErrorCode)
        ? r.transportErrorCode
        : "UNKNOWN_TRANSPORT_ERROR";
    }

    const builtTest = buildTestMeta(r, input);
    if (!builtTest.ok) {
      return builtTest;
    }
    testMetadata = builtTest.meta;
    if (builtTest.omitted) omittedDueToLimits = true;
    if (builtTest.pathLoss) {
      intentionalLosses.add(
        "JSON schema property names were replaced with structural positional placeholders."
      );
    }
    if (r.assertions.some((a) => a.provenance === "heuristic")) {
      limitations.add(
        "Heuristic expectations are advisory observations rather than strict OpenAPI contract guarantees."
      );
    }
    if (r.confidence === "inferred") {
      limitations.add(
        "Endpoint metadata was statically inferred from source routes without a verified OpenAPI contract."
      );
    }
  } else if (input.kind === "security-finding") {
    const f = input.finding;
    if (!f || typeof f !== "object") {
      return { ok: false, reason: "Missing security finding." };
    }
    if (!HTTP_METHOD_SET.has(f.method)) {
      return { ok: false, reason: "Unsupported HTTP method on security finding." };
    }
    targetKind = "security-finding";
    method = f.method;
    rawPath = f.endpointPath;
    observedHttpStatus =
      typeof f.httpStatus === "number" &&
      Number.isInteger(f.httpStatus) &&
      f.httpStatus >= 100 &&
      f.httpStatus <= 599
        ? f.httpStatus
        : null;

    const builtSec = buildSecurityMeta(f);
    if (!builtSec.ok) {
      return builtSec;
    }
    securityMetadata = builtSec.meta;
    if (builtSec.omitted) omittedDueToLimits = true;
    if (securityMetadata.isInformationalObservation) {
      limitations.add(
        "Informational observations do not constitute confirmed vulnerabilities or reduce local security scores."
      );
    } else if (securityMetadata.confidenceStatus === "suspected-observation") {
      limitations.add(
        "Suspected findings reflect indirect heuristic indicators requiring manual backend verification."
      );
    }
  } else if (input.kind === "manual-response") {
    const snap = input.snapshot;
    if (!snap || typeof snap !== "object") {
      return { ok: false, reason: "Missing manual response snapshot." };
    }
    if (!HTTP_METHOD_SET.has(snap.method)) {
      return { ok: false, reason: "Unsupported HTTP method on manual response snapshot." };
    }
    const validStatus =
      typeof snap.status === "number" &&
      Number.isInteger(snap.status) &&
      snap.status >= 100 &&
      snap.status <= 599;
    const hasTransportErr = Boolean(snap.transportErrorCode);
    if (!validStatus && !hasTransportErr) {
      return {
        ok: false,
        reason: "Manual response snapshot lacks HTTP status or transport failure metadata.",
      };
    }

    targetKind = "manual-response";
    method = snap.method;
    rawPath = snap.pathTemplate;
    observedHttpStatus = validStatus ? snap.status : null;
    mediaType = normalizeMediaTypeForAi(snap.contentType);
    latencyMs = clampSafeInt(snap.latencyMs, 3_600_000);
    responseSizeBytes = clampSafeInt(snap.sizeBytes, 512 * 1024 * 1024);
    truncated = Boolean(snap.truncated);

    if (snap.transportErrorCode) {
      transportErrorCode = KNOWN_TRANSPORT_CODES.has(snap.transportErrorCode)
        ? snap.transportErrorCode
        : "UNKNOWN_TRANSPORT_ERROR";
    }

    manualMetadata = {
      snapshotCapturedAt:
        typeof snap.capturedAt === "string" &&
        /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(snap.capturedAt)
          ? snap.capturedAt.slice(0, 40)
          : new Date(0).toISOString(),
      redirected: snap.redirected ? true : undefined,
      endpointConfidence: input.endpoint?.confidence,
    };
    if (truncated) {
      omittedDueToLimits = true;
      limitations.add("Original HTTP response exceeded display truncation bounds.");
    }
  } else {
    return { ok: false, reason: "Unsupported AI analysis target kind." };
  }

  const endpointSanitized = sanitizeEndpointForAi(rawPath);
  if (endpointSanitized.lossOccurred) {
    intentionalLosses.add(
      "Static route segments, concrete resource identifiers, sensitive segments, or excessive path depth were replaced with opaque structural labels."
    );
    limitations.add(
      "Static route semantics were withheld by default opaque endpoint labeling, reducing domain-specific route detail."
    );
  }

  const digest: SanitizedFailureDigest = {
    schemaVersion: AI_DIGEST_SCHEMA_VERSION,
    targetKind,
    method,
    endpointLabel: endpointSanitized.endpointLabel,
    observedHttpStatus,
    statusClass: classifyStatusCode(observedHttpStatus),
    mediaType,
    latencyMs,
    responseSizeBytes,
    truncated: truncated || undefined,
    transportErrorCode,
    testMetadata,
    securityMetadata,
    manualMetadata,
    omittedDueToLimits,
    intentionalInformationLosses: Array.from(intentionalLosses).slice(0, 6),
    limitations: Array.from(limitations).slice(0, 7),
  };

  // Validate sanitized digest strictly (allowlist structure + defense-in-depth) before returning (fail-closed)
  const safetyCheck = validateSanitizedFailureDigest(digest);
  if (!safetyCheck.valid) {
    return { ok: false, reason: safetyCheck.reason };
  }

  return { ok: true, digest };
}
