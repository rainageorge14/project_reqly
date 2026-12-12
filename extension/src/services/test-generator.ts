import { createHash } from "node:crypto";
import {
  CompactOpenApiSchema,
  DiscoveredEndpoint,
  HttpMethod,
  KeyValueEntry,
  OpenApiOperationContract,
  OpenApiParameterContract,
  OpenApiResponseContract,
  OpenApiSecuritySchemeRef,
  RequestBodyContentType,
  STATE_CHANGING_METHODS,
} from "../types/api";
import {
  GeneratedTestCase,
  GeneratedTestRequest,
  MissingRequiredInput,
  ResponseAssertion,
  SyntheticAuthDescriptor,
  TestCategory,
  TestGenerationDiagnostic,
  TestGenerationLimits,
  TestGenerationOptions,
  TestGenerationResult,
  TestGenerationSummary,
  UnsupportedMetadataNotice,
} from "../types/testing";

export const DEFAULT_TEST_GENERATION_LIMITS: TestGenerationLimits = {
  maxTotalCases: 500,
  maxCasesPerEndpoint: 16,
  maxAssertionsPerTest: 8,
  maxBodyBytes: 16 * 1024,
  maxBoundaryStringLength: 4096,
};

const MAX_DIAGNOSTICS = 200;
const INVALID_ENUM_SENTINEL = "__REQLY_INVALID_ENUM_VALUE__";

const ALL_TEST_CATEGORIES: readonly TestCategory[] = [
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
];

function createEmptyCategoryCounts(): Record<TestCategory, number> {
  return {
    "valid-baseline": 0,
    "smoke-inferred": 0,
    "missing-required-query": 0,
    "missing-required-header": 0,
    "invalid-param-type": 0,
    "invalid-enum-value": 0,
    "missing-body-field": 0,
    "invalid-body-field-type": 0,
    "missing-auth": 0,
    "invalid-auth": 0,
    "boundary-numeric-violation": 0,
    "boundary-string-violation": 0,
  };
}

function buildDeterministicTestId(
  endpointId: string,
  method: HttpMethod,
  category: TestCategory,
  variantKey: string
): string {
  const digest = createHash("sha256")
    .update(`${endpointId}\0${method}\0${category}\0${variantKey}`)
    .digest("hex")
    .slice(0, 24);
  return `tc_${method}_${digest}`;
}

function resolveLimits(partial?: Partial<TestGenerationLimits>): TestGenerationLimits {
  return {
    maxTotalCases:
      partial?.maxTotalCases && partial.maxTotalCases > 0
        ? Math.floor(partial.maxTotalCases)
        : DEFAULT_TEST_GENERATION_LIMITS.maxTotalCases,
    maxCasesPerEndpoint:
      partial?.maxCasesPerEndpoint && partial.maxCasesPerEndpoint > 0
        ? Math.floor(partial.maxCasesPerEndpoint)
        : DEFAULT_TEST_GENERATION_LIMITS.maxCasesPerEndpoint,
    maxAssertionsPerTest:
      partial?.maxAssertionsPerTest && partial.maxAssertionsPerTest > 0
        ? Math.floor(partial.maxAssertionsPerTest)
        : DEFAULT_TEST_GENERATION_LIMITS.maxAssertionsPerTest,
    maxBodyBytes:
      partial?.maxBodyBytes && partial.maxBodyBytes > 0
        ? Math.floor(partial.maxBodyBytes)
        : DEFAULT_TEST_GENERATION_LIMITS.maxBodyBytes,
    maxBoundaryStringLength:
      partial?.maxBoundaryStringLength && partial.maxBoundaryStringLength > 0
        ? Math.floor(partial.maxBoundaryStringLength)
        : DEFAULT_TEST_GENERATION_LIMITS.maxBoundaryStringLength,
  };
}

function looksLikeIdentityOrSensitiveField(
  name: string,
  schema?: CompactOpenApiSchema
): boolean {
  if (schema?.format === "email" || schema?.format === "uuid") {
    return true;
  }
  const normalized = name.toLowerCase();
  if (
    normalized === "id" ||
    normalized === "uuid" ||
    normalized === "slug" ||
    normalized === "email" ||
    normalized === "token" ||
    normalized === "secret" ||
    normalized === "password" ||
    normalized.endsWith("id") ||
    normalized.endsWith("_id") ||
    normalized.includes("account") ||
    normalized.includes("tenant") ||
    normalized.includes("user") ||
    normalized.includes("org")
  ) {
    return true;
  }
  return false;
}

function isPrimitiveValueCompliant(
  value: unknown,
  schema?: CompactOpenApiSchema
): boolean {
  if (!schema) return true;
  if (schema.enum && schema.enum.length > 0) {
    return schema.enum.some((entry) => entry === value);
  }
  if (schema.type === "integer") {
    if (typeof value !== "number" || !Number.isInteger(value)) return false;
  } else if (schema.type === "number") {
    if (typeof value !== "number" || !Number.isFinite(value)) return false;
  } else if (schema.type === "boolean") {
    if (typeof value !== "boolean") return false;
  } else if (schema.type === "string") {
    if (typeof value !== "string") return false;
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      return false;
    }
    if (schema.maxLength !== undefined && value.length > schema.maxLength) {
      return false;
    }
  }
  if (typeof value === "number") {
    if (schema.minimum !== undefined && value < schema.minimum) return false;
    if (
      schema.exclusiveMinimum !== undefined &&
      value <= schema.exclusiveMinimum
    ) {
      return false;
    }
    if (schema.maximum !== undefined && value > schema.maximum) return false;
    if (
      schema.exclusiveMaximum !== undefined &&
      value >= schema.exclusiveMaximum
    ) {
      return false;
    }
  }
  return true;
}

interface SynthesizedValueResult {
  found: boolean;
  value?: unknown;
  missingReason?: string;
}

function pickCompliantNumericValue(
  schema: CompactOpenApiSchema,
  integerOnly: boolean
): number | undefined {
  let low = -Number.MAX_SAFE_INTEGER;
  let high = Number.MAX_SAFE_INTEGER;

  if (schema.minimum !== undefined) {
    low = Math.max(low, integerOnly ? Math.ceil(schema.minimum) : schema.minimum);
  }
  if (schema.exclusiveMinimum !== undefined) {
    const bumped = integerOnly
      ? Math.floor(schema.exclusiveMinimum) + 1
      : schema.exclusiveMinimum + 0.5;
    low = Math.max(low, bumped);
  }
  if (schema.maximum !== undefined) {
    high = Math.min(high, integerOnly ? Math.floor(schema.maximum) : schema.maximum);
  }
  if (schema.exclusiveMaximum !== undefined) {
    const lowered = integerOnly
      ? Math.ceil(schema.exclusiveMaximum) - 1
      : schema.exclusiveMaximum - 0.5;
    high = Math.min(high, lowered);
  }

  if (!Number.isFinite(low) || !Number.isFinite(high) || low > high) {
    return undefined;
  }

  const candidate = low > 1 ? low : high < 1 ? high : 1;
  if (!Number.isFinite(candidate)) return undefined;
  if (integerOnly && !Number.isSafeInteger(candidate)) return undefined;
  return candidate;
}

function synthesizeSafeValueForSchema(
  name: string,
  schema: CompactOpenApiSchema | undefined,
  explicitExample: unknown,
  defaultValue: unknown,
  required: boolean,
  depth = 0
): SynthesizedValueResult {
  const provided =
    explicitExample !== undefined
      ? explicitExample
      : defaultValue !== undefined
      ? defaultValue
      : schema?.example !== undefined
      ? schema.example
      : schema?.defaultValue;

  if (provided !== undefined && isPrimitiveValueCompliant(provided, schema)) {
    return { found: true, value: provided };
  }

  if (!schema) {
    if (required) {
      return {
        found: false,
        missingReason: `Required input "${name}" lacks a schema, example, or default value.`,
      };
    }
    return { found: false };
  }

  if (schema.unsupportedKeywords && schema.unsupportedKeywords.length > 0) {
    if (
      schema.unsupportedKeywords.some((k) =>
        [
          "allOf",
          "oneOf",
          "anyOf",
          "not",
          "$circular",
          "pattern",
          "multipleOf",
        ].includes(k)
      )
    ) {
      return {
        found: false,
        missingReason: `Input "${name}" uses unsupported schema constraints (${schema.unsupportedKeywords.join(", ")}).`,
      };
    }
  }

  if (schema.enum && schema.enum.length > 0) {
    return { found: true, value: schema.enum[0] };
  }

  if (looksLikeIdentityOrSensitiveField(name, schema)) {
    return {
      found: false,
      missingReason: `Input "${name}" requires an explicit example, default, or user-configured value; identifiers and emails are never fabricated.`,
    };
  }

  if (schema.type === "boolean") {
    return { found: true, value: true };
  }

  if (schema.type === "integer" || schema.type === "number") {
    const num = pickCompliantNumericValue(schema, schema.type === "integer");
    if (num === undefined) {
      return {
        found: false,
        missingReason: `Numeric constraints on "${name}" cannot be safely satisfied.`,
      };
    }
    return { found: true, value: num };
  }

  if (schema.type === "string") {
    const minLen = schema.minLength ?? 1;
    const maxLen = schema.maxLength ?? 64;
    if (minLen > maxLen || minLen > 512) {
      return {
        found: false,
        missingReason: `String length constraints on "${name}" are unsatisfiable or exceed safe bounds.`,
      };
    }
    if (schema.format === "date") {
      const value = "2026-01-01";
      return value.length >= minLen && value.length <= maxLen
        ? { found: true, value }
        : {
            found: false,
            missingReason: `Date format on "${name}" conflicts with length bounds.`,
          };
    }
    if (schema.format === "date-time") {
      const value = "2026-01-01T00:00:00Z";
      return value.length >= minLen && value.length <= maxLen
        ? { found: true, value }
        : {
            found: false,
            missingReason: `Date-time format on "${name}" conflicts with length bounds.`,
          };
    }
    const targetLen = Math.max(1, Math.min(Math.max(minLen, 5), maxLen));
    const base = "sample";
    const value =
      targetLen <= base.length
        ? base.slice(0, targetLen)
        : base.padEnd(targetLen, "x");
    return { found: true, value };
  }

  if (schema.type === "array" && depth < 4) {
    const minItems = schema.minItems ?? 0;
    const count = minItems > 0 ? Math.min(minItems, 3) : 1;
    if (minItems > 3 || (schema.maxItems !== undefined && count > schema.maxItems)) {
      return {
        found: false,
        missingReason: `Array size constraints on "${name}" cannot be safely satisfied.`,
      };
    }
    const itemRes = synthesizeSafeValueForSchema(
      `${name}[]`,
      schema.items,
      undefined,
      undefined,
      true,
      depth + 1
    );
    if (!itemRes.found) {
      if (minItems === 0 && schema.items) {
        return { found: true, value: [] };
      }
      return {
        found: false,
        missingReason:
          itemRes.missingReason ?? `Array items for "${name}" require configuration.`,
      };
    }
    return {
      found: true,
      value: Array.from({ length: count }, () => itemRes.value),
    };
  }

  if (schema.type === "object" && depth < 4) {
    const requiredKeys = new Set(schema.required ?? []);
    const out: Record<string, unknown> = {};
    const props = schema.properties ?? {};
    for (const reqKey of requiredKeys) {
      const propSchema = props[reqKey];
      const propRes = synthesizeSafeValueForSchema(
        reqKey,
        propSchema,
        undefined,
        undefined,
        true,
        depth + 1
      );
      if (!propRes.found) {
        return {
          found: false,
          missingReason:
            propRes.missingReason ??
            `Required field "${reqKey}" in "${name}" requires configuration.`,
        };
      }
      out[reqKey] = propRes.value;
    }
    return { found: true, value: out };
  }

  return {
    found: false,
    missingReason: `Schema for "${name}" requires explicit example or user configuration.`,
  };
}

function collectUnsupportedSchemaNotices(
  location: string,
  schema: CompactOpenApiSchema | undefined,
  sink: UnsupportedMetadataNotice[],
  depth = 0
): void {
  if (!schema || depth > 8) return;
  if (schema.truncated) {
    sink.push({
      location,
      reason: `Schema at ${location} was truncated due to depth/node limits.`,
    });
  }
  if (schema.unsupportedKeywords && schema.unsupportedKeywords.length > 0) {
    sink.push({
      location,
      reason: `Schema at ${location} contains unsupported keywords: ${schema.unsupportedKeywords.join(", ")}.`,
      keywords: [...schema.unsupportedKeywords],
    });
  }
  if (schema.properties) {
    for (const [key, child] of Object.entries(schema.properties)) {
      collectUnsupportedSchemaNotices(`${location}.${key}`, child, sink, depth + 1);
    }
  }
  if (schema.items) {
    collectUnsupportedSchemaNotices(`${location}[]`, schema.items, sink, depth + 1);
  }
}

function isJsonContentType(contentType: string | undefined): boolean {
  if (!contentType) return false;
  const lower = contentType.toLowerCase();
  return lower.includes("application/json") || lower.includes("+json");
}

function buildDocumentedBaselineAssertions(
  endpointId: string,
  contract: OpenApiOperationContract,
  maxAssertions: number,
  diagnostics: TestGenerationDiagnostic[]
): ResponseAssertion[] {
  const assertions: ResponseAssertion[] = [];
  const successResponses = contract.responses.filter(
    (r) => r.statusCode >= 200 && r.statusCode <= 299
  );

  if (successResponses.length === 0) {
    assertions.push({
      id: `${endpointId}:heuristic-non-5xx`,
      type: "status-non-5xx",
      provenance: "heuristic",
      strict: false,
      description:
        "No 2xx response is documented in the OpenAPI contract; heuristic check only verifies non-5xx behavior.",
    });
    if (diagnostics.length < MAX_DIAGNOSTICS) {
      diagnostics.push({
        code: "NO_DOCUMENTED_ASSERTIONS",
        severity: "info",
        endpointId,
        message:
          "Operation defines no 2xx responses in OpenAPI contract; baseline assertions are heuristic only.",
      });
    }
    return assertions.slice(0, maxAssertions);
  }

  const expectedStatuses = Array.from(
    new Set(successResponses.map((r) => r.statusCode))
  ).sort((a, b) => a - b);

  assertions.push({
    id: `${endpointId}:documented-status`,
    type: "status-in",
    provenance: "documented",
    strict: true,
    expectedStatuses,
    description: `Documented OpenAPI 2xx status codes: ${expectedStatuses.join(", ")}.`,
  });

  const documentedContentTypes = Array.from(
    new Set(
      successResponses
        .map((r) => r.contentType)
        .filter((ct): ct is string => Boolean(ct))
    )
  );
  if (documentedContentTypes.length === 1 && assertions.length < maxAssertions) {
    assertions.push({
      id: `${endpointId}:documented-content-type`,
      type: "content-type",
      provenance: "documented",
      strict: true,
      expectedContentType: documentedContentTypes[0],
      description: `Documented response media type: ${documentedContentTypes[0]}.`,
    });
  }

  const schemaByStatus: Record<string, CompactOpenApiSchema> = {};
  const unsupportedSet = new Set<string>();
  let anyTruncated = false;

  for (const resp of successResponses) {
    if (!resp.schema) continue;
    schemaByStatus[String(resp.statusCode)] = resp.schema;
    if (resp.schema.truncated) anyTruncated = true;
    for (const kw of resp.schema.unsupportedKeywords ?? []) {
      unsupportedSet.add(kw);
    }
  }

  const statusKeys = Object.keys(schemaByStatus);
  if (statusKeys.length > 0 && assertions.length < maxAssertions) {
    const partialValidation = anyTruncated || unsupportedSet.size > 0;
    assertions.push({
      id: `${endpointId}:documented-json-schema`,
      type: "json-schema",
      provenance: "documented",
      strict: !partialValidation,
      expectedSchema:
        statusKeys.length === 1 ? schemaByStatus[statusKeys[0]] : undefined,
      expectedSchemaByStatus: schemaByStatus,
      partialValidation: partialValidation || undefined,
      unsupportedKeywords:
        unsupportedSet.size > 0 ? Array.from(unsupportedSet) : undefined,
      description: partialValidation
        ? `Partial response schema assertion for documented status(es) ${statusKeys.join(", ")} (contains unsupported/truncated keywords).`
        : `Documented JSON schema assertion for status(es) ${statusKeys.join(", ")}.`,
    });
  }

  if (statusKeys.length === 1 && assertions.length < maxAssertions) {
    const singleSchema = schemaByStatus[statusKeys[0]];
    if (singleSchema.required && singleSchema.required.length > 0) {
      assertions.push({
        id: `${endpointId}:documented-required-fields`,
        type: "required-fields",
        provenance: "documented",
        strict: true,
        requiredFields: [...singleSchema.required],
        description: `Documented required response fields for HTTP ${statusKeys[0]}: ${singleSchema.required.join(", ")}.`,
      });
    }
  }

  return assertions.slice(0, maxAssertions);
}

function buildNegativeValidationAssertions(
  endpointId: string,
  contract: OpenApiOperationContract,
  scenarioDescription: string
): ResponseAssertion[] {
  const documented4xx = contract.responses
    .map((r) => r.statusCode)
    .filter((s) => s === 400 || s === 422);
  const note =
    documented4xx.length > 0
      ? ` Specification also documents ${documented4xx.join("/")}.`
      : "";
  return [
    {
      id: `${endpointId}:heuristic-validation-rejection`,
      type: "status-in",
      provenance: "heuristic",
      strict: false,
      expectedStatuses: [400, 422],
      description: `Heuristic expectation: ${scenarioDescription} typically yields 400 or 422.${note}`,
    },
  ];
}

function buildNegativeAuthAssertions(
  endpointId: string,
  contract: OpenApiOperationContract,
  scenarioDescription: string
): ResponseAssertion[] {
  const documentedAuthCodes = contract.responses
    .map((r) => r.statusCode)
    .filter((s) => s === 401 || s === 403);
  const note =
    documentedAuthCodes.length > 0
      ? ` Specification also documents ${documentedAuthCodes.join("/")}.`
      : "";
  return [
    {
      id: `${endpointId}:heuristic-auth-rejection`,
      type: "status-in",
      provenance: "heuristic",
      strict: false,
      expectedStatuses: [401, 403],
      description: `Heuristic expectation: ${scenarioDescription} typically yields 401 or 403.${note}`,
    },
  ];
}

function cloneEntries(entries: KeyValueEntry[]): KeyValueEntry[] {
  return entries.map((e) => ({ ...e }));
}

function cloneRequest(req: GeneratedTestRequest): GeneratedTestRequest {
  return {
    method: req.method,
    pathTemplate: req.pathTemplate,
    pathParams: { ...req.pathParams },
    queryParams: cloneEntries(req.queryParams),
    headers: cloneEntries(req.headers),
    bodyType: req.bodyType,
    bodyText: req.bodyText,
    omitAuth: req.omitAuth,
    useConfiguredAuth: req.useConfiguredAuth,
    syntheticAuth: req.syntheticAuth ? { ...req.syntheticAuth } : undefined,
  };
}

function buildRequestSignature(req: GeneratedTestRequest): string {
  return JSON.stringify({
    m: req.method,
    p: req.pathTemplate,
    pp: req.pathParams,
    q: req.queryParams,
    h: req.headers,
    bt: req.bodyType,
    b: req.bodyText,
    oa: req.omitAuth,
    ua: req.useConfiguredAuth,
    sa: req.syntheticAuth,
  });
}

function buildInvalidTypeValueForParam(schema?: CompactOpenApiSchema): string | undefined {
  if (!schema?.type) return undefined;
  if (schema.type === "integer" || schema.type === "number") {
    return "not_a_number";
  }
  if (schema.type === "boolean") {
    return "not_a_boolean";
  }
  return undefined;
}

function buildInvalidJsonValueForProperty(
  schema?: CompactOpenApiSchema
): { valid: boolean; value?: unknown } {
  if (!schema?.type) return { valid: false };
  switch (schema.type) {
    case "string":
      return { valid: true, value: 12345 };
    case "integer":
    case "number":
      return { valid: true, value: "not_a_number" };
    case "boolean":
      return { valid: true, value: "not_a_boolean" };
    case "array":
      return { valid: true, value: "not_an_array" };
    case "object":
      return { valid: true, value: "not_an_object" };
    default:
      return { valid: false };
  }
}

function buildSyntheticAuthDescriptor(
  schemeRef: OpenApiSecuritySchemeRef | undefined
): SyntheticAuthDescriptor {
  if (!schemeRef) {
    return {
      mode: "synthetic-invalid",
      schemeType: "bearer",
      headerName: "Authorization",
      syntheticValueLabel: "Synthetic invalid Bearer token (not a real credential)",
    };
  }
  if (schemeRef.type === "http" && schemeRef.scheme?.toLowerCase() === "basic") {
    return {
      mode: "synthetic-invalid",
      schemeType: "basic",
      headerName: "Authorization",
      syntheticValueLabel: "Synthetic invalid Basic credentials (not a real credential)",
    };
  }
  if (schemeRef.type === "apiKey" && schemeRef.in === "query") {
    return {
      mode: "synthetic-invalid",
      schemeType: "api-key-query",
      queryParamName: schemeRef.headerOrParamName || "api_key",
      syntheticValueLabel: "Synthetic invalid query API key (not a real credential)",
    };
  }
  if (schemeRef.type === "apiKey") {
    return {
      mode: "synthetic-invalid",
      schemeType: "api-key-header",
      headerName: schemeRef.headerOrParamName || "X-API-Key",
      syntheticValueLabel: "Synthetic invalid header API key (not a real credential)",
    };
  }
  return {
    mode: "synthetic-invalid",
    schemeType: "bearer",
    headerName: "Authorization",
    syntheticValueLabel: "Synthetic invalid Bearer token (not a real credential)",
  };
}

function extractPathParamNamesFromTemplate(pathTemplate: string): string[] {
  const names: string[] = [];
  const openApiRegex = /\{([^{}]+)\}/g;
  let match: RegExpExecArray | null;
  while ((match = openApiRegex.exec(pathTemplate)) !== null) {
    names.push(match[1]);
  }
  const nextCatchAllRegex = /\[\[\.\.\.([^\]]+)\]\]|\[\.\.\.([^\]]+)\]|\[([^\]]+)\]/g;
  while ((match = nextCatchAllRegex.exec(pathTemplate)) !== null) {
    const candidate = match[1] ?? match[2] ?? match[3];
    if (candidate && !names.includes(candidate)) {
      names.push(candidate);
    }
  }
  return names;
}

function buildInferredEndpointTest(
  endpoint: DiscoveredEndpoint,
  configuredInputs: Record<string, string>,
  diagnostics: TestGenerationDiagnostic[]
): GeneratedTestCase {
  const missingInputs: MissingRequiredInput[] = [];
  const pathParams: Record<string, string> = {};
  const mutating = STATE_CHANGING_METHODS.has(endpoint.method);

  const paramNames = new Set<string>(extractPathParamNamesFromTemplate(endpoint.path));
  for (const p of endpoint.parameters) {
    if (p.location === "path") {
      paramNames.add(p.name);
    }
  }

  for (const paramName of paramNames) {
    const paramMeta = endpoint.parameters.find((p) => p.name === paramName);
    const isOptionalCatchAll = paramMeta?.pathKind === "optional-catch-all";
    const configured = configuredInputs[paramName];
    if (configured !== undefined && configured.length > 0) {
      pathParams[paramName] = configured;
    } else if (!isOptionalCatchAll) {
      missingInputs.push({
        kind: "path-parameter",
        name: paramName,
        reason: `Inferred route parameter "${paramName}" has no user-configured value; IDs are not fabricated.`,
      });
    }
  }

  if (mutating && endpoint.method !== "DELETE") {
    missingInputs.push({
      kind: "request-body",
      name: "requestBody",
      reason: `Inferred ${endpoint.method} route has no OpenAPI request body schema; body content requires manual configuration.`,
    });
  }

  const requiresConfig = missingInputs.length > 0;
  if (diagnostics.length < MAX_DIAGNOSTICS) {
    diagnostics.push({
      code: "INFERRED_ENDPOINT_LIMITED_GENERATION",
      severity: "info",
      endpointId: endpoint.id,
      message: `Endpoint ${endpoint.method} ${endpoint.path} was inferred from static source code without an OpenAPI contract; only a limited baseline smoke template was generated.`,
    });
  }

  return {
    id: buildDeterministicTestId(
      endpoint.id,
      endpoint.method,
      "smoke-inferred",
      endpoint.path
    ),
    endpointId: endpoint.id,
    workspaceFolder: endpoint.workspaceFolder,
    specId: endpoint.specId,
    endpointSource: endpoint.primarySource,
    method: endpoint.method,
    path: endpoint.path,
    name: `${endpoint.method} ${endpoint.path} — Inferred Smoke Template`,
    description:
      "Baseline smoke template generated from statically inferred route metadata. Contract schemas and auth requirements are not known.",
    category: "smoke-inferred",
    variant: "smoke",
    confidence: "inferred",
    runtimeVerified: false,
    mutatingMethod: mutating,
    requiresExecutionAuthorization: mutating,
    requiresConfiguration: requiresConfig,
    readyForExecution: !requiresConfig,
    missingRequiredInputs: missingInputs,
    unsupportedMetadata: [],
    request: {
      method: endpoint.method,
      pathTemplate: endpoint.path,
      pathParams,
      queryParams: [],
      headers: [],
      bodyType: "none",
      bodyText: "",
      omitAuth: false,
      useConfiguredAuth: false,
    },
    assertions: [
      {
        id: `${endpoint.id}:heuristic-non-5xx`,
        type: "status-non-5xx",
        provenance: "heuristic",
        strict: false,
        description:
          "Heuristic smoke check for inferred route: verifies the endpoint does not return an unhandled 5xx error.",
      },
    ],
    contractWarnings: endpoint.warnings ? [...endpoint.warnings] : [],
  };
}

function buildBaselineOpenApiRequest(
  endpoint: DiscoveredEndpoint,
  contract: OpenApiOperationContract,
  configuredInputs: Record<string, string>,
  limits: TestGenerationLimits,
  diagnostics: TestGenerationDiagnostic[]
): {
  request: GeneratedTestRequest;
  missingInputs: MissingRequiredInput[];
  unsupportedMetadata: UnsupportedMetadataNotice[];
  parsedBodyObject: Record<string, unknown> | undefined;
  contractWarnings: string[];
} {
  const missingInputs: MissingRequiredInput[] = [];
  const unsupportedMetadata: UnsupportedMetadataNotice[] = [];
  const contractWarnings: string[] = [
    ...(endpoint.warnings ?? []),
    ...(contract.contractWarnings ?? []),
  ];

  const pathParams: Record<string, string> = {};
  const queryParams: KeyValueEntry[] = [];
  const headers: KeyValueEntry[] = [];

  for (const param of contract.parameters) {
    collectUnsupportedSchemaNotices(
      `parameter.${param.location}.${param.name}`,
      param.schema,
      unsupportedMetadata
    );

    const configured = configuredInputs[param.name];
    if (param.location === "path") {
      if (configured !== undefined && configured.length > 0) {
        pathParams[param.name] = configured;
        continue;
      }
      const explicitVal =
        param.example !== undefined
          ? param.example
          : param.defaultValue !== undefined
          ? param.defaultValue
          : param.schema?.example ?? param.schema?.defaultValue;

      if (explicitVal !== undefined && isPrimitiveValueCompliant(explicitVal, param.schema)) {
        pathParams[param.name] = String(explicitVal);
      } else {
        missingInputs.push({
          kind: "path-parameter",
          name: param.name,
          reason: `Required path parameter "${param.name}" requires an explicit OpenAPI example, default, or user-configured value; IDs are never fabricated.`,
        });
      }
      continue;
    }

    if (!param.required) {
      continue;
    }

    if (configured !== undefined && configured.length > 0) {
      const entry: KeyValueEntry = {
        key: param.name,
        value: configured,
        enabled: true,
      };
      if (param.location === "query") queryParams.push(entry);
      if (param.location === "header") headers.push(entry);
      continue;
    }

    const synthesized = synthesizeSafeValueForSchema(
      param.name,
      param.schema,
      param.example,
      param.defaultValue,
      true
    );

    if (synthesized.found && synthesized.value !== undefined) {
      const entry: KeyValueEntry = {
        key: param.name,
        value: String(synthesized.value),
        enabled: true,
      };
      if (param.location === "query") queryParams.push(entry);
      if (param.location === "header") headers.push(entry);
    } else {
      missingInputs.push({
        kind:
          param.location === "query" ? "query-parameter" : "header-parameter",
        name: param.name,
        reason:
          synthesized.missingReason ??
          `Required ${param.location} parameter "${param.name}" requires configuration.`,
      });
    }
  }

  let bodyType: RequestBodyContentType = "none";
  let bodyText = "";
  let parsedBodyObject: Record<string, unknown> | undefined;

  if (
    contract.requestBody &&
    endpoint.method !== "GET" &&
    endpoint.method !== "HEAD"
  ) {
    collectUnsupportedSchemaNotices(
      "requestBody",
      contract.requestBody.schema,
      unsupportedMetadata
    );

    const isJson = isJsonContentType(contract.requestBody.contentType);
    if (isJson) {
      bodyType = "application/json";
      if (!headers.some((h) => h.key.toLowerCase() === "content-type")) {
        headers.push({
          key: "Content-Type",
          value: contract.requestBody.contentType,
          enabled: true,
        });
      }

      const rawExample =
        contract.requestBody.example ?? contract.requestBody.schema?.example;
      if (
        rawExample &&
        typeof rawExample === "object" &&
        !Array.isArray(rawExample)
      ) {
        parsedBodyObject = { ...(rawExample as Record<string, unknown>) };
      } else {
        const schemaRes = synthesizeSafeValueForSchema(
          "requestBody",
          contract.requestBody.schema,
          rawExample,
          contract.requestBody.schema?.defaultValue,
          contract.requestBody.required
        );
        if (
          schemaRes.found &&
          schemaRes.value &&
          typeof schemaRes.value === "object" &&
          !Array.isArray(schemaRes.value)
        ) {
          parsedBodyObject = schemaRes.value as Record<string, unknown>;
        } else if (schemaRes.found && schemaRes.value !== undefined) {
          bodyText = JSON.stringify(schemaRes.value, null, 2);
        } else if (contract.requestBody.required) {
          missingInputs.push({
            kind: "request-body",
            name: "requestBody",
            reason:
              schemaRes.missingReason ??
              "Required JSON request body requires configuration.",
          });
        }
      }

      if (parsedBodyObject) {
        const serialized = JSON.stringify(parsedBodyObject, null, 2);
        if (Buffer.byteLength(serialized, "utf8") <= limits.maxBodyBytes) {
          bodyText = serialized;
        } else {
          missingInputs.push({
            kind: "request-body",
            name: "requestBody",
            reason: `Generated JSON request body exceeds ${limits.maxBodyBytes} byte limit.`,
          });
        }
      }
    } else if (contract.requestBody.required) {
      bodyType = "text/plain";
      if (typeof contract.requestBody.example === "string") {
        bodyText = contract.requestBody.example;
      } else {
        missingInputs.push({
          kind: "request-body",
          name: "requestBody",
          reason: `Unsupported or non-JSON media type "${contract.requestBody.contentType}" requires manual body configuration.`,
        });
      }
    }
  }

  for (const resp of contract.responses) {
    collectUnsupportedSchemaNotices(
      `response.${resp.statusCode}`,
      resp.schema,
      unsupportedMetadata
    );
  }

  if (contract.securityRequired) {
    missingInputs.push({
      kind: "auth-credential",
      name: contract.securityAlternatives
        .map((group) => group.map((s) => s.name).join(" + "))
        .join(" OR "),
      reason:
        "Operation declares required OpenAPI security; configure valid credentials before running.",
    });
  }

  if (contract.securityAlternatives.length > 1 && diagnostics.length < MAX_DIAGNOSTICS) {
    diagnostics.push({
      code: "AUTH_CONFIG_AMBIGUOUS",
      severity: "info",
      endpointId: endpoint.id,
      message: `Operation accepts ${contract.securityAlternatives.length} alternative OpenAPI security requirements.`,
    });
  }

  if (contract.contractTruncated && diagnostics.length < MAX_DIAGNOSTICS) {
    diagnostics.push({
      code: "CONTRACT_TRUNCATED",
      severity: "warning",
      endpointId: endpoint.id,
      message:
        "OpenAPI contract metadata was truncated due to depth/size bounds; test generation may be partial.",
    });
  }

  if (unsupportedMetadata.length > 0 && diagnostics.length < MAX_DIAGNOSTICS) {
    diagnostics.push({
      code: "UNSUPPORTED_OPENAPI_SCHEMA",
      severity: "info",
      endpointId: endpoint.id,
      message: unsupportedMetadata[0].reason,
    });
  }

  return {
    request: {
      method: endpoint.method,
      pathTemplate: endpoint.path,
      pathParams,
      queryParams,
      headers,
      bodyType,
      bodyText,
      omitAuth: !contract.securityRequired,
      useConfiguredAuth: contract.securityRequired,
    },
    missingInputs,
    unsupportedMetadata,
    parsedBodyObject,
    contractWarnings,
  };
}

function filterMissingAuthForNoAuthCase(
  missingInputs: MissingRequiredInput[]
): MissingRequiredInput[] {
  return missingInputs.filter((m) => m.kind !== "auth-credential");
}

function isBodyFieldNegativeReady(
  missingInputs: MissingRequiredInput[]
): MissingRequiredInput[] {
  return missingInputs.filter((m) => m.kind !== "request-body");
}

/**
 * Generates deterministic, AI-independent API test cases and diagnostics from
 * discovered endpoint metadata without performing network calls or credential resolution.
 */
export function generateDeterministicTests(
  endpoints: DiscoveredEndpoint[],
  options?: TestGenerationOptions
): TestGenerationResult {
  const limits = resolveLimits(options?.limits);
  const diagnostics: TestGenerationDiagnostic[] = [];
  const allTests: GeneratedTestCase[] = [];
  const byCategory = createEmptyCategoryCounts();
  let truncated = false;

  const sortedEndpoints = [...endpoints].sort((a, b) => {
    const keyA = `${a.workspaceFolder}\0${a.specId ?? ""}\0${a.path}\0${a.method}\0${a.id}`;
    const keyB = `${b.workspaceFolder}\0${b.specId ?? ""}\0${b.path}\0${b.method}\0${b.id}`;
    return keyA.localeCompare(keyB);
  });

  const emitDiagnostic = (diag: TestGenerationDiagnostic): void => {
    if (diagnostics.length < MAX_DIAGNOSTICS) {
      diagnostics.push(diag);
    }
  };

  for (const endpoint of sortedEndpoints) {
    if (allTests.length >= limits.maxTotalCases) {
      truncated = true;
      emitDiagnostic({
        code: "GENERATION_LIMIT_REACHED",
        severity: "warning",
        endpointId: endpoint.id,
        message: `Maximum total generated test limit (${limits.maxTotalCases}) reached; remaining endpoints were skipped.`,
      });
      break;
    }

    const configuredInputs =
      options?.configuredInputsByEndpoint?.[endpoint.id] ?? {};

    if (!endpoint.openapiContract) {
      const smokeTest = buildInferredEndpointTest(
        endpoint,
        configuredInputs,
        diagnostics
      );
      allTests.push(smokeTest);
      byCategory[smokeTest.category]++;
      continue;
    }

    const contract = endpoint.openapiContract;
    const mutating = STATE_CHANGING_METHODS.has(endpoint.method);
    const endpointTests: GeneratedTestCase[] = [];
    const seenSignatures = new Set<string>();

    const tryAddEndpointTest = (candidate: GeneratedTestCase): boolean => {
      if (allTests.length + endpointTests.length >= limits.maxTotalCases) {
        truncated = true;
        emitDiagnostic({
          code: "GENERATION_LIMIT_REACHED",
          severity: "warning",
          endpointId: endpoint.id,
          message: `Maximum total generated test limit (${limits.maxTotalCases}) reached.`,
        });
        return false;
      }
      if (endpointTests.length >= limits.maxCasesPerEndpoint) {
        truncated = true;
        emitDiagnostic({
          code: "GENERATION_LIMIT_REACHED",
          severity: "warning",
          endpointId: endpoint.id,
          message: `Maximum per-endpoint test limit (${limits.maxCasesPerEndpoint}) reached for ${endpoint.method} ${endpoint.path}.`,
        });
        return false;
      }
      const sig = buildRequestSignature(candidate.request);
      if (seenSignatures.has(sig)) {
        emitDiagnostic({
          code: "DUPLICATE_TEST_CASE_SKIPPED",
          severity: "info",
          endpointId: endpoint.id,
          testCaseId: candidate.id,
          message: `Skipped duplicate generated test request for ${candidate.name}.`,
        });
        return true;
      }
      seenSignatures.add(sig);
      endpointTests.push(candidate);
      return true;
    };

    const baseline = buildBaselineOpenApiRequest(
      endpoint,
      contract,
      configuredInputs,
      limits,
      diagnostics
    );

    const baselineMissing = [...baseline.missingInputs];
    const baselineRequiresConfig =
      baselineMissing.length > 0 || baseline.unsupportedMetadata.length > 0;

    if (baselineMissing.length > 0) {
      emitDiagnostic({
        code: "MISSING_REQUIRED_INPUT_CONFIGURATION",
        severity: "info",
        endpointId: endpoint.id,
        message: `${endpoint.method} ${endpoint.path} has ${baselineMissing.length} unresolved required input(s) requiring configuration.`,
      });
    }

    const baselineAssertions = buildDocumentedBaselineAssertions(
      endpoint.id,
      contract,
      limits.maxAssertionsPerTest,
      diagnostics
    );

    const baselineCase: GeneratedTestCase = {
      id: buildDeterministicTestId(
        endpoint.id,
        endpoint.method,
        "valid-baseline",
        "baseline"
      ),
      endpointId: endpoint.id,
      workspaceFolder: endpoint.workspaceFolder,
      specId: endpoint.specId,
      endpointSource: endpoint.primarySource,
      method: endpoint.method,
      path: endpoint.path,
      name: `${endpoint.method} ${endpoint.path} — Valid Baseline`,
      description:
        "Valid baseline request constructed from OpenAPI contract metadata and examples/defaults.",
      category: "valid-baseline",
      variant: "positive",
      confidence: endpoint.confidence,
      runtimeVerified: false,
      mutatingMethod: mutating,
      requiresExecutionAuthorization: mutating,
      requiresConfiguration: baselineRequiresConfig,
      readyForExecution: baselineMissing.length === 0,
      missingRequiredInputs: baselineMissing,
      unsupportedMetadata: baseline.unsupportedMetadata,
      request: cloneRequest(baseline.request),
      assertions: baselineAssertions,
      contractWarnings: baseline.contractWarnings,
    };

    if (!tryAddEndpointTest(baselineCase)) {
      allTests.push(...endpointTests);
      for (const t of endpointTests) byCategory[t.category]++;
      break;
    }

    const addDerivedCase = (params: {
      category: TestCategory;
      variant: "negative" | "boundary";
      variantKey: string;
      name: string;
      description: string;
      request: GeneratedTestRequest;
      assertions: ResponseAssertion[];
      missingInputs?: MissingRequiredInput[];
    }): boolean => {
      const missing = params.missingInputs ?? baseline.missingInputs;
      const reqConfig = missing.length > 0;
      return tryAddEndpointTest({
        id: buildDeterministicTestId(
          endpoint.id,
          endpoint.method,
          params.category,
          params.variantKey
        ),
        endpointId: endpoint.id,
        workspaceFolder: endpoint.workspaceFolder,
        specId: endpoint.specId,
        endpointSource: endpoint.primarySource,
        method: endpoint.method,
        path: endpoint.path,
        name: params.name,
        description: params.description,
        category: params.category,
        variant: params.variant,
        confidence: endpoint.confidence,
        runtimeVerified: false,
        mutatingMethod: mutating,
        requiresExecutionAuthorization: mutating,
        requiresConfiguration: reqConfig,
        readyForExecution: !reqConfig,
        missingRequiredInputs: missing,
        unsupportedMetadata: [],
        request: params.request,
        assertions: params.assertions.slice(0, limits.maxAssertionsPerTest),
        contractWarnings: baseline.contractWarnings,
      });
    };

    let capacityReached = false;

    // 1. Missing required query parameters (omit parameter rather than passing empty string)
    for (const param of contract.parameters) {
      if (capacityReached) break;
      if (param.location === "query" && param.required) {
        const req = cloneRequest(baseline.request);
        req.queryParams = req.queryParams.filter((q) => q.key !== param.name);
        const missingWithoutTarget = baseline.missingInputs.filter(
          (m) => !(m.kind === "query-parameter" && m.name === param.name)
        );
        capacityReached = !addDerivedCase({
          category: "missing-required-query",
          variant: "negative",
          variantKey: `query:${param.name}`,
          name: `${endpoint.method} ${endpoint.path} — Missing Query "${param.name}"`,
          description: `Omits required query parameter "${param.name}" while keeping other inputs intact.`,
          request: req,
          assertions: buildNegativeValidationAssertions(
            endpoint.id,
            contract,
            `missing required query parameter "${param.name}"`
          ),
          missingInputs: missingWithoutTarget,
        });
      }
    }

    // 2. Missing required headers
    for (const param of contract.parameters) {
      if (capacityReached) break;
      if (param.location === "header" && param.required) {
        const req = cloneRequest(baseline.request);
        req.headers = req.headers.filter(
          (h) => h.key.toLowerCase() !== param.name.toLowerCase()
        );
        const missingWithoutTarget = baseline.missingInputs.filter(
          (m) => !(m.kind === "header-parameter" && m.name === param.name)
        );
        capacityReached = !addDerivedCase({
          category: "missing-required-header",
          variant: "negative",
          variantKey: `header:${param.name}`,
          name: `${endpoint.method} ${endpoint.path} — Missing Header "${param.name}"`,
          description: `Omits required header parameter "${param.name}".`,
          request: req,
          assertions: buildNegativeValidationAssertions(
            endpoint.id,
            contract,
            `missing required header "${param.name}"`
          ),
          missingInputs: missingWithoutTarget,
        });
      }
    }

    // 3. Invalid parameter types (query / header) & 4. Invalid enum values (param)
    for (const param of contract.parameters) {
      if (capacityReached) break;
      if (param.location === "path") continue;
      if (!param.schema) continue;

      if (param.schema.enum && param.schema.enum.length > 0) {
        const req = cloneRequest(baseline.request);
        if (param.location === "query") {
          req.queryParams = req.queryParams.filter((q) => q.key !== param.name);
          req.queryParams.push({
            key: param.name,
            value: INVALID_ENUM_SENTINEL,
            enabled: true,
          });
        } else {
          req.headers = req.headers.filter(
            (h) => h.key.toLowerCase() !== param.name.toLowerCase()
          );
          req.headers.push({
            key: param.name,
            value: INVALID_ENUM_SENTINEL,
            enabled: true,
          });
        }
        capacityReached = !addDerivedCase({
          category: "invalid-enum-value",
          variant: "negative",
          variantKey: `${param.location}:enum:${param.name}`,
          name: `${endpoint.method} ${endpoint.path} — Invalid Enum for "${param.name}"`,
          description: `Sends an undocumented enum value for ${param.location} parameter "${param.name}".`,
          request: req,
          assertions: buildNegativeValidationAssertions(
            endpoint.id,
            contract,
            `invalid enum value for "${param.name}"`
          ),
        });
        continue;
      }

      const invalidTypeVal = buildInvalidTypeValueForParam(param.schema);
      if (invalidTypeVal !== undefined) {
        const req = cloneRequest(baseline.request);
        if (param.location === "query") {
          req.queryParams = req.queryParams.filter((q) => q.key !== param.name);
          req.queryParams.push({
            key: param.name,
            value: invalidTypeVal,
            enabled: true,
          });
        } else {
          req.headers = req.headers.filter(
            (h) => h.key.toLowerCase() !== param.name.toLowerCase()
          );
          req.headers.push({
            key: param.name,
            value: invalidTypeVal,
            enabled: true,
          });
        }
        capacityReached = !addDerivedCase({
          category: "invalid-param-type",
          variant: "negative",
          variantKey: `${param.location}:type:${param.name}`,
          name: `${endpoint.method} ${endpoint.path} — Invalid Type for "${param.name}"`,
          description: `Sends a ${param.schema.type}-incompatible value for ${param.location} parameter "${param.name}".`,
          request: req,
          assertions: buildNegativeValidationAssertions(
            endpoint.id,
            contract,
            `invalid type for "${param.name}"`
          ),
        });
      }
    }

    // 5. Boundary numeric & string violations on parameters
    for (const param of contract.parameters) {
      if (capacityReached) break;
      if (param.location === "path" || !param.schema) continue;
      const schema = param.schema;

      const numericOutOfBounds = collectNumericBoundaryViolation(schema);
      if (numericOutOfBounds) {
        const req = cloneRequest(baseline.request);
        if (param.location === "query") {
          req.queryParams = req.queryParams.filter((q) => q.key !== param.name);
          req.queryParams.push({
            key: param.name,
            value: String(numericOutOfBounds.value),
            enabled: true,
          });
        } else {
          req.headers = req.headers.filter(
            (h) => h.key.toLowerCase() !== param.name.toLowerCase()
          );
          req.headers.push({
            key: param.name,
            value: String(numericOutOfBounds.value),
            enabled: true,
          });
        }
        capacityReached = !addDerivedCase({
          category: "boundary-numeric-violation",
          variant: "boundary",
          variantKey: `${param.location}:num-boundary:${param.name}:${numericOutOfBounds.bound}`,
          name: `${endpoint.method} ${endpoint.path} — Numeric Boundary Violation (${param.name})`,
          description: `Violates declared ${numericOutOfBounds.bound} constraint on "${param.name}".`,
          request: req,
          assertions: buildNegativeValidationAssertions(
            endpoint.id,
            contract,
            `${numericOutOfBounds.bound} boundary violation on "${param.name}"`
          ),
        });
      }

      if (capacityReached) break;
      const strViolation = collectStringBoundaryViolation(
        schema,
        limits.maxBoundaryStringLength
      );
      if (strViolation.skippedReason) {
        emitDiagnostic({
          code: "GENERATION_LIMIT_REACHED",
          severity: "info",
          endpointId: endpoint.id,
          message: `Skipped boundary string violation for "${param.name}": ${strViolation.skippedReason}`,
        });
      } else if (strViolation.value !== undefined) {
        const req = cloneRequest(baseline.request);
        if (param.location === "query") {
          req.queryParams = req.queryParams.filter((q) => q.key !== param.name);
          req.queryParams.push({
            key: param.name,
            value: strViolation.value,
            enabled: true,
          });
        } else {
          req.headers = req.headers.filter(
            (h) => h.key.toLowerCase() !== param.name.toLowerCase()
          );
          req.headers.push({
            key: param.name,
            value: strViolation.value,
            enabled: true,
          });
        }
        capacityReached = !addDerivedCase({
          category: "boundary-string-violation",
          variant: "boundary",
          variantKey: `${param.location}:str-boundary:${param.name}:${strViolation.bound}`,
          name: `${endpoint.method} ${endpoint.path} — String Boundary Violation (${param.name})`,
          description: `Violates declared ${strViolation.bound} constraint on "${param.name}".`,
          request: req,
          assertions: buildNegativeValidationAssertions(
            endpoint.id,
            contract,
            `${strViolation.bound} boundary violation on "${param.name}"`
          ),
        });
      }
    }

    // 6. Request body negative & boundary cases (single-field mutation)
    if (
      !capacityReached &&
      contract.requestBody?.schema?.type === "object" &&
      endpoint.method !== "GET" &&
      endpoint.method !== "HEAD" &&
      isJsonContentType(contract.requestBody.contentType)
    ) {
      const bodySchema = contract.requestBody.schema;
      const baseBodyObj: Record<string, unknown> = baseline.parsedBodyObject
        ? { ...baseline.parsedBodyObject }
        : {};
      const requiredFields = bodySchema.required ?? [];
      const props = bodySchema.properties ?? {};
      const bodyMissingCleared = isBodyFieldNegativeReady(baseline.missingInputs);

      for (const reqField of requiredFields) {
        if (capacityReached) break;
        const mutated = { ...baseBodyObj };
        delete mutated[reqField];
        const bodyText = JSON.stringify(mutated, null, 2);
        if (Buffer.byteLength(bodyText, "utf8") > limits.maxBodyBytes) continue;

        const req = cloneRequest(baseline.request);
        req.bodyType = "application/json";
        req.bodyText = bodyText;
        capacityReached = !addDerivedCase({
          category: "missing-body-field",
          variant: "negative",
          variantKey: `body:missing:${reqField}`,
          name: `${endpoint.method} ${endpoint.path} — Missing Body Field "${reqField}"`,
          description: `Omits required JSON request body field "${reqField}".`,
          request: req,
          assertions: buildNegativeValidationAssertions(
            endpoint.id,
            contract,
            `missing required body field "${reqField}"`
          ),
          missingInputs: bodyMissingCleared,
        });
      }

      for (const [propName, propSchema] of Object.entries(props)) {
        if (capacityReached) break;

        if (propSchema.enum && propSchema.enum.length > 0) {
          const mutated = { ...baseBodyObj, [propName]: INVALID_ENUM_SENTINEL };
          const bodyText = JSON.stringify(mutated, null, 2);
          if (Buffer.byteLength(bodyText, "utf8") <= limits.maxBodyBytes) {
            const req = cloneRequest(baseline.request);
            req.bodyType = "application/json";
            req.bodyText = bodyText;
            capacityReached = !addDerivedCase({
              category: "invalid-enum-value",
              variant: "negative",
              variantKey: `body:enum:${propName}`,
              name: `${endpoint.method} ${endpoint.path} — Invalid Body Enum "${propName}"`,
              description: `Sets JSON field "${propName}" to an undocumented enum value.`,
              request: req,
              assertions: buildNegativeValidationAssertions(
                endpoint.id,
                contract,
                `invalid enum value for body field "${propName}"`
              ),
              missingInputs: bodyMissingCleared,
            });
          }
          continue;
        }

        const invalidJsonVal = buildInvalidJsonValueForProperty(propSchema);
        if (invalidJsonVal.valid) {
          const mutated = { ...baseBodyObj, [propName]: invalidJsonVal.value };
          const bodyText = JSON.stringify(mutated, null, 2);
          if (Buffer.byteLength(bodyText, "utf8") <= limits.maxBodyBytes) {
            const req = cloneRequest(baseline.request);
            req.bodyType = "application/json";
            req.bodyText = bodyText;
            capacityReached = !addDerivedCase({
              category: "invalid-body-field-type",
              variant: "negative",
              variantKey: `body:type:${propName}`,
              name: `${endpoint.method} ${endpoint.path} — Invalid Body Field Type "${propName}"`,
              description: `Sets JSON field "${propName}" to a ${propSchema.type}-incompatible type.`,
              request: req,
              assertions: buildNegativeValidationAssertions(
                endpoint.id,
                contract,
                `invalid type for body field "${propName}"`
              ),
              missingInputs: bodyMissingCleared,
            });
          }
        }

        if (capacityReached) break;
        const numViolation = collectNumericBoundaryViolation(propSchema);
        if (numViolation) {
          const mutated = { ...baseBodyObj, [propName]: numViolation.value };
          const bodyText = JSON.stringify(mutated, null, 2);
          if (Buffer.byteLength(bodyText, "utf8") <= limits.maxBodyBytes) {
            const req = cloneRequest(baseline.request);
            req.bodyType = "application/json";
            req.bodyText = bodyText;
            capacityReached = !addDerivedCase({
              category: "boundary-numeric-violation",
              variant: "boundary",
              variantKey: `body:num-boundary:${propName}:${numViolation.bound}`,
              name: `${endpoint.method} ${endpoint.path} — Body Numeric Boundary (${propName})`,
              description: `Violates ${numViolation.bound} constraint on body field "${propName}".`,
              request: req,
              assertions: buildNegativeValidationAssertions(
                endpoint.id,
                contract,
                `${numViolation.bound} boundary violation on body field "${propName}"`
              ),
              missingInputs: bodyMissingCleared,
            });
          }
        }

        if (capacityReached) break;
        const strViolation = collectStringBoundaryViolation(
          propSchema,
          limits.maxBoundaryStringLength
        );
        if (strViolation.skippedReason) {
          emitDiagnostic({
            code: "GENERATION_LIMIT_REACHED",
            severity: "info",
            endpointId: endpoint.id,
            message: `Skipped boundary string violation for body field "${propName}": ${strViolation.skippedReason}`,
          });
        } else if (strViolation.value !== undefined) {
          const mutated = { ...baseBodyObj, [propName]: strViolation.value };
          const bodyText = JSON.stringify(mutated, null, 2);
          if (Buffer.byteLength(bodyText, "utf8") <= limits.maxBodyBytes) {
            const req = cloneRequest(baseline.request);
            req.bodyType = "application/json";
            req.bodyText = bodyText;
            capacityReached = !addDerivedCase({
              category: "boundary-string-violation",
              variant: "boundary",
              variantKey: `body:str-boundary:${propName}:${strViolation.bound}`,
              name: `${endpoint.method} ${endpoint.path} — Body String Boundary (${propName})`,
              description: `Violates ${strViolation.bound} constraint on body field "${propName}".`,
              request: req,
              assertions: buildNegativeValidationAssertions(
                endpoint.id,
                contract,
                `${strViolation.bound} boundary violation on body field "${propName}"`
              ),
              missingInputs: bodyMissingCleared,
            });
          } else {
            emitDiagnostic({
              code: "GENERATION_LIMIT_REACHED",
              severity: "info",
              endpointId: endpoint.id,
              message: `Skipped boundary string test for body field "${propName}" because serialized payload exceeds ${limits.maxBodyBytes} bytes.`,
            });
          }
        }
      }
    }

    // 7. Missing & Invalid authentication (only when security is genuinely required!)
    if (!capacityReached && contract.securityRequired) {
      const noAuthMissing = filterMissingAuthForNoAuthCase(baseline.missingInputs);

      const missingAuthReq = cloneRequest(baseline.request);
      missingAuthReq.omitAuth = true;
      missingAuthReq.useConfiguredAuth = false;
      missingAuthReq.syntheticAuth = { mode: "none" };

      capacityReached = !addDerivedCase({
        category: "missing-auth",
        variant: "negative",
        variantKey: "missing-auth",
        name: `${endpoint.method} ${endpoint.path} — Missing Authentication`,
        description:
          "Sends request without credentials against an operation marked as requiring security.",
        request: missingAuthReq,
        assertions: buildNegativeAuthAssertions(
          endpoint.id,
          contract,
          "omitting required credentials"
        ),
        missingInputs: noAuthMissing,
      });

      if (!capacityReached) {
        const primaryAlt = contract.securityAlternatives[0]?.[0];
        const invalidAuthReq = cloneRequest(baseline.request);
        invalidAuthReq.omitAuth = true;
        invalidAuthReq.useConfiguredAuth = false;
        invalidAuthReq.syntheticAuth = buildSyntheticAuthDescriptor(primaryAlt);

        capacityReached = !addDerivedCase({
          category: "invalid-auth",
          variant: "negative",
          variantKey: "invalid-auth",
          name: `${endpoint.method} ${endpoint.path} — Invalid Authentication`,
          description:
            "Sends synthetic malformed/invalid credentials against an operation marked as requiring security.",
          request: invalidAuthReq,
          assertions: buildNegativeAuthAssertions(
            endpoint.id,
            contract,
            "presenting synthetic invalid credentials"
          ),
          missingInputs: noAuthMissing,
        });
      }
    }

    allTests.push(...endpointTests);
    for (const t of endpointTests) {
      byCategory[t.category]++;
    }
  }

  const readyForExecutionCount = allTests.filter((t) => t.readyForExecution).length;
  const requiresConfigurationCount = allTests.filter(
    (t) => t.requiresConfiguration
  ).length;
  const mutatingMethodTestCount = allTests.filter((t) => t.mutatingMethod).length;
  const confirmedConfidenceCount = allTests.filter(
    (t) => t.confidence === "confirmed"
  ).length;
  const inferredConfidenceCount = allTests.filter(
    (t) => t.confidence === "inferred"
  ).length;

  // Ensure every category key exists cleanly
  for (const cat of ALL_TEST_CATEGORIES) {
    byCategory[cat] = byCategory[cat] ?? 0;
  }

  const summary: TestGenerationSummary = {
    totalEndpointsProcessed: sortedEndpoints.length,
    totalTestsGenerated: allTests.length,
    readyForExecutionCount,
    requiresConfigurationCount,
    mutatingMethodTestCount,
    confirmedConfidenceCount,
    inferredConfidenceCount,
    truncated,
    byCategory,
  };

  return {
    generatedAt: new Date().toISOString(),
    tests: allTests,
    diagnostics,
    summary,
  };
}

function collectNumericBoundaryViolation(
  schema: CompactOpenApiSchema
): { bound: string; value: number } | undefined {
  if (schema.type !== "integer" && schema.type !== "number") {
    return undefined;
  }
  const integerOnly = schema.type === "integer";

  if (schema.minimum !== undefined) {
    const candidate = integerOnly ? schema.minimum - 1 : schema.minimum - 1;
    if (Number.isSafeInteger(candidate) || (!integerOnly && Number.isFinite(candidate))) {
      return { bound: `minimum (${schema.minimum})`, value: candidate };
    }
  }
  if (schema.exclusiveMinimum !== undefined) {
    const candidate = schema.exclusiveMinimum;
    if (Number.isFinite(candidate)) {
      return {
        bound: `exclusiveMinimum (${schema.exclusiveMinimum})`,
        value: candidate,
      };
    }
  }
  if (schema.maximum !== undefined) {
    const candidate = integerOnly ? schema.maximum + 1 : schema.maximum + 1;
    if (Number.isSafeInteger(candidate) || (!integerOnly && Number.isFinite(candidate))) {
      return { bound: `maximum (${schema.maximum})`, value: candidate };
    }
  }
  if (schema.exclusiveMaximum !== undefined) {
    const candidate = schema.exclusiveMaximum;
    if (Number.isFinite(candidate)) {
      return {
        bound: `exclusiveMaximum (${schema.exclusiveMaximum})`,
        value: candidate,
      };
    }
  }
  return undefined;
}

function collectStringBoundaryViolation(
  schema: CompactOpenApiSchema,
  maxBoundaryStringLength: number
): { bound?: string; value?: string; skippedReason?: string } {
  if (schema.type !== "string" || schema.enum) {
    return {};
  }
  if (schema.minLength !== undefined && schema.minLength > 0) {
    const targetLen = schema.minLength - 1;
    if (targetLen > maxBoundaryStringLength) {
      return {
        skippedReason: `minLength - 1 (${targetLen}) exceeds safe boundary string cap (${maxBoundaryStringLength}).`,
      };
    }
    return {
      bound: `minLength (${schema.minLength})`,
      value: targetLen === 0 ? "" : "a".repeat(targetLen),
    };
  }
  if (schema.maxLength !== undefined && schema.maxLength >= 0) {
    const targetLen = schema.maxLength + 1;
    if (targetLen > maxBoundaryStringLength) {
      return {
        skippedReason: `maxLength + 1 (${targetLen}) exceeds safe boundary string cap (${maxBoundaryStringLength}).`,
      };
    }
    return {
      bound: `maxLength (${schema.maxLength})`,
      value: "a".repeat(targetLen),
    };
  }
  return {};
}
