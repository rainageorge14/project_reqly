import {
  CompactOpenApiSchema,
  HttpMethod,
  HttpResponse,
  OpenApiOperationContract,
  OpenApiResponseContract,
} from "../types/api";
import {
  AssertionDiagnostic,
  AssertionEvaluationReport,
  AssertionEvaluationResult,
  AssertionOutcome,
  ResponseAssertion,
  ResponseContractSelection,
} from "../types/testing";

export const MAX_SCHEMA_EVAL_DEPTH = 16;
export const MAX_SCHEMA_EVAL_NODES = 256;
export const MAX_SCHEMA_EVAL_PROPERTIES = 32;
export const MAX_SCHEMA_EVAL_ARRAY_ITEMS = 50;
export const MAX_SCHEMA_EVAL_DIAGNOSTICS = 32;

export const SUPPORTED_JSON_SCHEMA_SUBSET = {
  supportedKeywords: [
    "type (string, integer, number, boolean, object, array, null)",
    "nullable (OpenAPI 3.0)",
    "required",
    "properties",
    "items",
    "enum",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
  ] as const,
  unsupportedKeywords: [
    "allOf",
    "oneOf",
    "anyOf",
    "not",
    "pattern",
    "multipleOf",
    "uniqueItems",
    "patternProperties",
    "additionalProperties (schema)",
    "$defs / definitions",
    "$ref (external or unexpanded)",
    "if / then / else",
    "dependentRequired / dependentSchemas",
    "discriminator",
    "$circular",
  ] as const,
};

export interface StatusRangeResponseContract {
  rangePrefix: "1XX" | "2XX" | "3XX" | "4XX" | "5XX";
  contentType?: string;
  schema?: CompactOpenApiSchema;
}

export interface EvaluateResponseAssertionsInput {
  method: HttpMethod;
  response: HttpResponse;
  assertions: ResponseAssertion[];
  contract?: OpenApiOperationContract;
  statusRangeContracts?: StatusRangeResponseContract[];
  defaultResponseContract?: {
    contentType?: string;
    schema?: CompactOpenApiSchema;
  };
  openapiVersionHint?: "3.0" | "3.1";
  maxLatencyMs?: number;
}

interface SchemaTraversalState {
  nodesVisited: number;
  limitReached: boolean;
  hasUnsupportedOrPartial: boolean;
  diagnostics: AssertionDiagnostic[];
}

export function normalizeMediaType(raw: string | undefined): string | undefined {
  if (!raw || typeof raw !== "string") return undefined;
  const semiIdx = raw.indexOf(";");
  const base = (semiIdx >= 0 ? raw.slice(0, semiIdx) : raw)
    .trim()
    .toLowerCase();
  return base.length > 0 ? base : undefined;
}

export function isJsonMediaType(mediaType: string | undefined): boolean {
  if (!mediaType) return false;
  return mediaType === "application/json" || mediaType.endsWith("+json");
}

export function mediaTypesCompatible(
  actualRaw: string | undefined,
  expectedRaw: string | undefined
): boolean {
  const actual = normalizeMediaType(actualRaw);
  const expected = normalizeMediaType(expectedRaw);
  if (!actual || !expected) return false;
  if (actual === expected) return true;
  if (expected === "*/*") return true;

  const expectedSlash = expected.indexOf("/");
  const actualSlash = actual.indexOf("/");
  if (expectedSlash > 0 && actualSlash > 0) {
    const expType = expected.slice(0, expectedSlash);
    const expSub = expected.slice(expectedSlash + 1);
    const actType = actual.slice(0, actualSlash);
    if (expSub === "*" && expType === actType) {
      return true;
    }
  }

  // Only allow application/*+json compatibility when contract explicitly expects application/json
  if (expected === "application/json" && actual.endsWith("+json")) {
    return true;
  }

  return false;
}

function findHeaderCaseInsensitive(
  headers: Record<string, string>,
  targetName: string
): { found: boolean; value?: string } {
  const lower = targetName.trim().toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lower) {
      const desc = Object.getOwnPropertyDescriptor(headers, key);
      if (desc && typeof desc.value === "string") {
        return { found: true, value: desc.value };
      }
    }
  }
  return { found: false };
}

function getOwnSafeProperty(obj: Record<string, unknown>, key: string): { exists: boolean; value: unknown } {
  if (!Object.prototype.hasOwnProperty.call(obj, key)) {
    return { exists: false, value: undefined };
  }
  const desc = Object.getOwnPropertyDescriptor(obj, key);
  return { exists: true, value: desc ? desc.value : undefined };
}

/**
 * Selects the applicable response contract using deterministic precedence:
 * 1. Exact numeric HTTP status match
 * 2. Matching status range (e.g. 2XX, 4XX)
 * 3. Documented default response
 * 4. None
 */
export function selectResponseContract(
  response: HttpResponse,
  contract?: OpenApiOperationContract,
  statusRangeContracts?: StatusRangeResponseContract[],
  defaultResponseContract?: { contentType?: string; schema?: CompactOpenApiSchema }
): ResponseContractSelection {
  const actualMedia = normalizeMediaType(
    findHeaderCaseInsensitive(response.headers, "content-type").value ?? response.contentType
  );

  if (!contract) {
    return {
      matchedBy: "none",
      statusCode: response.status,
      mediaType: actualMedia,
      hasExplicitResponseContract: false,
    };
  }

  const exact: OpenApiResponseContract | undefined = contract.responses.find(
    (r) => r.statusCode === response.status
  );
  if (exact) {
    const matchedMedia =
      exact.supportedContentTypes?.find((ct) => mediaTypesCompatible(actualMedia, ct)) ??
      (exact.contentType && mediaTypesCompatible(actualMedia, exact.contentType)
        ? exact.contentType
        : undefined);

    return {
      matchedBy: "exact-status",
      statusCode: response.status,
      mediaType: actualMedia,
      matchedMediaType: matchedMedia,
      schema:
        !exact.contentType || matchedMedia || !actualMedia
          ? exact.schema
          : undefined,
      hasExplicitResponseContract: true,
    };
  }

  if (statusRangeContracts && statusRangeContracts.length > 0) {
    const rangePrefix = `${Math.floor(response.status / 100)}XX` as StatusRangeResponseContract["rangePrefix"];
    const ranged = statusRangeContracts.find((r) => r.rangePrefix === rangePrefix);
    if (ranged) {
      const matchedMedia =
        ranged.contentType && mediaTypesCompatible(actualMedia, ranged.contentType)
          ? ranged.contentType
          : undefined;
      return {
        matchedBy: "status-range",
        statusCode: response.status,
        mediaType: actualMedia,
        matchedMediaType: matchedMedia,
        schema: !ranged.contentType || matchedMedia ? ranged.schema : undefined,
        hasExplicitResponseContract: true,
      };
    }
  }

  if (defaultResponseContract) {
    const matchedMedia =
      defaultResponseContract.contentType &&
      mediaTypesCompatible(actualMedia, defaultResponseContract.contentType)
        ? defaultResponseContract.contentType
        : undefined;
    return {
      matchedBy: "default",
      statusCode: response.status,
      mediaType: actualMedia,
      matchedMediaType: matchedMedia,
      schema:
        !defaultResponseContract.contentType || matchedMedia
          ? defaultResponseContract.schema
          : undefined,
      hasExplicitResponseContract: true,
    };
  }

  return {
    matchedBy: "none",
    statusCode: response.status,
    mediaType: actualMedia,
    hasExplicitResponseContract: false,
  };
}

function pushSchemaDiagnostic(
  state: SchemaTraversalState,
  diag: AssertionDiagnostic
): void {
  if (state.diagnostics.length < MAX_SCHEMA_EVAL_DIAGNOSTICS) {
    state.diagnostics.push(diag);
  }
}

function deepPrimitiveEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  return Number.isNaN(a) && Number.isNaN(b);
}

function validateSchemaNode(
  value: unknown,
  schema: CompactOpenApiSchema,
  jsonPath: string,
  state: SchemaTraversalState,
  openapiVersionHint: "3.0" | "3.1",
  depth: number
): void {
  if (depth >= MAX_SCHEMA_EVAL_DEPTH || state.nodesVisited >= MAX_SCHEMA_EVAL_NODES) {
    state.limitReached = true;
    state.hasUnsupportedOrPartial = true;
    pushSchemaDiagnostic(state, {
      code: "SCHEMA_LIMIT_REACHED",
      severity: "warning",
      jsonPath,
      message: `Schema validation reached traversal limit at ${jsonPath}; compliance is partial.`,
    });
    return;
  }
  state.nodesVisited += 1;

  if (schema.truncated) {
    state.hasUnsupportedOrPartial = true;
    pushSchemaDiagnostic(state, {
      code: "CIRCULAR_OR_TRUNCATED_SCHEMA",
      severity: "warning",
      jsonPath,
      message: `Schema metadata at ${jsonPath} was truncated during discovery; validation is partial.`,
    });
  }

  if (schema.unsupportedKeywords && schema.unsupportedKeywords.length > 0) {
    state.hasUnsupportedOrPartial = true;
    pushSchemaDiagnostic(state, {
      code: "UNSUPPORTED_SCHEMA_KEYWORD",
      severity: "warning",
      jsonPath,
      message: `Schema at ${jsonPath} contains unsupported keywords (${schema.unsupportedKeywords.join(", ")}); full compliance cannot be guaranteed.`,
    });
  }

  if (value === null) {
    const allowsNull =
      schema.type === "null" ||
      (schema.nullable === true && openapiVersionHint !== "3.1") ||
      (schema.nullable === true && !schema.type);
    if (allowsNull) {
      if (schema.enum && !schema.enum.some((entry) => entry === null)) {
        pushSchemaDiagnostic(state, {
          code: "SCHEMA_VIOLATION",
          severity: "error",
          jsonPath,
          message: `Value at ${jsonPath} is null which is not in documented enum.`,
        });
      }
      return;
    }
    if (schema.type !== undefined) {
      pushSchemaDiagnostic(state, {
        code: "SCHEMA_VIOLATION",
        severity: "error",
        jsonPath,
        message: `Value at ${jsonPath} is null but expected ${schema.type}.`,
      });
      return;
    }
  }

  if (schema.enum && schema.enum.length > 0) {
    if (!schema.enum.some((entry) => deepPrimitiveEqual(entry, value))) {
      pushSchemaDiagnostic(state, {
        code: "SCHEMA_VIOLATION",
        severity: "error",
        jsonPath,
        message: `Value at ${jsonPath} does not match any allowed enum member.`,
      });
    }
  }

  if (schema.type === "string") {
    if (typeof value !== "string") {
      pushSchemaDiagnostic(state, {
        code: "SCHEMA_VIOLATION",
        severity: "error",
        jsonPath,
        message: `Property at ${jsonPath} failed type check (expected string).`,
      });
      return;
    }
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      pushSchemaDiagnostic(state, {
        code: "SCHEMA_VIOLATION",
        severity: "error",
        jsonPath,
        message: `String at ${jsonPath} length ${value.length} is shorter than minLength ${schema.minLength}.`,
      });
    }
    if (schema.maxLength !== undefined && value.length > schema.maxLength) {
      pushSchemaDiagnostic(state, {
        code: "SCHEMA_VIOLATION",
        severity: "error",
        jsonPath,
        message: `String at ${jsonPath} length ${value.length} exceeds maxLength ${schema.maxLength}.`,
      });
    }
    return;
  }

  if (schema.type === "integer" || schema.type === "number") {
    if (typeof value !== "number" || !Number.isFinite(value)) {
      pushSchemaDiagnostic(state, {
        code: "SCHEMA_VIOLATION",
        severity: "error",
        jsonPath,
        message: `Property at ${jsonPath} failed type check (expected ${schema.type}).`,
      });
      return;
    }
    if (schema.type === "integer" && !Number.isInteger(value)) {
      pushSchemaDiagnostic(state, {
        code: "SCHEMA_VIOLATION",
        severity: "error",
        jsonPath,
        message: `Number at ${jsonPath} failed integer check.`,
      });
      return;
    }
    if (schema.minimum !== undefined && value < schema.minimum) {
      pushSchemaDiagnostic(state, {
        code: "SCHEMA_VIOLATION",
        severity: "error",
        jsonPath,
        message: `Numeric value at ${jsonPath} is below minimum ${schema.minimum}.`,
      });
    }
    if (schema.exclusiveMinimum !== undefined && value <= schema.exclusiveMinimum) {
      pushSchemaDiagnostic(state, {
        code: "SCHEMA_VIOLATION",
        severity: "error",
        jsonPath,
        message: `Numeric value at ${jsonPath} violates exclusiveMinimum ${schema.exclusiveMinimum}.`,
      });
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      pushSchemaDiagnostic(state, {
        code: "SCHEMA_VIOLATION",
        severity: "error",
        jsonPath,
        message: `Numeric value at ${jsonPath} exceeds maximum ${schema.maximum}.`,
      });
    }
    if (schema.exclusiveMaximum !== undefined && value >= schema.exclusiveMaximum) {
      pushSchemaDiagnostic(state, {
        code: "SCHEMA_VIOLATION",
        severity: "error",
        jsonPath,
        message: `Numeric value at ${jsonPath} violates exclusiveMaximum ${schema.exclusiveMaximum}.`,
      });
    }
    return;
  }

  if (schema.type === "boolean") {
    if (typeof value !== "boolean") {
      pushSchemaDiagnostic(state, {
        code: "SCHEMA_VIOLATION",
        severity: "error",
        jsonPath,
        message: `Property at ${jsonPath} failed type check (expected boolean).`,
      });
    }
    return;
  }

  if (schema.type === "null") {
    if (value !== null) {
      pushSchemaDiagnostic(state, {
        code: "SCHEMA_VIOLATION",
        severity: "error",
        jsonPath,
        message: `Property at ${jsonPath} failed type check (expected null).`,
      });
    }
    return;
  }

  if (schema.type === "array") {
    if (!Array.isArray(value)) {
      pushSchemaDiagnostic(state, {
        code: "SCHEMA_VIOLATION",
        severity: "error",
        jsonPath,
        message: `Property at ${jsonPath} failed type check (expected array).`,
      });
      return;
    }
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      pushSchemaDiagnostic(state, {
        code: "SCHEMA_VIOLATION",
        severity: "error",
        jsonPath,
        message: `Array at ${jsonPath} length ${value.length} is below minItems ${schema.minItems}.`,
      });
    }
    if (schema.maxItems !== undefined && value.length > schema.maxItems) {
      pushSchemaDiagnostic(state, {
        code: "SCHEMA_VIOLATION",
        severity: "error",
        jsonPath,
        message: `Array at ${jsonPath} length ${value.length} exceeds maxItems ${schema.maxItems}.`,
      });
    }
    if (schema.items) {
      const checkCount = Math.min(value.length, MAX_SCHEMA_EVAL_ARRAY_ITEMS);
      if (value.length > MAX_SCHEMA_EVAL_ARRAY_ITEMS) {
        state.limitReached = true;
        state.hasUnsupportedOrPartial = true;
        pushSchemaDiagnostic(state, {
          code: "SCHEMA_LIMIT_REACHED",
          severity: "warning",
          jsonPath,
          message: `Array at ${jsonPath} exceeded ${MAX_SCHEMA_EVAL_ARRAY_ITEMS} inspected elements; remaining items were not checked.`,
        });
      }
      for (let i = 0; i < checkCount; i++) {
        validateSchemaNode(
          value[i],
          schema.items,
          `${jsonPath}[${i}]`,
          state,
          openapiVersionHint,
          depth + 1
        );
      }
    }
    return;
  }

  if (schema.type === "object" || schema.properties || schema.required) {
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
      pushSchemaDiagnostic(state, {
        code: "SCHEMA_VIOLATION",
        severity: "error",
        jsonPath,
        message: `Property at ${jsonPath} failed type check (expected object).`,
      });
      return;
    }

    const obj = value as Record<string, unknown>;
    if (schema.required) {
      for (const reqKey of schema.required) {
        const prop = getOwnSafeProperty(obj, reqKey);
        if (!prop.exists) {
          pushSchemaDiagnostic(state, {
            code: "REQUIRED_FIELD_MISSING",
            severity: "error",
            jsonPath: `${jsonPath}.${reqKey}`,
            message: `Required property "${reqKey}" missing at ${jsonPath}.`,
          });
        }
      }
    }

    if (schema.properties) {
      const schemaPropKeys = Object.keys(schema.properties);
      const limitedKeys = schemaPropKeys.slice(0, MAX_SCHEMA_EVAL_PROPERTIES);
      if (schemaPropKeys.length > MAX_SCHEMA_EVAL_PROPERTIES) {
        state.limitReached = true;
        state.hasUnsupportedOrPartial = true;
        pushSchemaDiagnostic(state, {
          code: "SCHEMA_LIMIT_REACHED",
          severity: "warning",
          jsonPath,
          message: `Object at ${jsonPath} has more than ${MAX_SCHEMA_EVAL_PROPERTIES} schema properties; validation is partial.`,
        });
      }
      for (const propKey of limitedKeys) {
        if (!Object.prototype.hasOwnProperty.call(schema.properties, propKey)) {
          continue;
        }
        const childSchema = Object.getOwnPropertyDescriptor(schema.properties, propKey)
          ?.value as CompactOpenApiSchema | undefined;
        if (!childSchema) continue;
        const prop = getOwnSafeProperty(obj, propKey);
        if (prop.exists) {
          validateSchemaNode(
            prop.value,
            childSchema,
            `${jsonPath}.${propKey}`,
            state,
            openapiVersionHint,
            depth + 1
          );
        }
      }
    }

    if (schema.additionalPropertiesBoolean === false && schema.properties) {
      for (const actualKey of Object.keys(obj)) {
        if (!Object.prototype.hasOwnProperty.call(schema.properties, actualKey)) {
          pushSchemaDiagnostic(state, {
            code: "SCHEMA_VIOLATION",
            severity: "error",
            jsonPath: `${jsonPath}.${actualKey}`,
            message: `Unexpected additional property "${actualKey}" at ${jsonPath}.`,
          });
        }
      }
    }
  }
}

export function validateCompactSchemaSubset(
  value: unknown,
  schema: CompactOpenApiSchema,
  openapiVersionHint: "3.0" | "3.1" = "3.0"
): {
  valid: boolean;
  partial: boolean;
  diagnostics: AssertionDiagnostic[];
} {
  const state: SchemaTraversalState = {
    nodesVisited: 0,
    limitReached: false,
    hasUnsupportedOrPartial: false,
    diagnostics: [],
  };

  validateSchemaNode(value, schema, "$", state, openapiVersionHint, 0);
  const hasErrors = state.diagnostics.some((d) => d.severity === "error");

  return {
    valid: !hasErrors,
    partial: state.hasUnsupportedOrPartial,
    diagnostics: state.diagnostics,
  };
}

function parseJsonBodyForValidation(response: HttpResponse): {
  parsedOk: boolean;
  value?: unknown;
  diagnostic?: AssertionDiagnostic;
} {
  if (response.truncated) {
    return {
      parsedOk: false,
      diagnostic: {
        code: "BODY_TRUNCATED",
        severity: "warning",
        message: "Response body was truncated due to size limits; schema validation cannot complete.",
      },
    };
  }

  const trimmed = response.bodyText.trim();
  if (!trimmed) {
    return {
      parsedOk: false,
      diagnostic: {
        code: "BODY_EMPTY",
        severity: "error",
        message: "Response body is empty.",
      },
    };
  }

  try {
    return {
      parsedOk: true,
      value: JSON.parse(response.bodyText),
    };
  } catch {
    return {
      parsedOk: false,
      diagnostic: {
        code: "JSON_PARSE_FAILED",
        severity: "error",
        message: "Response body could not be parsed as valid JSON.",
      },
    };
  }
}

function outcomeForFailedStrictOrHeuristic(
  assertion: ResponseAssertion
): AssertionOutcome {
  if (assertion.provenance === "heuristic" || !assertion.strict) {
    return "warning";
  }
  return "failed";
}

function evaluateSingleAssertion(
  assertion: ResponseAssertion,
  input: EvaluateResponseAssertionsInput,
  selection: ResponseContractSelection,
  priorStatusFailed: boolean
): AssertionEvaluationResult {
  const { response, method } = input;
  const headerCt = findHeaderCaseInsensitive(response.headers, "content-type");
  const effectiveMediaType = normalizeMediaType(
    headerCt.value ?? (response.contentType || undefined)
  );
  const isNoBodyHttpResponse =
    method === "HEAD" || response.status === 204 || response.status === 304;

  switch (assertion.type) {
    case "status-in": {
      const allowed = assertion.expectedStatuses ?? [];
      const range = assertion.expectedStatusRange;
      const matchesList = allowed.includes(response.status);
      const matchesRange =
        range !== undefined &&
        response.status >= range.min &&
        response.status <= range.max;

      if (matchesList || matchesRange) {
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: "passed",
          message: `HTTP ${response.status} matched expected status constraint.`,
          diagnostics: [],
        };
      }

      const outcome = outcomeForFailedStrictOrHeuristic(assertion);
      return {
        assertionId: assertion.id,
        type: assertion.type,
        provenance: assertion.provenance,
        strict: assertion.strict,
        outcome,
        message:
          outcome === "warning"
            ? `Heuristic status expectation observed HTTP ${response.status} instead of [${allowed.join(", ")}].`
            : `HTTP ${response.status} did not match documented status(es) [${allowed.join(", ")}].`,
        diagnostics: [
          {
            code: outcome === "warning" ? "HEURISTIC_MISMATCH" : "STATUS_MISMATCH",
            severity: outcome === "warning" ? "warning" : "error",
            message: `Received HTTP ${response.status}.`,
          },
        ],
      };
    }

    case "status-non-5xx": {
      if (response.status >= 100 && response.status < 500) {
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: "passed",
          message: `HTTP ${response.status} is non-5xx.`,
          diagnostics: [],
        };
      }
      return {
        assertionId: assertion.id,
        type: assertion.type,
        provenance: assertion.provenance,
        strict: assertion.strict,
        outcome: "warning",
        message: `Endpoint returned server error HTTP ${response.status}.`,
        diagnostics: [
          {
            code: "HEURISTIC_MISMATCH",
            severity: "warning",
            message: `Received HTTP ${response.status} (5xx).`,
          },
        ],
      };
    }

    case "content-type": {
      if (isNoBodyHttpResponse && !headerCt.found) {
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: "not-applicable",
          message: `Content-Type check is not applicable to HTTP ${response.status}/${method} response without a body.`,
          diagnostics: [{ code: "BODY_EMPTY", severity: "info", message: "No response body." }],
        };
      }
      const expected = assertion.expectedContentType;
      if (!effectiveMediaType) {
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: outcomeForFailedStrictOrHeuristic(assertion),
          message: `Response is missing a Content-Type header (expected ${expected ?? "declared type"}).`,
          diagnostics: [
            {
              code: "MISSING_CONTENT_TYPE",
              severity: assertion.strict ? "error" : "warning",
              message: "Missing Content-Type header.",
            },
          ],
        };
      }
      if (mediaTypesCompatible(effectiveMediaType, expected)) {
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: "passed",
          message: `Response Content-Type "${effectiveMediaType}" matched "${expected}".`,
          diagnostics: [],
        };
      }
      const outcome = outcomeForFailedStrictOrHeuristic(assertion);
      return {
        assertionId: assertion.id,
        type: assertion.type,
        provenance: assertion.provenance,
        strict: assertion.strict,
        outcome,
        message: `Response Content-Type "${effectiveMediaType}" did not match expected "${expected ?? ""}".`,
        diagnostics: [
          {
            code: "CONTENT_TYPE_MISMATCH",
            severity: outcome === "warning" ? "warning" : "error",
            message: `Actual Content-Type "${effectiveMediaType}".`,
          },
        ],
      };
    }

    case "header-present": {
      const targetName = assertion.expectedHeaderName;
      if (!targetName) {
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: "unverified",
          message: "Header presence assertion lacked target header name.",
          diagnostics: [],
        };
      }
      const header = findHeaderCaseInsensitive(response.headers, targetName);
      if (header.found && header.value !== undefined && header.value.length > 0) {
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: "passed",
          message: `Response included header "${targetName}".`,
          diagnostics: [],
        };
      }
      return {
        assertionId: assertion.id,
        type: assertion.type,
        provenance: assertion.provenance,
        strict: assertion.strict,
        outcome: outcomeForFailedStrictOrHeuristic(assertion),
        message: `Expected response header "${targetName}" was missing.`,
        diagnostics: [
          {
            code: "HEADER_MISSING",
            severity: assertion.strict ? "error" : "warning",
            message: `Missing header "${targetName}".`,
          },
        ],
      };
    }

    case "header-match": {
      const targetName = assertion.expectedHeaderName;
      if (!targetName || assertion.expectedHeaderValue === undefined) {
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: "unverified",
          message: "Header match assertion was missing expected header configuration.",
          diagnostics: [],
        };
      }
      const header = findHeaderCaseInsensitive(response.headers, targetName);
      if (!header.found) {
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: outcomeForFailedStrictOrHeuristic(assertion),
          message: `Expected response header "${targetName}" was missing.`,
          diagnostics: [
            {
              code: "HEADER_MISSING",
              severity: assertion.strict ? "error" : "warning",
              message: `Missing header "${targetName}".`,
            },
          ],
        };
      }
      if (header.value === assertion.expectedHeaderValue) {
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: "passed",
          message: `Response header "${targetName}" matched configured value.`,
          diagnostics: [],
        };
      }
      return {
        assertionId: assertion.id,
        type: assertion.type,
        provenance: assertion.provenance,
        strict: assertion.strict,
        outcome: outcomeForFailedStrictOrHeuristic(assertion),
        message: `Response header "${targetName}" did not match configured value.`,
        diagnostics: [
          {
            code: "HEADER_VALUE_MISMATCH",
            severity: assertion.strict ? "error" : "warning",
            message: `Header "${targetName}" value mismatch.`,
          },
        ],
      };
    }

    case "latency-max": {
      const maxMs = assertion.maxLatencyMs ?? input.maxLatencyMs;
      if (typeof maxMs !== "number" || maxMs <= 0) {
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: "not-applicable",
          message: "No response latency threshold configured.",
          diagnostics: [],
        };
      }
      if (response.latencyMs <= maxMs) {
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: "passed",
          message: `Latency ${response.latencyMs}ms was within ${maxMs}ms threshold.`,
          diagnostics: [],
        };
      }
      return {
        assertionId: assertion.id,
        type: assertion.type,
        provenance: assertion.provenance,
        strict: assertion.strict,
        outcome: outcomeForFailedStrictOrHeuristic(assertion),
        message: `Latency ${response.latencyMs}ms exceeded configured ${maxMs}ms threshold.`,
        diagnostics: [
          {
            code: "LATENCY_EXCEEDED",
            severity: assertion.strict ? "error" : "warning",
            message: `Latency ${response.latencyMs}ms > ${maxMs}ms.`,
          },
        ],
      };
    }

    case "json-schema":
    case "required-fields": {
      if (isNoBodyHttpResponse) {
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: "not-applicable",
          message: `Body contract validation is not applicable to HTTP ${response.status}/${method}.`,
          diagnostics: [{ code: "BODY_EMPTY", severity: "info", message: "No response body." }],
        };
      }

      if (response.truncated) {
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: "unverified",
          partialValidation: true,
          message: "Response body was truncated; schema validation could not complete.",
          diagnostics: [
            {
              code: "BODY_TRUNCATED",
              severity: "warning",
              message: "Truncated response body.",
            },
          ],
        };
      }

      // Never validate a 201 status against a 200-only schema
      let targetSchema: CompactOpenApiSchema | undefined;
      if (assertion.type === "json-schema") {
        if (assertion.expectedSchemaByStatus) {
          targetSchema = getOwnSafeProperty(
            assertion.expectedSchemaByStatus as Record<string, unknown>,
            String(response.status)
          ).value as CompactOpenApiSchema | undefined;
          if (!targetSchema && selection.matchedBy !== "exact-status") {
            targetSchema = selection.schema;
          }
        } else {
          targetSchema = assertion.expectedSchema ?? selection.schema;
        }
      } else {
        targetSchema = {
          type: "object",
          required: assertion.requiredFields ?? [],
        };
      }

      if (
        assertion.type === "json-schema" &&
        !targetSchema
      ) {
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: priorStatusFailed ? "not-applicable" : "unverified",
          message: `No documented JSON schema exists for HTTP ${response.status}.`,
          diagnostics: [
            {
              code: "NO_CONTRACT_FOR_STATUS",
              severity: "info",
              message: `No schema defined for HTTP ${response.status}.`,
            },
          ],
        };
      }

      // If response explicitly declared a non-JSON media type (e.g. text/plain, text/html), do NOT validate as JSON
      if (effectiveMediaType && !isJsonMediaType(effectiveMediaType)) {
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: "failed",
          message: `Cannot validate non-JSON media type "${effectiveMediaType}" against JSON schema.`,
          diagnostics: [
            {
              code: "NO_CONTRACT_FOR_MEDIA_TYPE",
              severity: "error",
              message: `Non-JSON Content-Type "${effectiveMediaType}".`,
            },
          ],
        };
      }

      const parsedBody = parseJsonBodyForValidation(response);
      if (!parsedBody.parsedOk) {
        const isTruncatedDiag = parsedBody.diagnostic?.code === "BODY_TRUNCATED";
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: isTruncatedDiag ? "unverified" : "failed",
          partialValidation: isTruncatedDiag || undefined,
          message: parsedBody.diagnostic?.message ?? "Response JSON could not be parsed.",
          diagnostics: parsedBody.diagnostic ? [parsedBody.diagnostic] : [],
        };
      }

      const schemaResult = validateCompactSchemaSubset(
        parsedBody.value,
        targetSchema!,
        input.openapiVersionHint ?? "3.0"
      );

      if (!schemaResult.valid) {
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: outcomeForFailedStrictOrHeuristic(assertion),
          partialValidation: schemaResult.partial || assertion.partialValidation || undefined,
          message:
            schemaResult.diagnostics.find((d) => d.severity === "error")?.message ??
            "Response body violated contract schema constraints.",
          diagnostics: schemaResult.diagnostics,
        };
      }

      if (schemaResult.partial || assertion.partialValidation) {
        return {
          assertionId: assertion.id,
          type: assertion.type,
          provenance: assertion.provenance,
          strict: assertion.strict,
          outcome: "unverified",
          partialValidation: true,
          message:
            "Supported schema constraints passed, but unsupported/truncated schema features prevent full compliance verification.",
          diagnostics: schemaResult.diagnostics,
        };
      }

      return {
        assertionId: assertion.id,
        type: assertion.type,
        provenance: assertion.provenance,
        strict: assertion.strict,
        outcome: "passed",
        message:
          assertion.type === "required-fields"
            ? "All required JSON response fields are present."
            : "Response JSON satisfied supported schema contract.",
        diagnostics: [],
      };
    }
  }
}

/**
 * Pure response assertion evaluation engine. Distinguishes strict contract checks
 * (`documented` / `user-configured`) from `heuristic` expectations and refuses to
 * claim full compliance when schema subsets or truncated payloads leave controls unverified.
 */
export function evaluateResponseAssertions(
  input: EvaluateResponseAssertionsInput
): AssertionEvaluationReport {
  const selection = selectResponseContract(
    input.response,
    input.contract,
    input.statusRangeContracts,
    input.defaultResponseContract
  );

  const effectiveAssertions = [...input.assertions];
  if (
    typeof input.maxLatencyMs === "number" &&
    input.maxLatencyMs > 0 &&
    !effectiveAssertions.some((a) => a.type === "latency-max")
  ) {
    effectiveAssertions.push({
      id: "user:latency-max",
      type: "latency-max",
      provenance: "user-configured",
      strict: true,
      maxLatencyMs: input.maxLatencyMs,
      description: `User-configured max latency threshold (${input.maxLatencyMs}ms).`,
    });
  }

  const results: AssertionEvaluationResult[] = [];
  const allDiagnostics: AssertionDiagnostic[] = [];
  let statusFailed = false;

  for (const assertion of effectiveAssertions) {
    const res = evaluateSingleAssertion(assertion, input, selection, statusFailed);
    if (
      (assertion.type === "status-in" || assertion.type === "status-non-5xx") &&
      (res.outcome === "failed" || res.outcome === "warning")
    ) {
      statusFailed = true;
    }
    results.push(res);
    allDiagnostics.push(...res.diagnostics);
  }

  const hasMandatoryFailure = results.some(
    (r) =>
      r.outcome === "failed" &&
      r.strict &&
      (r.provenance === "documented" || r.provenance === "user-configured")
  );
  const hasMandatoryUnverified = results.some(
    (r) =>
      r.outcome === "unverified" &&
      (r.provenance === "documented" || r.provenance === "user-configured")
  );
  const hasWarnings = results.some((r) => r.outcome === "warning");

  return {
    transportSucceeded: true,
    overallValid: !hasMandatoryFailure && !hasMandatoryUnverified && !hasWarnings,
    hasMandatoryFailure,
    hasMandatoryUnverified,
    hasWarnings,
    contractSelection: selection,
    assertions: results,
    diagnostics: allDiagnostics,
  };
}
