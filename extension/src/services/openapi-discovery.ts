import * as path from "node:path";
import {
  MAX_SPEC_SIZE_BYTES,
  NormalizedEndpoint,
  parseAndNormalizeOpenApi,
  parseRawSpec,
} from "../../../lib/openapi";
import {
  CompactOpenApiSchema,
  DiscoveredEndpoint,
  DiscoveryDiagnostic,
  HttpMethod,
  OpenApiOperationContract,
  OpenApiParameterContract,
  OpenApiRequestBodyContract,
  OpenApiResponseContract,
  OpenApiSchemaPrimitiveType,
  OpenApiSecuritySchemeRef,
  RequestParameter,
} from "../types/api";
import { DiscoveryFileSystem, nodeDiscoveryFileSystem } from "./discovery-fs";
import { buildDeterministicEndpointId } from "./endpoint-id";
import { resolveOpenApiServerUrl } from "./loopback-policy";

export const OPENAPI_MAX_SIZE_BYTES = MAX_SPEC_SIZE_BYTES; // 5 MB
export const OPENAPI_MAX_NESTING_DEPTH = 48;
export const OPENAPI_MAX_ALIASES = 50;
export const OPENAPI_MAX_REF_NODES = 1500;
export const OPENAPI_MAX_NORMALIZED_ENDPOINTS = 500;
export const OPENAPI_CONTRACT_MAX_DEPTH = 16;
export const OPENAPI_CONTRACT_MAX_SCHEMA_NODES = 128;
export const OPENAPI_CONTRACT_MAX_PROPERTIES = 32;
export const OPENAPI_CONTRACT_MAX_ENUM_VALUES = 20;
export const OPENAPI_CONTRACT_MAX_STRING_LENGTH = 256;
export const OPENAPI_CONTRACT_MAX_PARAMS = 40;
export const OPENAPI_CONTRACT_MAX_RESPONSES = 12;
export const OPENAPI_CONTRACT_MAX_MEDIA_TYPES = 8;
export const OPENAPI_CONTRACT_MAX_BYTES = 16 * 1024;

export interface DeclaredOpenApiServer {
  url: string;
  description?: string;
  approvedLoopback: boolean;
}

export interface OpenApiSecuritySchemeSummary {
  name: string;
  type: string;
  scheme?: string;
  in?: string;
  headerOrParamName?: string;
}

export interface OpenApiParseOutput {
  specId: string;
  specTitle: string;
  specVersion: string;
  openapiVersion: string;
  sourceFile: string;
  workspaceFolder: string;
  appRoot: string;
  endpoints: DiscoveredEndpoint[];
  declaredServers: DeclaredOpenApiServer[];
  securitySchemes: OpenApiSecuritySchemeSummary[];
  diagnostics: DiscoveryDiagnostic[];
}

const CANDIDATE_OPENAPI_FILENAMES = new Set([
  "openapi.json",
  "openapi.yaml",
  "openapi.yml",
  "swagger.json",
  "swagger.yaml",
  "swagger.yml",
  "api-spec.json",
  "api-spec.yaml",
  "api-spec.yml",
]);

/**
 * Checks whether a filename matches common OpenAPI / Swagger naming conventions.
 * Content is always validated separately before accepting any endpoints.
 */
export function isCandidateOpenApiFilename(filename: string): boolean {
  const lower = path.basename(filename).toLowerCase();
  if (CANDIDATE_OPENAPI_FILENAMES.has(lower)) {
    return true;
  }
  if (!/\.(json|ya?ml)$/.test(lower)) {
    return false;
  }
  return (
    lower.startsWith("openapi.") ||
    lower.startsWith("openapi-") ||
    lower.endsWith("-openapi.json") ||
    lower.endsWith("-openapi.yaml") ||
    lower.endsWith("-openapi.yml") ||
    lower.startsWith("swagger.") ||
    lower.startsWith("swagger-") ||
    lower.includes("api-spec")
  );
}

/**
 * Protects against YAML alias bombs, extreme nesting depth, and excessive $ref trees
 * before running the deep reference resolver.
 */
function inspectRawComplexity(
  content: string,
  doc: Record<string, unknown>,
  sourceFile: string
): { safe: boolean; diagnostics: DiscoveryDiagnostic[] } {
  const diagnostics: DiscoveryDiagnostic[] = [];

  // Guard against excessive YAML anchors/aliases before deep walking
  const aliasMatches = content.match(/(?:^|[\s[:,])\*[A-Za-z0-9_-]+/gm);
  if (aliasMatches && aliasMatches.length > OPENAPI_MAX_ALIASES) {
    diagnostics.push({
      severity: "error",
      code: "INVALID_SPEC",
      sourceFile,
      message: `OpenAPI YAML exceeds safe alias limit (${aliasMatches.length} > ${OPENAPI_MAX_ALIASES}).`,
    });
    return { safe: false, diagnostics };
  }

  // Iterative depth + $ref count + remote $ref check (no unbounded recursion)
  const seenObjects = new Set<object>();
  const stack: Array<{ node: unknown; depth: number }> = [{ node: doc, depth: 0 }];
  let refCount = 0;
  const remoteRefs = new Set<string>();

  while (stack.length > 0) {
    const current = stack.pop()!;
    if (current.depth > OPENAPI_MAX_NESTING_DEPTH) {
      diagnostics.push({
        severity: "error",
        code: "INVALID_SPEC",
        sourceFile,
        message: `OpenAPI specification exceeds maximum nesting depth (${OPENAPI_MAX_NESTING_DEPTH}).`,
      });
      return { safe: false, diagnostics };
    }

    const val = current.node;
    if (!val || typeof val !== "object") {
      continue;
    }

    if (seenObjects.has(val)) {
      continue;
    }
    seenObjects.add(val);

    if (Array.isArray(val)) {
      for (let i = 0; i < val.length; i++) {
        stack.push({ node: val[i], depth: current.depth + 1 });
      }
      continue;
    }

    const record = val as Record<string, unknown>;
    if (typeof record.$ref === "string") {
      refCount++;
      if (refCount > OPENAPI_MAX_REF_NODES) {
        diagnostics.push({
          severity: "error",
          code: "INVALID_SPEC",
          sourceFile,
          message: `OpenAPI specification exceeds maximum $ref count (${OPENAPI_MAX_REF_NODES}).`,
        });
        return { safe: false, diagnostics };
      }
      if (!record.$ref.startsWith("#/")) {
        remoteRefs.add(record.$ref);
      }
    }

    for (const child of Object.values(record)) {
      if (child && typeof child === "object") {
        stack.push({ node: child, depth: current.depth + 1 });
      }
    }
  }

  for (const remoteRef of remoteRefs) {
    diagnostics.push({
      severity: "warning",
      code: "INVALID_SPEC",
      sourceFile,
      message: `Skipped external or remote $ref "${remoteRef}". Remote schemas are never fetched.`,
    });
  }

  return { safe: true, diagnostics };
}

function extractDeclaredServers(
  doc: Record<string, unknown>
): DeclaredOpenApiServer[] {
  if (!Array.isArray(doc.servers)) {
    return [];
  }

  const servers: DeclaredOpenApiServer[] = [];
  for (const entry of doc.servers) {
    if (!entry || typeof entry !== "object") continue;
    const rec = entry as Record<string, unknown>;
    if (typeof rec.url !== "string" || !rec.url.trim()) continue;
    const url = rec.url.trim();
    const resolution = resolveOpenApiServerUrl([{ url }]);
    servers.push({
      url,
      description:
        typeof rec.description === "string" ? rec.description.trim() : undefined,
      approvedLoopback: resolution.overridden,
    });
  }
  return servers;
}

function extractSecuritySchemes(
  doc: Record<string, unknown>
): Map<string, OpenApiSecuritySchemeSummary> {
  const result = new Map<string, OpenApiSecuritySchemeSummary>();
  const components =
    doc.components && typeof doc.components === "object"
      ? (doc.components as Record<string, unknown>)
      : undefined;
  const schemes =
    components?.securitySchemes && typeof components.securitySchemes === "object"
      ? (components.securitySchemes as Record<string, unknown>)
      : undefined;

  if (!schemes) {
    return result;
  }

  for (const [name, rawScheme] of Object.entries(schemes)) {
    if (!rawScheme || typeof rawScheme !== "object") continue;
    const s = rawScheme as Record<string, unknown>;
    result.set(name, {
      name,
      type: typeof s.type === "string" ? s.type : "unknown",
      scheme: typeof s.scheme === "string" ? s.scheme : undefined,
      in: typeof s.in === "string" ? s.in : undefined,
      headerOrParamName: typeof s.name === "string" ? s.name : undefined,
    });
  }

  return result;
}

function buildSecurityHints(
  security: unknown,
  schemeMap: Map<string, OpenApiSecuritySchemeSummary>
): string[] | undefined {
  if (!Array.isArray(security) || security.length === 0) {
    return undefined;
  }

  const hints = new Set<string>();
  for (const reqItem of security) {
    if (!reqItem || typeof reqItem !== "object") continue;
    for (const schemeName of Object.keys(reqItem as Record<string, unknown>)) {
      const info = schemeMap.get(schemeName);
      if (info) {
        const detail = info.scheme
          ? `${info.type}:${info.scheme}`
          : info.in && info.headerOrParamName
          ? `${info.type}:${info.in}:${info.headerOrParamName}`
          : info.type;
        hints.add(`${schemeName} (${detail})`);
      } else {
        hints.add(schemeName);
      }
    }
  }

  return hints.size > 0 ? Array.from(hints) : undefined;
}

function mapParameters(ep: NormalizedEndpoint): RequestParameter[] {
  const params: RequestParameter[] = [];
  for (const p of ep.parameters) {
    if (p.location === "cookie") continue;
    params.push({
      name: p.name,
      location: p.location,
      required: p.required,
      pathKind: p.location === "path" ? "normal" : undefined,
      schemaType: p.schemaType,
      defaultValue:
        p.example !== undefined ? String(p.example) : undefined,
      description: p.description,
      enabled: p.required,
      value: p.example !== undefined ? String(p.example) : "",
    });
  }
  return params;
}

function mapExpectedStatuses(ep: NormalizedEndpoint): number[] | undefined {
  const codes: number[] = [];
  for (const r of ep.responses) {
    const parsed = Number(r.statusCode);
    if (Number.isInteger(parsed) && parsed >= 100 && parsed <= 599) {
      codes.push(parsed);
    }
  }
  return codes.length > 0 ? codes : undefined;
}

function formatExampleJson(ep: NormalizedEndpoint): string | undefined {
  if (!ep.requestBody) return undefined;
  if (ep.requestBody.example !== undefined) {
    return typeof ep.requestBody.example === "string"
      ? ep.requestBody.example
      : JSON.stringify(ep.requestBody.example, null, 2);
  }
  return undefined;
}

function isSpecNotSupportedCode(code: string): boolean {
  return (
    code === "UNSUPPORTED_VERSION" ||
    code === "MISSING_OPENAPI_VERSION" ||
    code === "MISSING_PATHS" ||
    code === "MISSING_INFO"
  );
}

const SUPPORTED_SCHEMA_TYPES = new Set<OpenApiSchemaPrimitiveType>([
  "string",
  "number",
  "integer",
  "boolean",
  "object",
  "array",
  "null",
]);

const UNSUPPORTED_SCHEMA_KEYWORDS = [
  "allOf",
  "oneOf",
  "anyOf",
  "not",
  "patternProperties",
  "$defs",
  "definitions",
  "$ref",
  "pattern",
  "multipleOf",
  "uniqueItems",
  "discriminator",
  "if",
  "then",
  "else",
  "dependentRequired",
  "dependentSchemas",
] as const;

interface SchemaExtractionState {
  nodeCount: number;
  truncated: boolean;
  warnings: Set<string>;
}

function boundPrimitiveValue(
  value: unknown,
  depth = 0
): unknown {
  if (value === null || value === undefined) return undefined;
  if (typeof value === "string") {
    return value.length > OPENAPI_CONTRACT_MAX_STRING_LENGTH
      ? value.slice(0, OPENAPI_CONTRACT_MAX_STRING_LENGTH)
      : value;
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? value : undefined;
  }
  if (typeof value === "boolean") {
    return value;
  }
  if (depth >= 4) {
    return undefined;
  }
  if (Array.isArray(value)) {
    return value
      .slice(0, OPENAPI_CONTRACT_MAX_ENUM_VALUES)
      .map((item) => boundPrimitiveValue(item, depth + 1))
      .filter((item) => item !== undefined);
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    const entries = Object.entries(value as Record<string, unknown>).slice(
      0,
      OPENAPI_CONTRACT_MAX_PROPERTIES
    );
    for (const [k, v] of entries) {
      const bounded = boundPrimitiveValue(v, depth + 1);
      if (bounded !== undefined) {
        out[k] = bounded;
      }
    }
    return out;
  }
  return undefined;
}

function compactOpenApiSchema(
  rawSchema: unknown,
  state: SchemaExtractionState,
  depth = 0
): CompactOpenApiSchema | undefined {
  if (!rawSchema || typeof rawSchema !== "object" || Array.isArray(rawSchema)) {
    return undefined;
  }

  const record = rawSchema as Record<string, unknown>;
  if (record._circular === true) {
    state.truncated = true;
    state.warnings.add("Circular schema reference encountered and truncated.");
    return {
      type:
        typeof record.type === "string" &&
        SUPPORTED_SCHEMA_TYPES.has(record.type as OpenApiSchemaPrimitiveType)
          ? (record.type as OpenApiSchemaPrimitiveType)
          : undefined,
      unsupportedKeywords: ["$circular"],
      truncated: true,
    };
  }

  if (depth >= OPENAPI_CONTRACT_MAX_DEPTH) {
    state.truncated = true;
    state.warnings.add(
      `Schema nesting exceeded max depth (${OPENAPI_CONTRACT_MAX_DEPTH}) and was truncated.`
    );
    return { truncated: true };
  }

  if (state.nodeCount >= OPENAPI_CONTRACT_MAX_SCHEMA_NODES) {
    state.truncated = true;
    state.warnings.add(
      `Schema node count exceeded limit (${OPENAPI_CONTRACT_MAX_SCHEMA_NODES}) and was truncated.`
    );
    return { truncated: true };
  }
  state.nodeCount++;

  const out: CompactOpenApiSchema = {};
  const unsupported: string[] = [];

  if (
    typeof record.type === "string" &&
    SUPPORTED_SCHEMA_TYPES.has(record.type as OpenApiSchemaPrimitiveType)
  ) {
    out.type = record.type as OpenApiSchemaPrimitiveType;
  }
  if (typeof record.format === "string" && record.format.length <= 64) {
    out.format = record.format;
  }
  if (typeof record.nullable === "boolean") {
    out.nullable = record.nullable;
  }
  if (typeof record.minimum === "number" && Number.isFinite(record.minimum)) {
    out.minimum = record.minimum;
  }
  if (typeof record.maximum === "number" && Number.isFinite(record.maximum)) {
    out.maximum = record.maximum;
  }
  if (
    typeof record.exclusiveMinimum === "number" &&
    Number.isFinite(record.exclusiveMinimum)
  ) {
    out.exclusiveMinimum = record.exclusiveMinimum;
  }
  if (
    typeof record.exclusiveMaximum === "number" &&
    Number.isFinite(record.exclusiveMaximum)
  ) {
    out.exclusiveMaximum = record.exclusiveMaximum;
  }
  if (
    typeof record.minLength === "number" &&
    Number.isInteger(record.minLength) &&
    record.minLength >= 0
  ) {
    out.minLength = record.minLength;
  }
  if (
    typeof record.maxLength === "number" &&
    Number.isInteger(record.maxLength) &&
    record.maxLength >= 0
  ) {
    out.maxLength = record.maxLength;
  }
  if (
    typeof record.minItems === "number" &&
    Number.isInteger(record.minItems) &&
    record.minItems >= 0
  ) {
    out.minItems = record.minItems;
  }
  if (
    typeof record.maxItems === "number" &&
    Number.isInteger(record.maxItems) &&
    record.maxItems >= 0
  ) {
    out.maxItems = record.maxItems;
  }

  if (Array.isArray(record.enum)) {
    const filtered = record.enum
      .filter(
        (v): v is string | number | boolean | null =>
          v === null ||
          typeof v === "string" ||
          typeof v === "number" ||
          typeof v === "boolean"
      )
      .slice(0, OPENAPI_CONTRACT_MAX_ENUM_VALUES)
      .map((v) =>
        typeof v === "string" && v.length > OPENAPI_CONTRACT_MAX_STRING_LENGTH
          ? v.slice(0, OPENAPI_CONTRACT_MAX_STRING_LENGTH)
          : v
      );
    if (filtered.length > 0) {
      out.enum = filtered;
    }
    if (record.enum.length > OPENAPI_CONTRACT_MAX_ENUM_VALUES) {
      state.truncated = true;
      state.warnings.add(
        `Schema enum exceeded ${OPENAPI_CONTRACT_MAX_ENUM_VALUES} items and was truncated.`
      );
    }
  }

  if (Array.isArray(record.required)) {
    const reqFields = record.required
      .filter((item): item is string => typeof item === "string" && item.length > 0)
      .slice(0, OPENAPI_CONTRACT_MAX_PROPERTIES);
    if (reqFields.length > 0) {
      out.required = reqFields;
    }
  }

  if (typeof record.additionalProperties === "boolean") {
    out.additionalPropertiesBoolean = record.additionalProperties;
  } else if (
    record.additionalProperties &&
    typeof record.additionalProperties === "object"
  ) {
    unsupported.push("additionalProperties");
  }

  for (const kw of UNSUPPORTED_SCHEMA_KEYWORDS) {
    if (record[kw] !== undefined) {
      unsupported.push(kw);
    }
  }

  if (record.example !== undefined) {
    out.example = boundPrimitiveValue(record.example);
  }
  if (record.default !== undefined) {
    out.defaultValue = boundPrimitiveValue(record.default);
  }

  if (
    record.properties &&
    typeof record.properties === "object" &&
    !Array.isArray(record.properties)
  ) {
    const entries = Object.entries(record.properties as Record<string, unknown>);
    if (entries.length > OPENAPI_CONTRACT_MAX_PROPERTIES) {
      state.truncated = true;
      state.warnings.add(
        `Object schema exceeded ${OPENAPI_CONTRACT_MAX_PROPERTIES} properties and was truncated.`
      );
    }
    const props: Record<string, CompactOpenApiSchema> = {};
    for (const [propName, propSchema] of entries.slice(
      0,
      OPENAPI_CONTRACT_MAX_PROPERTIES
    )) {
      const compacted = compactOpenApiSchema(propSchema, state, depth + 1);
      if (compacted) {
        props[propName] = compacted;
      }
    }
    if (Object.keys(props).length > 0) {
      out.properties = props;
    }
  }

  if (record.items !== undefined) {
    if (Array.isArray(record.items)) {
      unsupported.push("items(tuple)");
    } else {
      const compactedItems = compactOpenApiSchema(record.items, state, depth + 1);
      if (compactedItems) {
        out.items = compactedItems;
      }
    }
  }

  if (unsupported.length > 0) {
    out.unsupportedKeywords = Array.from(new Set(unsupported));
    state.warnings.add(
      `Schema uses unsupported OpenAPI/JSON Schema keywords: ${out.unsupportedKeywords.join(", ")}.`
    );
  }

  if (state.truncated) {
    out.truncated = true;
  }

  return out;
}

function getRawOperationRecord(
  rawDoc: Record<string, unknown>,
  endpointPath: string,
  method: HttpMethod
): Record<string, unknown> | undefined {
  const paths = rawDoc.paths;
  if (!paths || typeof paths !== "object" || Array.isArray(paths)) {
    return undefined;
  }
  const pathItem = (paths as Record<string, unknown>)[endpointPath];
  if (!pathItem || typeof pathItem !== "object" || Array.isArray(pathItem)) {
    return undefined;
  }
  const op = (pathItem as Record<string, unknown>)[method.toLowerCase()];
  if (!op || typeof op !== "object" || Array.isArray(op)) {
    return undefined;
  }
  return op as Record<string, unknown>;
}

function collectMediaTypeKeys(content: unknown): string[] {
  if (!content || typeof content !== "object" || Array.isArray(content)) {
    return [];
  }
  return Object.keys(content as Record<string, unknown>).slice(
    0,
    OPENAPI_CONTRACT_MAX_MEDIA_TYPES
  );
}

function buildSecurityContract(
  security: NormalizedEndpoint["security"],
  schemeMap: Map<string, OpenApiSecuritySchemeSummary>
): {
  securityAlternatives: OpenApiSecuritySchemeRef[][];
  securityRequired: boolean;
  securityExplicitlyPublic: boolean;
} {
  if (!Array.isArray(security)) {
    return {
      securityAlternatives: [],
      securityRequired: false,
      securityExplicitlyPublic: false,
    };
  }

  if (security.length === 0) {
    return {
      securityAlternatives: [],
      securityRequired: false,
      securityExplicitlyPublic: true,
    };
  }

  let hasEmptyAlternative = false;
  const securityAlternatives: OpenApiSecuritySchemeRef[][] = [];

  for (const reqGroup of security) {
    if (!reqGroup || typeof reqGroup !== "object") continue;
    const keys = Object.keys(reqGroup);
    if (keys.length === 0) {
      hasEmptyAlternative = true;
      continue;
    }

    const refs: OpenApiSecuritySchemeRef[] = [];
    for (const schemeName of keys) {
      const info = schemeMap.get(schemeName);
      const rawScopes = reqGroup[schemeName];
      const scopes = Array.isArray(rawScopes)
        ? rawScopes.filter((s): s is string => typeof s === "string").slice(0, 16)
        : undefined;
      refs.push({
        name: schemeName,
        type: info?.type ?? "unknown",
        in: info?.in,
        scheme: info?.scheme,
        headerOrParamName: info?.headerOrParamName,
        scopes: scopes && scopes.length > 0 ? scopes : undefined,
      });
    }
    if (refs.length > 0) {
      securityAlternatives.push(refs);
    }
  }

  return {
    securityAlternatives,
    securityRequired: !hasEmptyAlternative && securityAlternatives.length > 0,
    securityExplicitlyPublic: hasEmptyAlternative,
  };
}

function buildOpenApiOperationContract(
  ep: NormalizedEndpoint,
  rawDoc: Record<string, unknown>,
  schemeMap: Map<string, OpenApiSecuritySchemeSummary>
): OpenApiOperationContract {
  const warnings = new Set<string>();
  let contractTruncated = false;
  const rawOperation = getRawOperationRecord(rawDoc, ep.path, ep.method as HttpMethod);

  const parameters: OpenApiParameterContract[] = [];
  const rawParams = ep.parameters.slice(0, OPENAPI_CONTRACT_MAX_PARAMS);
  if (ep.parameters.length > OPENAPI_CONTRACT_MAX_PARAMS) {
    contractTruncated = true;
    warnings.add(
      `Endpoint parameters exceeded ${OPENAPI_CONTRACT_MAX_PARAMS} and were truncated.`
    );
  }

  for (const p of rawParams) {
    if (p.location === "cookie") continue;
    const state: SchemaExtractionState = {
      nodeCount: 0,
      truncated: false,
      warnings,
    };
    const schema = compactOpenApiSchema(p.schema, state, 0);
    if (state.truncated) contractTruncated = true;
    parameters.push({
      name: p.name,
      location: p.location,
      required: p.required,
      schema,
      example: boundPrimitiveValue(p.example),
      defaultValue: schema?.defaultValue,
    });
  }

  let requestBody: OpenApiRequestBodyContract | undefined;
  if (ep.requestBody) {
    const state: SchemaExtractionState = {
      nodeCount: 0,
      truncated: false,
      warnings,
    };
    const schema = compactOpenApiSchema(ep.requestBody.schema, state, 0);
    if (state.truncated) contractTruncated = true;
    const rawBody =
      rawOperation?.requestBody &&
      typeof rawOperation.requestBody === "object" &&
      !Array.isArray(rawOperation.requestBody)
        ? (rawOperation.requestBody as Record<string, unknown>)
        : undefined;
    const rawMediaTypes = collectMediaTypeKeys(rawBody?.content);
    const supportedContentTypes =
      rawMediaTypes.length > 0 ? rawMediaTypes : [ep.requestBody.contentType];

    requestBody = {
      required: ep.requestBody.required,
      contentType: ep.requestBody.contentType,
      supportedContentTypes,
      schema,
      example: boundPrimitiveValue(ep.requestBody.example),
    };
  }

  const responses: OpenApiResponseContract[] = [];
  const rawResponsesObj =
    rawOperation?.responses &&
    typeof rawOperation.responses === "object" &&
    !Array.isArray(rawOperation.responses)
      ? (rawOperation.responses as Record<string, unknown>)
      : undefined;

  const slicedResponses = ep.responses.slice(0, OPENAPI_CONTRACT_MAX_RESPONSES);
  if (ep.responses.length > OPENAPI_CONTRACT_MAX_RESPONSES) {
    contractTruncated = true;
    warnings.add(
      `Endpoint responses exceeded ${OPENAPI_CONTRACT_MAX_RESPONSES} and were truncated.`
    );
  }

  for (const r of slicedResponses) {
    const statusCode = Number(r.statusCode);
    if (!Number.isInteger(statusCode) || statusCode < 100 || statusCode > 599) {
      continue;
    }
    const state: SchemaExtractionState = {
      nodeCount: 0,
      truncated: false,
      warnings,
    };
    const schema = compactOpenApiSchema(r.schema, state, 0);
    if (state.truncated) contractTruncated = true;

    const rawRespEntry = rawResponsesObj?.[String(statusCode)];
    const rawRespContent =
      rawRespEntry &&
      typeof rawRespEntry === "object" &&
      !Array.isArray(rawRespEntry)
        ? (rawRespEntry as Record<string, unknown>).content
        : undefined;
    const supportedContentTypes = collectMediaTypeKeys(rawRespContent);

    responses.push({
      statusCode,
      description:
        typeof r.description === "string"
          ? r.description.slice(0, OPENAPI_CONTRACT_MAX_STRING_LENGTH)
          : undefined,
      contentType: r.contentType,
      supportedContentTypes:
        supportedContentTypes.length > 0 ? supportedContentTypes : undefined,
      schema,
      example: boundPrimitiveValue(r.example),
    });
  }

  const securityContract = buildSecurityContract(ep.security, schemeMap);
  const contract: OpenApiOperationContract = {
    operationId: ep.operationId,
    parameters,
    requestBody,
    responses,
    ...securityContract,
    contractTruncated: contractTruncated || undefined,
    contractWarnings: warnings.size > 0 ? Array.from(warnings) : undefined,
  };

  if (Buffer.byteLength(JSON.stringify(contract), "utf8") > OPENAPI_CONTRACT_MAX_BYTES) {
    contractTruncated = true;
    warnings.add(
      `Operation contract metadata exceeded ${OPENAPI_CONTRACT_MAX_BYTES} bytes; deep schemas were stripped.`
    );
    for (const resp of contract.responses) {
      resp.schema = undefined;
      resp.example = undefined;
    }
    if (
      Buffer.byteLength(JSON.stringify(contract), "utf8") >
        OPENAPI_CONTRACT_MAX_BYTES &&
      contract.requestBody
    ) {
      contract.requestBody.schema = undefined;
      contract.requestBody.example = undefined;
    }
    contract.contractTruncated = true;
    contract.contractWarnings = Array.from(warnings);
  }

  return contract;
}

/**
 * Parses and normalizes OpenAPI 3.x JSON or YAML content into Reqly extension models,
 * reusing `lib/openapi/*` without modifying the web application parser.
 */
export function parseOpenApiSpecificationContent(input: {
  content: string;
  sourceFile: string;
  workspaceFolder: string;
  appRoot: string;
  specId?: string;
}): { success: true; output: OpenApiParseOutput } | { success: false; diagnostics: DiscoveryDiagnostic[] } {
  const diagnostics: DiscoveryDiagnostic[] = [];
  const rawResult = parseRawSpec(input.content, input.sourceFile);

  if (!rawResult.success) {
    diagnostics.push({
      severity: "error",
      code:
        rawResult.error.code === "OVERSIZED_CONTENT"
          ? "FILE_TOO_LARGE"
          : "INVALID_SPEC",
      sourceFile: input.sourceFile,
      message: rawResult.error.message,
    });
    return { success: false, diagnostics };
  }

  const complexity = inspectRawComplexity(
    input.content,
    rawResult.doc,
    input.sourceFile
  );
  diagnostics.push(...complexity.diagnostics);
  if (!complexity.safe) {
    return { success: false, diagnostics };
  }

  const normalizedResult = parseAndNormalizeOpenApi(
    input.content,
    input.sourceFile
  );

  if (!normalizedResult.success) {
    diagnostics.push({
      severity: isSpecNotSupportedCode(normalizedResult.error.code)
        ? "warning"
        : "error",
      code: "INVALID_SPEC",
      sourceFile: input.sourceFile,
      message: normalizedResult.error.message,
    });
    return { success: false, diagnostics };
  }

  const parsedSpec = normalizedResult.result;
  const specId = input.specId || `openapi:${input.appRoot}:${input.sourceFile}`;
  const declaredServers = extractDeclaredServers(rawResult.doc);
  const schemeMap = extractSecuritySchemes(rawResult.doc);
  const securitySchemes = Array.from(schemeMap.values());

  if (declaredServers.some((s) => !s.approvedLoopback)) {
    diagnostics.push({
      severity: "info",
      code: "INVALID_SPEC",
      sourceFile: input.sourceFile,
      message:
        "OpenAPI server URLs are informational only and will not override the approved loopback base URL.",
    });
  }

  const rawEndpoints = parsedSpec.endpoints;
  let limitedEndpoints = rawEndpoints;
  if (rawEndpoints.length > OPENAPI_MAX_NORMALIZED_ENDPOINTS) {
    limitedEndpoints = rawEndpoints.slice(0, OPENAPI_MAX_NORMALIZED_ENDPOINTS);
    diagnostics.push({
      severity: "warning",
      code: "SCAN_LIMIT_REACHED",
      sourceFile: input.sourceFile,
      message: `Specification defines ${rawEndpoints.length} operations; truncated to maximum ${OPENAPI_MAX_NORMALIZED_ENDPOINTS} endpoints.`,
    });
  }

  const endpoints: DiscoveredEndpoint[] = limitedEndpoints.map((ep) => {
    const method = ep.method as HttpMethod;
    const exampleJson = formatExampleJson(ep);
    const openapiContract = buildOpenApiOperationContract(
      ep,
      rawResult.doc,
      schemeMap
    );

    return {
      id: buildDeterministicEndpointId({
        workspaceFolder: input.workspaceFolder,
        appRoot: input.appRoot,
        source: "openapi",
        specId,
        method,
        path: ep.path,
      }),
      workspaceFolder: input.workspaceFolder,
      specId,
      method,
      path: ep.path,
      primarySource: "openapi",
      confidence: "confirmed",
      runtimeVerified: false,
      sources: [
        {
          source: "openapi",
          confidence: "confirmed",
          workspaceFolder: input.workspaceFolder,
          specId,
          specTitle: parsedSpec.title,
          sourceFile: input.sourceFile,
        },
      ],
      summary: ep.summary,
      description: ep.description,
      tags: ep.tags,
      parameters: mapParameters(ep),
      requestBodyTemplate: ep.requestBody
        ? {
            required: ep.requestBody.required,
            contentType: ep.requestBody.contentType,
            exampleJson,
          }
        : undefined,
      expectedStatuses: mapExpectedStatuses(ep),
      securityHints: buildSecurityHints(ep.security, schemeMap),
      openapiContract,
    };
  });

  return {
    success: true,
    output: {
      specId,
      specTitle: parsedSpec.title,
      specVersion: parsedSpec.version,
      openapiVersion: parsedSpec.openapiVersion,
      sourceFile: input.sourceFile,
      workspaceFolder: input.workspaceFolder,
      appRoot: input.appRoot,
      endpoints,
      declaredServers,
      securitySchemes,
      diagnostics,
    },
  };
}

/**
 * Reusable OpenAPI file loader for both workspace discovery and explicit manual import.
 * Enforces the 5 MB file size limit before reading full contents.
 */
export async function importOpenApiFromFile(input: {
  filePath: string;
  sourceFile: string;
  workspaceFolder: string;
  appRoot: string;
  specId?: string;
  fs?: DiscoveryFileSystem;
}): Promise<
  { success: true; output: OpenApiParseOutput } | { success: false; diagnostics: DiscoveryDiagnostic[] }
> {
  const fileSystem = input.fs ?? nodeDiscoveryFileSystem;

  try {
    const stat = await fileSystem.lstat(input.filePath);
    if (!stat.isFile) {
      return {
        success: false,
        diagnostics: [
          {
            severity: "error",
            code: "UNREADABLE_FILE",
            sourceFile: input.sourceFile,
            message: `Path "${input.sourceFile}" is not a regular file.`,
          },
        ],
      };
    }

    if (stat.size > OPENAPI_MAX_SIZE_BYTES) {
      const sizeMb = (stat.size / (1024 * 1024)).toFixed(2);
      return {
        success: false,
        diagnostics: [
          {
            severity: "warning",
            code: "FILE_TOO_LARGE",
            sourceFile: input.sourceFile,
            message: `Skipped OpenAPI file (${sizeMb} MB); exceeds 5 MB limit.`,
          },
        ],
      };
    }

    const content = await fileSystem.readTextFileBounded(
      input.filePath,
      OPENAPI_MAX_SIZE_BYTES
    );

    return parseOpenApiSpecificationContent({
      content,
      sourceFile: input.sourceFile,
      workspaceFolder: input.workspaceFolder,
      appRoot: input.appRoot,
      specId: input.specId,
    });
  } catch (err: unknown) {
    const message =
      err instanceof Error ? err.message : "Failed to read OpenAPI file.";
    return {
      success: false,
      diagnostics: [
        {
          severity: "error",
          code: message.startsWith("FILE_TOO_LARGE:")
            ? "FILE_TOO_LARGE"
            : "UNREADABLE_FILE",
          sourceFile: input.sourceFile,
          message,
        },
      ],
    };
  }
}
