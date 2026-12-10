import * as path from "node:path";
import {
  MAX_SPEC_SIZE_BYTES,
  NormalizedEndpoint,
  parseAndNormalizeOpenApi,
  parseRawSpec,
} from "../../../lib/openapi";
import {
  DiscoveredEndpoint,
  DiscoveryDiagnostic,
  HttpMethod,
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
