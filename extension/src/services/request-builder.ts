import {
  HTTP_METHODS,
  HttpMethod,
  RequestConfiguration,
  RequestExecutionErrorCode,
} from "../types/api";
import { PROTOCOL_LIMITS } from "../types/messages";
import { RESTRICTED_TRANSPORT_HEADERS } from "./auth-resolver";
import {
  validateLoopbackBaseUrl,
  validateLoopbackUrl,
} from "./loopback-policy";

export const DEFAULT_REQUEST_TIMEOUT_MS = 10_000;
export const MIN_REQUEST_TIMEOUT_MS = PROTOCOL_LIMITS.MIN_TIMEOUT_MS; // 100
export const MAX_REQUEST_TIMEOUT_MS = PROTOCOL_LIMITS.MAX_TIMEOUT_MS; // 30_000
export const MAX_REQUEST_BODY_BYTES = PROTOCOL_LIMITS.MAX_BODY_LENGTH; // 1 MiB

const HTTP_METHOD_SET: ReadonlySet<string> = new Set(HTTP_METHODS);
const HEADER_NAME_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/;
const HEADER_VALUE_INVALID_CONTROL_PATTERN = /[\u0000-\u0008\u000a-\u001f\u007f]/;
const CRLF_OR_NUL_PATTERN = /[\r\n\0]/;
const SCHEME_PREFIX_PATTERN = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;

export interface BuiltRequest {
  method: HttpMethod;
  url: URL;
  normalizedUrl: string;
  hostname: "localhost" | "127.0.0.1" | "[::1]";
  port: number;
  sanitizedTemplateUrl: string;
  endpointId?: string;
  enabledQueryParams: Array<{ key: string; value: string }>;
  enabledHeaders: Array<{ key: string; value: string }>;
  headersRecord: Record<string, string>;
  bodyBuffer?: Buffer;
  timeoutMs: number;
  auth: RequestConfiguration["auth"];
  redactedSummaryBase: {
    headersCount: number;
    queryParamsCount: number;
  };
}

export type RequestBuildResult =
  | { ok: true; request: BuiltRequest }
  | {
      ok: false;
      code: Extract<RequestExecutionErrorCode, "INVALID_REQUEST" | "POLICY_VIOLATION">;
      message: string;
    };

function fail(
  code: Extract<RequestExecutionErrorCode, "INVALID_REQUEST" | "POLICY_VIOLATION">,
  message: string
): RequestBuildResult {
  return { ok: false, code, message };
}

function encodeSinglePathSegment(
  paramName: string,
  rawValue: string | undefined
): { ok: true; value: string } | { ok: false; message: string } {
  if (rawValue === undefined || rawValue === "") {
    return {
      ok: false,
      message: `Missing required path parameter "${paramName}".`,
    };
  }
  if (CRLF_OR_NUL_PATTERN.test(rawValue) || rawValue.length > 1024) {
    return {
      ok: false,
      message: `Path parameter "${paramName}" contains invalid characters or exceeds length limit.`,
    };
  }
  if (rawValue === "." || rawValue === ".." || rawValue.includes("/") || rawValue.includes("\\")) {
    return {
      ok: false,
      message: `Path parameter "${paramName}" cannot contain path separators or traversal segments.`,
    };
  }
  return { ok: true, value: encodeURIComponent(rawValue) };
}

function encodeCatchAllSegments(
  paramName: string,
  rawValue: string | undefined,
  optional: boolean
): { ok: true; segments: string[] } | { ok: false; message: string } {
  if (rawValue === undefined || rawValue.trim() === "") {
    if (optional) {
      return { ok: true, segments: [] };
    }
    return {
      ok: false,
      message: `Missing required catch-all path parameter "${paramName}".`,
    };
  }

  if (CRLF_OR_NUL_PATTERN.test(rawValue) || rawValue.length > 2048 || rawValue.includes("\\")) {
    return {
      ok: false,
      message: `Catch-all path parameter "${paramName}" contains disallowed characters.`,
    };
  }

  const trimmed = rawValue.replace(/^\/+|\/+$/g, "");
  if (!trimmed) {
    if (optional) {
      return { ok: true, segments: [] };
    }
    return {
      ok: false,
      message: `Catch-all path parameter "${paramName}" cannot be empty.`,
    };
  }

  const parts = trimmed.split("/");
  const encodedParts: string[] = [];
  for (const part of parts) {
    if (part === "" || part === "." || part === "..") {
      return {
        ok: false,
        message: `Catch-all path parameter "${paramName}" contains empty or traversal segments.`,
      };
    }
    encodedParts.push(encodeURIComponent(part));
  }
  return { ok: true, segments: encodedParts };
}

/**
 * Resolves normal, catch-all (`{...slug}`), optional catch-all (`{...slug?}`), and
 * colon-style (`:id`) route placeholders strictly without inventing missing params.
 */
function resolveStrictTemplatePath(
  templatePath: string,
  pathParams: Record<string, string>
): { ok: true; resolvedPath: string } | { ok: false; message: string } {
  const rawSegments = templatePath.split("/");
  const outputSegments: string[] = [];

  for (let i = 0; i < rawSegments.length; i++) {
    const seg = rawSegments[i];
    if (i === 0 && seg === "") {
      continue;
    }
    if (seg === "") {
      return { ok: false, message: "Endpoint path contains empty consecutive slashes." };
    }
    if (seg === "." || seg === "..") {
      return { ok: false, message: "Endpoint path cannot contain traversal dot segments." };
    }

    // Optional catch-all: `{...slug?}`
    const optCatchAll = /^\{\.\.\.([A-Za-z0-9_.-]+)\?\}$/.exec(seg);
    if (optCatchAll) {
      const paramName = optCatchAll[1];
      const res = encodeCatchAllSegments(paramName, pathParams[paramName], true);
      if (!res.ok) return res;
      outputSegments.push(...res.segments);
      continue;
    }

    // Required catch-all: `{...slug}`
    const catchAll = /^\{\.\.\.([A-Za-z0-9_.-]+)\}$/.exec(seg);
    if (catchAll) {
      const paramName = catchAll[1];
      const res = encodeCatchAllSegments(paramName, pathParams[paramName], false);
      if (!res.ok) return res;
      outputSegments.push(...res.segments);
      continue;
    }

    // Segment may contain one or more `{param}` or `:param` placeholders
    if (seg.includes("{") || seg.includes("}") || seg.startsWith(":")) {
      let replaced = seg;
      const bracePlaceholderRegex = /\{([A-Za-z0-9_.-]+)\}/g;
      let match: RegExpExecArray | null;
      const replacements: Array<{ token: string; value: string }> = [];

      while ((match = bracePlaceholderRegex.exec(seg)) !== null) {
        const paramName = match[1];
        const encoded = encodeSinglePathSegment(paramName, pathParams[paramName]);
        if (!encoded.ok) return encoded;
        replacements.push({ token: match[0], value: encoded.value });
      }

      for (const item of replacements) {
        replaced = replaced.replace(item.token, item.value);
      }

      if (replaced.startsWith(":")) {
        const colonMatch = /^:([A-Za-z0-9_-]+)$/.exec(replaced);
        if (!colonMatch) {
          return {
            ok: false,
            message: `Unresolved or malformed path parameter segment "${seg}".`,
          };
        }
        const encoded = encodeSinglePathSegment(
          colonMatch[1],
          pathParams[colonMatch[1]]
        );
        if (!encoded.ok) return encoded;
        replaced = encoded.value;
      }

      if (replaced.includes("{") || replaced.includes("}")) {
        return {
          ok: false,
          message: `Unresolved path placeholder remains in segment "${seg}".`,
        };
      }

      outputSegments.push(replaced);
      continue;
    }

    outputSegments.push(seg);
  }

  const finalPath = `/${outputSegments.join("/")}`;
  return { ok: true, resolvedPath: finalPath };
}

/**
 * Validates and compiles a `RequestConfiguration` into an execution-ready `BuiltRequest`
 * bounded to approved loopback origins. Never dispatches network calls.
 */
export function buildLoopbackHttpRequest(
  config: RequestConfiguration
): RequestBuildResult {
  if (!HTTP_METHOD_SET.has(config.method)) {
    return fail("INVALID_REQUEST", `Unsupported HTTP method "${String(config.method)}".`);
  }

  const effectiveTimeout =
    config.timeoutMs === undefined ? DEFAULT_REQUEST_TIMEOUT_MS : config.timeoutMs;
  if (
    typeof effectiveTimeout !== "number" ||
    !Number.isInteger(effectiveTimeout) ||
    effectiveTimeout < MIN_REQUEST_TIMEOUT_MS ||
    effectiveTimeout > MAX_REQUEST_TIMEOUT_MS
  ) {
    return fail(
      "INVALID_REQUEST",
      `Request timeout must be an integer between ${MIN_REQUEST_TIMEOUT_MS} and ${MAX_REQUEST_TIMEOUT_MS} ms.`
    );
  }

  const baseCheck = validateLoopbackBaseUrl(config.baseUrl);
  if (!baseCheck.valid || !baseCheck.url || !baseCheck.hostname || !baseCheck.port) {
    return fail(
      "POLICY_VIOLATION",
      baseCheck.error || "Base URL violates loopback-only execution policy."
    );
  }

  if (typeof config.path !== "string") {
    return fail("INVALID_REQUEST", "Endpoint path must be a string.");
  }

  const rawPath = config.path.trim();
  if (!rawPath) {
    return fail("INVALID_REQUEST", "Endpoint path cannot be empty.");
  }
  if (rawPath.length > PROTOCOL_LIMITS.MAX_PATH_LENGTH) {
    return fail(
      "INVALID_REQUEST",
      `Endpoint path exceeds maximum ${PROTOCOL_LIMITS.MAX_PATH_LENGTH} characters.`
    );
  }
  if (/[\u0000-\u001f\u007f\s]/.test(rawPath)) {
    return fail(
      "INVALID_REQUEST",
      "Endpoint path cannot contain whitespace or control characters."
    );
  }
  if (rawPath.includes("\\")) {
    return fail("INVALID_REQUEST", "Endpoint path cannot contain backslashes.");
  }
  if (
    rawPath.startsWith("//") ||
    rawPath.includes("://") ||
    SCHEME_PREFIX_PATTERN.test(rawPath)
  ) {
    return fail(
      "POLICY_VIOLATION",
      "Endpoint path cannot override origin or specify a URL scheme."
    );
  }

  const lowerRaw = rawPath.toLowerCase();
  if (
    lowerRaw.startsWith("/%2f") ||
    lowerRaw.startsWith("%2f%2f") ||
    lowerRaw.includes("%5c") ||
    lowerRaw.includes("%2e%2e")
  ) {
    return fail(
      "POLICY_VIOLATION",
      "Endpoint path contains disallowed encoded traversal or slash sequences."
    );
  }

  const pathWithoutOptCatchAll = rawPath.replace(/\{\.\.\.[A-Za-z0-9_.-]+\?\}/g, "");
  if (pathWithoutOptCatchAll.includes("?") || pathWithoutOptCatchAll.includes("#")) {
    return fail(
      "INVALID_REQUEST",
      "Endpoint path must not embed raw query strings or fragments; use queryParams instead."
    );
  }

  const pathResult = resolveStrictTemplatePath(rawPath, config.pathParams ?? {});
  if (!pathResult.ok) {
    return fail("INVALID_REQUEST", pathResult.message);
  }

  // Validate enabled query parameters
  if (!Array.isArray(config.queryParams)) {
    return fail("INVALID_REQUEST", "queryParams must be an array.");
  }
  if (config.queryParams.length > PROTOCOL_LIMITS.MAX_PARAM_ENTRIES) {
    return fail(
      "INVALID_REQUEST",
      `queryParams exceeds maximum ${PROTOCOL_LIMITS.MAX_PARAM_ENTRIES} entries.`
    );
  }

  const enabledQueryParams: Array<{ key: string; value: string }> = [];
  for (const entry of config.queryParams) {
    if (!entry.enabled) {
      continue;
    }
    const key = entry.key.trim();
    if (!key) {
      return fail("INVALID_REQUEST", "Enabled query parameter key cannot be empty.");
    }
    if (
      key.length > PROTOCOL_LIMITS.MAX_KEY_LENGTH ||
      entry.value.length > PROTOCOL_LIMITS.MAX_VALUE_LENGTH
    ) {
      return fail("INVALID_REQUEST", "Query parameter exceeds key/value length limits.");
    }
    if (CRLF_OR_NUL_PATTERN.test(key) || CRLF_OR_NUL_PATTERN.test(entry.value)) {
      return fail("INVALID_REQUEST", "Query parameters cannot contain control characters.");
    }
    enabledQueryParams.push({ key, value: entry.value });
  }

  // Validate enabled custom headers
  if (!Array.isArray(config.headers)) {
    return fail("INVALID_REQUEST", "headers must be an array.");
  }
  if (config.headers.length > PROTOCOL_LIMITS.MAX_PARAM_ENTRIES) {
    return fail(
      "INVALID_REQUEST",
      `headers exceeds maximum ${PROTOCOL_LIMITS.MAX_PARAM_ENTRIES} entries.`
    );
  }

  const enabledHeaders: Array<{ key: string; value: string }> = [];
  const headersRecord: Record<string, string> = {};
  let authorizationHeaderCount = 0;

  for (const entry of config.headers) {
    if (!entry.enabled) {
      continue;
    }
    const name = entry.key.trim();
    if (!name || !HEADER_NAME_PATTERN.test(name)) {
      return fail(
        "INVALID_REQUEST",
        `Invalid HTTP header name "${entry.key}".`
      );
    }
    if (
      HEADER_VALUE_INVALID_CONTROL_PATTERN.test(entry.value) ||
      CRLF_OR_NUL_PATTERN.test(entry.value)
    ) {
      return fail(
        "INVALID_REQUEST",
        `Header "${name}" contains disallowed control or CRLF characters.`
      );
    }
    if (entry.value.length > PROTOCOL_LIMITS.MAX_VALUE_LENGTH) {
      return fail(
        "INVALID_REQUEST",
        `Header "${name}" value exceeds maximum length.`
      );
    }

    const lower = name.toLowerCase();
    if (RESTRICTED_TRANSPORT_HEADERS.has(lower)) {
      return fail(
        "POLICY_VIOLATION",
        `Restricted transport header "${name}" cannot be set manually.`
      );
    }
    if (lower === "authorization") {
      authorizationHeaderCount += 1;
      if (authorizationHeaderCount > 1) {
        return fail(
          "INVALID_REQUEST",
          "Ambiguous duplicate Authorization headers are not permitted."
        );
      }
    }

    enabledHeaders.push({ key: name, value: entry.value });
    headersRecord[name] = entry.value;
  }

  // Validate body against HTTP method semantics and size limit
  const hasBodyText = typeof config.body === "string" && config.body.length > 0;
  if (config.method === "GET" || config.method === "HEAD") {
    if (config.bodyContentType !== "none" || hasBodyText) {
      return fail(
        "INVALID_REQUEST",
        `${config.method} requests must not carry a request body.`
      );
    }
  }

  let bodyBuffer: Buffer | undefined;
  if (config.bodyContentType !== "none") {
    if (typeof config.body !== "string") {
      return fail("INVALID_REQUEST", "Request body must be a string.");
    }

    const byteLen = Buffer.byteLength(config.body, "utf8");
    if (byteLen > MAX_REQUEST_BODY_BYTES) {
      return fail(
        "INVALID_REQUEST",
        `Request body (${byteLen} bytes) exceeds 1 MiB limit.`
      );
    }

    if (config.bodyContentType === "application/json") {
      if (!config.body.trim()) {
        return fail(
          "INVALID_REQUEST",
          "JSON request body cannot be empty when application/json is selected."
        );
      }
      try {
        JSON.parse(config.body);
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : "Invalid JSON";
        return fail("INVALID_REQUEST", `Malformed JSON request body: ${msg}`);
      }
    }

    bodyBuffer = Buffer.from(config.body, "utf8");
    const hasContentType = Object.keys(headersRecord).some(
      (k) => k.toLowerCase() === "content-type"
    );
    if (!hasContentType) {
      headersRecord["Content-Type"] = config.bodyContentType;
    }
  }

  // Compose final URL and verify origin parity
  const basePathTrimmed = baseCheck.url.pathname.replace(/\/+$/, "");
  const composedPath = `${basePathTrimmed}${pathResult.resolvedPath}`;

  let composedUrl: URL;
  try {
    composedUrl = new URL(composedPath, baseCheck.url.origin);
  } catch {
    return fail("INVALID_REQUEST", "Failed to compose valid request URL.");
  }

  if (composedUrl.origin !== baseCheck.url.origin) {
    return fail(
      "POLICY_VIOLATION",
      "Composed URL escaped the approved loopback origin."
    );
  }

  for (const qp of enabledQueryParams) {
    composedUrl.searchParams.append(qp.key, qp.value);
  }

  const finalCheck = validateLoopbackUrl(composedUrl.toString(), {
    allowQueryAndHash: true,
  });
  if (
    !finalCheck.valid ||
    !finalCheck.url ||
    !finalCheck.hostname ||
    !finalCheck.port
  ) {
    return fail(
      "POLICY_VIOLATION",
      finalCheck.error || "Final composed URL violates loopback security policy."
    );
  }

  // Always prefer template path in sanitizedTarget so path param values never enter prompts/history
  const cleanTemplateSegment = rawPath.startsWith("/") ? rawPath : `/${rawPath}`;
  const sanitizedTemplateUrl = `${baseCheck.url.origin}${basePathTrimmed}${cleanTemplateSegment}`;

  return {
    ok: true,
    request: {
      method: config.method,
      url: finalCheck.url,
      normalizedUrl: finalCheck.url.toString(),
      hostname: finalCheck.hostname,
      port: finalCheck.port,
      sanitizedTemplateUrl,
      endpointId: config.endpointId,
      enabledQueryParams,
      enabledHeaders,
      headersRecord,
      bodyBuffer,
      timeoutMs: effectiveTimeout,
      auth: config.auth,
      redactedSummaryBase: {
        headersCount: enabledHeaders.length,
        queryParamsCount: enabledQueryParams.length,
      },
    },
  };
}
