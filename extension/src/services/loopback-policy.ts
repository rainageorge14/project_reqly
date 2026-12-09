import { KeyValueEntry } from "../types/api";

export const DEFAULT_LOCAL_BASE_URL = "http://localhost:3000";

export const APPROVED_LOOPBACK_HOSTNAMES: ReadonlySet<string> = new Set([
  "localhost",
  "127.0.0.1",
  "[::1]",
]);

export const APPROVED_LOOPBACK_PEER_IPS: ReadonlySet<string> = new Set([
  "127.0.0.1",
  "::1",
]);

export interface UrlValidationResult {
  valid: boolean;
  url?: URL;
  normalizedUrl?: string;
  hostname?: "localhost" | "127.0.0.1" | "[::1]";
  port?: number;
  error?: string;
}

export interface OpenApiServerResolution {
  baseUrl: string;
  overridden: boolean;
  rejectedServerUrl?: string;
  reason?: string;
}

/**
 * Transport contract that Phase 2C's Node HTTP executor must satisfy before any
 * socket connection is opened. Purely a contract in Phase 2A (no transport code here).
 */
export interface LoopbackTransportContract {
  /** Must be `manual` so 3xx redirects are returned directly and never auto-followed. */
  readonly redirectMode: "manual";
  /** Must remain `true` (never disable TLS verification globally or per-request). */
  readonly rejectUnauthorized: true;
  /** Must pin DNS resolution at socket connect time to `127.0.0.1` or `::1` to prevent DNS rebinding. */
  readonly pinResolutionToLoopbackIps: ReadonlySet<string>;
  /** Must never forward Authorization, Cookie, or API key credentials across origins. */
  readonly forwardCredentialsOnRedirect: false;
  /** Must re-verify vscode.workspace.isTrusted and composeAndValidateLoopbackRequestUrl immediately before dispatch. */
  readonly revalidateTrustAndPolicyAtDispatch: true;
}

export const LOOPBACK_TRANSPORT_REQUIREMENTS: LoopbackTransportContract = {
  redirectMode: "manual",
  rejectUnauthorized: true,
  pinResolutionToLoopbackIps: APPROVED_LOOPBACK_PEER_IPS,
  forwardCredentialsOnRedirect: false,
  revalidateTrustAndPolicyAtDispatch: true,
};

const CONTROL_CHAR_PATTERN = /[\u0000-\u001f\u007f]/;
const CONTROL_OR_WHITESPACE_PATTERN = /[\u0000-\u001f\u007f\s]/;
const SCHEME_PREFIX_PATTERN = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;

/**
 * Extracts raw authority host and optional port directly from a URL string
 * before `new URL()` normalizes octal/hex/integer/shortened IP encodings.
 */
function parseRawAuthority(rawUrl: string): {
  valid: boolean;
  rawHost?: string;
  rawPort?: string;
  error?: string;
} {
  const schemeSepIndex = rawUrl.indexOf("://");
  if (schemeSepIndex === -1) {
    return { valid: false, error: "URL must include http:// or https:// scheme." };
  }

  const afterScheme = rawUrl.slice(schemeSepIndex + 3);
  const authorityEndCandidates = [
    afterScheme.indexOf("/"),
    afterScheme.indexOf("?"),
    afterScheme.indexOf("#"),
  ].filter((idx) => idx !== -1);

  const authorityEnd =
    authorityEndCandidates.length > 0
      ? Math.min(...authorityEndCandidates)
      : afterScheme.length;

  const rawAuthority = afterScheme.slice(0, authorityEnd);
  if (!rawAuthority) {
    return { valid: false, error: "URL authority/hostname is missing." };
  }

  if (rawAuthority.includes("@")) {
    return {
      valid: false,
      error: "Embedded username/password credentials in URLs are not permitted.",
    };
  }

  if (rawAuthority.includes("\\")) {
    return { valid: false, error: "Backslashes are not permitted in URL authority." };
  }

  // IPv6 bracketed authority: [::1] or [::1]:3000
  if (rawAuthority.startsWith("[")) {
    const closeBracketIndex = rawAuthority.indexOf("]");
    if (closeBracketIndex === -1) {
      return { valid: false, error: "Malformed IPv6 host brackets." };
    }
    const rawHost = rawAuthority.slice(0, closeBracketIndex + 1).toLowerCase();
    const remainder = rawAuthority.slice(closeBracketIndex + 1);
    if (remainder === "") {
      return { valid: true, rawHost };
    }
    if (!remainder.startsWith(":")) {
      return { valid: false, error: "Unexpected characters after IPv6 host." };
    }
    const rawPort = remainder.slice(1);
    return { valid: true, rawHost, rawPort };
  }

  const colonIndex = rawAuthority.indexOf(":");
  if (colonIndex === -1) {
    return { valid: true, rawHost: rawAuthority.toLowerCase() };
  }

  // More than one colon outside brackets is invalid
  if (rawAuthority.indexOf(":", colonIndex + 1) !== -1) {
    return { valid: false, error: "Malformed host/port specification." };
  }

  const rawHost = rawAuthority.slice(0, colonIndex).toLowerCase();
  const rawPort = rawAuthority.slice(colonIndex + 1);
  return { valid: true, rawHost, rawPort };
}

function validatePortString(
  rawPort: string | undefined,
  protocol: string
): { valid: true; port: number } | { valid: false; error: string } {
  if (rawPort === undefined) {
    return { valid: true, port: protocol === "https:" ? 443 : 80 };
  }

  if (!/^\d+$/.test(rawPort)) {
    return { valid: false, error: `Invalid port "${rawPort}".` };
  }

  const portNum = Number(rawPort);
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    return {
      valid: false,
      error: `Port ${rawPort} is out of valid range (1-65535).`,
    };
  }

  return { valid: true, port: portNum };
}

/**
 * Validates a full HTTP(S) URL against the strict loopback-only policy.
 * Rejects embedded credentials, alternative IP encodings, LAN/external/metadata hosts,
 * invalid ports, and unsupported schemes.
 */
export function validateLoopbackUrl(
  rawUrl: string,
  options: { allowQueryAndHash?: boolean } = {}
): UrlValidationResult {
  if (typeof rawUrl !== "string") {
    return { valid: false, error: "URL must be a string." };
  }

  if (CONTROL_CHAR_PATTERN.test(rawUrl)) {
    return {
      valid: false,
      error: "URL must not contain control characters.",
    };
  }

  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { valid: false, error: "URL cannot be empty." };
  }

  if (trimmed.length > 2048) {
    return { valid: false, error: "URL exceeds maximum allowed length (2048 chars)." };
  }

  if (CONTROL_OR_WHITESPACE_PATTERN.test(trimmed)) {
    return {
      valid: false,
      error: "URL must not contain whitespace or control characters.",
    };
  }

  const rawAuth = parseRawAuthority(trimmed);
  if (!rawAuth.valid || !rawAuth.rawHost) {
    return { valid: false, error: rawAuth.error || "Invalid URL authority." };
  }

  if (!APPROVED_LOOPBACK_HOSTNAMES.has(rawAuth.rawHost)) {
    return {
      valid: false,
      error: `Destination host "${rawAuth.rawHost}" is not allowed. Only localhost, 127.0.0.1, and [::1] are permitted.`,
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, error: "Malformed URL syntax." };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      valid: false,
      error: `Unsupported protocol "${parsed.protocol}". Only http: and https: are allowed.`,
    };
  }

  if (parsed.username !== "" || parsed.password !== "") {
    return {
      valid: false,
      error: "Embedded URL credentials are not permitted.",
    };
  }

  const parsedHost = parsed.hostname.toLowerCase();
  if (!APPROVED_LOOPBACK_HOSTNAMES.has(parsedHost) || parsedHost !== rawAuth.rawHost) {
    return {
      valid: false,
      error: `Normalized host "${parsedHost}" does not match an approved loopback host.`,
    };
  }

  const portResult = validatePortString(rawAuth.rawPort, parsed.protocol);
  if (!portResult.valid) {
    return { valid: false, error: portResult.error };
  }

  if (!options.allowQueryAndHash && (parsed.search !== "" || parsed.hash !== "")) {
    return {
      valid: false,
      error: "Base URL must not contain query parameters or URL fragments.",
    };
  }

  return {
    valid: true,
    url: parsed,
    normalizedUrl: parsed.toString(),
    hostname: parsedHost as "localhost" | "127.0.0.1" | "[::1]",
    port: portResult.port,
  };
}

/**
 * Validates a configured workspace base URL (defaults to http://localhost:3000).
 */
export function validateLoopbackBaseUrl(rawBaseUrl: string): UrlValidationResult {
  if (typeof rawBaseUrl === "string" && rawBaseUrl.trim().length > 512) {
    return { valid: false, error: "Base URL cannot exceed 512 characters." };
  }
  const result = validateLoopbackUrl(rawBaseUrl, { allowQueryAndHash: false });
  if (!result.valid || !result.url) {
    return result;
  }
  return result;
}

/**
 * Substitutes `{param}` and `:param` path placeholders using URL-encoded values
 * so parameter values cannot alter the path structure or inject query/authority chars.
 */
function substituteEncodedPathParams(
  endpointPath: string,
  pathParams?: Record<string, string> | null
): string {
  const params = pathParams || {};
  let resolved = endpointPath.replace(
    /\{([a-zA-Z0-9_.-]+)\}/g,
    (_match, name: string) => {
      const val = params[name];
      if (val !== undefined && val !== "") {
        return encodeURIComponent(val);
      }
      return name.toLowerCase().includes("id") ? "1" : "sample";
    }
  );

  resolved = resolved.replace(
    /:([a-zA-Z0-9_-]+)/g,
    (_match, name: string) => {
      const val = params[name];
      if (val !== undefined && val !== "") {
        return encodeURIComponent(val);
      }
      return name.toLowerCase().includes("id") ? "1" : "sample";
    }
  );

  return resolved;
}

/**
 * Safely composes a base URL, endpoint path, path params, and query params, then
 * validates the final composed URL against the loopback-only origin policy.
 * Rejects protocol-relative paths, absolute URL overrides, and origin escapes.
 */
export function composeAndValidateLoopbackRequestUrl(input: {
  baseUrl: string;
  endpointPath: string;
  pathParams?: Record<string, string> | null;
  queryParams?: KeyValueEntry[] | null;
}): UrlValidationResult {
  const baseCheck = validateLoopbackBaseUrl(input.baseUrl);
  if (!baseCheck.valid || !baseCheck.url) {
    return { valid: false, error: baseCheck.error || "Invalid base URL." };
  }

  if (typeof input.endpointPath !== "string") {
    return { valid: false, error: "Endpoint path must be a string." };
  }

  if (CONTROL_CHAR_PATTERN.test(input.endpointPath)) {
    return {
      valid: false,
      error: "Endpoint path must not contain control characters.",
    };
  }

  const rawPath = input.endpointPath.trim();
  if (!rawPath) {
    return { valid: false, error: "Endpoint path cannot be empty." };
  }

  if (rawPath.length > 2048) {
    return { valid: false, error: "Endpoint path exceeds maximum length (2048 chars)." };
  }

  if (CONTROL_OR_WHITESPACE_PATTERN.test(rawPath)) {
    return {
      valid: false,
      error: "Endpoint path must not contain whitespace or control characters.",
    };
  }

  if (rawPath.includes("\\")) {
    return {
      valid: false,
      error: "Endpoint path must not contain backslashes.",
    };
  }

  // Block protocol-relative URLs (//evil.com/...) and scheme overrides (https://evil.com, javascript:...)
  if (rawPath.startsWith("//") || rawPath.includes("://") || SCHEME_PREFIX_PATTERN.test(rawPath)) {
    return {
      valid: false,
      error: "Endpoint path must be relative and cannot specify a URL scheme or host.",
    };
  }

  // Block encoded slash/backslash tricks at path start (%2f%2f or %5c)
  const lowerPath = rawPath.toLowerCase();
  if (lowerPath.startsWith("/%2f") || lowerPath.startsWith("%2f%2f") || lowerPath.includes("%5c")) {
    return {
      valid: false,
      error: "Endpoint path contains disallowed encoded path prefixes.",
    };
  }

  const resolvedPath = substituteEncodedPathParams(rawPath, input.pathParams);

  // Join onto normalized base pathname cleanly
  const basePathTrimmed = baseCheck.url.pathname.replace(/\/+$/, "");
  const relativePart = resolvedPath.startsWith("/") ? resolvedPath : `/${resolvedPath}`;

  let composed: URL;
  try {
    composed = new URL(`${basePathTrimmed}${relativePart}`, baseCheck.url.origin);
  } catch {
    return { valid: false, error: "Failed to compose valid request URL." };
  }

  // Ensure path resolution (e.g., .. segments) did not alter origin or inject credentials
  if (composed.origin !== baseCheck.url.origin) {
    return {
      valid: false,
      error: "Composed URL origin escaped the approved loopback base URL.",
    };
  }

  if (input.queryParams && Array.isArray(input.queryParams)) {
    for (const entry of input.queryParams) {
      if (entry.enabled && entry.key.trim() !== "") {
        composed.searchParams.append(entry.key, entry.value);
      }
    }
  }

  return validateLoopbackUrl(composed.toString(), { allowQueryAndHash: true });
}

/**
 * Evaluates OpenAPI `servers` entries without ever automatically overriding the
 * approved local target with an external or unapproved URL.
 */
export function resolveOpenApiServerUrl(
  servers?: Array<{ url?: unknown }> | null
): OpenApiServerResolution {
  if (!servers || servers.length === 0) {
    return { baseUrl: DEFAULT_LOCAL_BASE_URL, overridden: false };
  }

  const firstUrl = servers[0]?.url;
  if (typeof firstUrl !== "string" || !firstUrl.trim()) {
    return { baseUrl: DEFAULT_LOCAL_BASE_URL, overridden: false };
  }

  const trimmed = firstUrl.trim();
  const check = validateLoopbackBaseUrl(trimmed);
  if (!check.valid || !check.normalizedUrl) {
    return {
      baseUrl: DEFAULT_LOCAL_BASE_URL,
      overridden: false,
      rejectedServerUrl: trimmed,
      reason:
        check.error ||
        "OpenAPI server URL is not an approved loopback destination.",
    };
  }

  return {
    baseUrl: check.normalizedUrl.replace(/\/+$/, ""),
    overridden: true,
  };
}
