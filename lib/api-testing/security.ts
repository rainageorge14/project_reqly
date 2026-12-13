/**
 * Security, SSRF, method-policy, and sanitization utilities for Reqly's
 * outbound HTTP execution engine. Kept pure (browser/edge-safe) so schema
 * validators and server runners share the exact same URL/policy checks.
 */

export const DEFAULT_REQUEST_TIMEOUT_MS = 10_000; // 10 seconds
export const MAX_REQUEST_TIMEOUT_MS = 30_000; // 30 seconds
export const MAX_RESPONSE_SIZE_BYTES = 1024 * 1024; // 1 MB streaming cap
export const MAX_REDIRECT_HOPS = 3;

export const DESTRUCTIVE_HTTP_METHODS = new Set(["DELETE", "PUT", "PATCH"]);
export const STATE_CHANGING_HTTP_METHODS = new Set([
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
]);

// Cloud metadata and internal infrastructure destinations that must always be blocked
const BLOCKED_METADATA_HOSTNAMES = new Set([
  "169.254.169.254", // AWS, GCP, Azure, OpenStack instance metadata
  "169.254.170.2", // AWS ECS task metadata
  "metadata.google.internal", // Google Cloud metadata
  "metadata.google", // Short GCP alias
  "instance-data", // EC2 metadata alias
  "100.100.100.200", // Alibaba Cloud metadata
  "fd00:ec2::254", // AWS IPv6 IMDSv2
  "metadata.azure.internal",
]);

const INTERNAL_HOSTNAME_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".localdomain",
  ".home.arpa",
];

export type IpClassificationCategory =
  | "public"
  | "loopback"
  | "private"
  | "link-local"
  | "cloud-metadata"
  | "cgnat"
  | "reserved"
  | "multicast"
  | "invalid";

export interface IpClassificationResult {
  ip: string;
  family: 4 | 6 | 0;
  blocked: boolean;
  category: IpClassificationCategory;
  reason?: string;
}

export interface OutboundExecutionAuthorization {
  allowDestructiveMethods?: boolean;
  explicitUserConfirmation?: boolean;
  allowStateChangingPosts?: boolean;
}

export interface MethodPolicyDecision {
  allowed: boolean;
  method: string;
  destructive: boolean;
  stateChanging: boolean;
  code?: "DESTRUCTIVE_METHOD_BLOCKED" | "POST_METHOD_BLOCKED" | "INVALID_METHOD";
  reason?: string;
}

/**
 * Parses dotted-quad IPv4 into an unsigned 32-bit integer, or returns null.
 */
export function parseIpv4ToUint32(rawIp: string): number | null {
  const parts = rawIp.split(".");
  if (parts.length !== 4) return null;

  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null;
    value = ((value << 8) | octet) >>> 0;
  }
  return value;
}

function uint32ToIpv4String(num: number): string {
  return [
    (num >>> 24) & 0xff,
    (num >>> 16) & 0xff,
    (num >>> 8) & 0xff,
    num & 0xff,
  ].join(".");
}

/**
 * Classifies an IPv4 address against private, loopback, link-local,
 * cloud metadata, CGNAT, multicast, and reserved CIDR ranges.
 */
export function classifyIpv4Address(rawIp: string): IpClassificationResult {
  const num = parseIpv4ToUint32(rawIp);
  if (num === null) {
    return {
      ip: rawIp,
      family: 0,
      blocked: true,
      category: "invalid",
      reason: `Invalid IPv4 address "${rawIp}".`,
    };
  }

  const a = (num >>> 24) & 0xff;
  const b = (num >>> 16) & 0xff;
  const c = (num >>> 8) & 0xff;

  // Explicit cloud metadata endpoints
  if (
    rawIp === "169.254.169.254" ||
    rawIp === "169.254.170.2" ||
    rawIp === "100.100.100.200"
  ) {
    return {
      ip: rawIp,
      family: 4,
      blocked: true,
      category: "cloud-metadata",
      reason: `Access to cloud metadata destination "${rawIp}" is forbidden.`,
    };
  }

  // Loopback 127.0.0.0/8
  if (a === 127) {
    return {
      ip: rawIp,
      family: 4,
      blocked: true,
      category: "loopback",
      reason: `Access to loopback address "${rawIp}" is forbidden.`,
    };
  }

  // Link-local 169.254.0.0/16
  if (a === 169 && b === 254) {
    return {
      ip: rawIp,
      family: 4,
      blocked: true,
      category: "link-local",
      reason: `Access to link-local address (${rawIp}) is forbidden.`,
    };
  }

  // RFC 1918 Private networks: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
  if (
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168)
  ) {
    return {
      ip: rawIp,
      family: 4,
      blocked: true,
      category: "private",
      reason: `Access to private network address "${rawIp}" is forbidden.`,
    };
  }

  // Shared CGNAT 100.64.0.0/10
  if (a === 100 && b >= 64 && b <= 127) {
    return {
      ip: rawIp,
      family: 4,
      blocked: true,
      category: "cgnat",
      reason: `Access to carrier-grade NAT address "${rawIp}" is forbidden.`,
    };
  }

  // Unspecified "this" network 0.0.0.0/8
  if (a === 0) {
    return {
      ip: rawIp,
      family: 4,
      blocked: true,
      category: "reserved",
      reason: `Access to unspecified/reserved IPv4 address "${rawIp}" is forbidden.`,
    };
  }

  // IETF protocol / TEST-NET / 6to4 / benchmarking / multicast / reserved
  const isSpecialReserved =
    (a === 192 && b === 0 && c === 0) || // 192.0.0.0/24
    (a === 192 && b === 0 && c === 2) || // 192.0.2.0/24 TEST-NET-1
    (a === 192 && b === 88 && c === 99) || // 192.88.99.0/24 6to4 anycast
    (a === 198 && (b === 18 || b === 19)) || // 198.18.0.0/15 benchmark
    (a === 198 && b === 51 && c === 100) || // 198.51.100.0/24 TEST-NET-2
    (a === 203 && b === 0 && c === 113); // 203.0.113.0/24 TEST-NET-3

  if (isSpecialReserved || a >= 240) {
    return {
      ip: rawIp,
      family: 4,
      blocked: true,
      category: "reserved",
      reason: `Access to reserved IPv4 address "${rawIp}" is forbidden.`,
    };
  }

  if (a >= 224 && a <= 239) {
    return {
      ip: rawIp,
      family: 4,
      blocked: true,
      category: "multicast",
      reason: `Access to multicast address "${rawIp}" is forbidden.`,
    };
  }

  return { ip: rawIp, family: 4, blocked: false, category: "public" };
}

/**
 * Expands an IPv6 string (handling `[brackets]`, `%zone`, `::`, and embedded dotted IPv4)
 * into 8 16-bit hextets, or returns null if invalid.
 */
export function parseIpv6Hextets(rawInput: string): number[] | null {
  let raw = rawInput.trim();
  if (raw.startsWith("[") && raw.endsWith("]")) {
    raw = raw.slice(1, -1);
  }
  const zoneIdx = raw.indexOf("%");
  if (zoneIdx !== -1) {
    raw = raw.slice(0, zoneIdx);
  }
  if (!raw || raw.includes(":::")) return null;

  // Handle embedded dotted-quad IPv4 suffix (e.g., ::ffff:127.0.0.1)
  const lastColon = raw.lastIndexOf(":");
  if (lastColon !== -1 && raw.slice(lastColon + 1).includes(".")) {
    const v4Part = raw.slice(lastColon + 1);
    const v4Num = parseIpv4ToUint32(v4Part);
    if (v4Num === null) return null;
    const hi = ((v4Num >>> 16) & 0xffff).toString(16);
    const lo = (v4Num & 0xffff).toString(16);
    raw = `${raw.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const doubleColonParts = raw.split("::");
  if (doubleColonParts.length > 2) return null;

  const left = doubleColonParts[0] ? doubleColonParts[0].split(":") : [];
  const right =
    doubleColonParts.length === 2 && doubleColonParts[1]
      ? doubleColonParts[1].split(":")
      : [];

  const totalExplicit = left.length + right.length;
  if (doubleColonParts.length === 1 && totalExplicit !== 8) return null;
  if (doubleColonParts.length === 2 && totalExplicit >= 8) return null;

  const missing = 8 - totalExplicit;
  const fullParts =
    doubleColonParts.length === 2
      ? [...left, ...Array<string>(missing).fill("0"), ...right]
      : left;

  if (fullParts.length !== 8) return null;

  const hextets: number[] = [];
  for (const h of fullParts) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(h)) return null;
    hextets.push(parseInt(h, 16));
  }
  return hextets;
}

/**
 * Classifies an IPv6 address including mapped IPv4 (`::ffff:0:0/96`),
 * link-local (`fe80::/10`), unique local (`fc00::/7`), loopback (`::1`),
 * unspecified (`::`), NAT64, Teredo, 6to4, and multicast ranges.
 */
export function classifyIpv6Address(rawIp: string): IpClassificationResult {
  const h = parseIpv6Hextets(rawIp);
  if (!h) {
    return {
      ip: rawIp,
      family: 0,
      blocked: true,
      category: "invalid",
      reason: `Invalid IPv6 address "${rawIp}".`,
    };
  }

  const isAllZeroPrefix64 = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0;
  const isAllZeroPrefix96 = isAllZeroPrefix64 && h[4] === 0 && h[5] === 0;

  // Unspecified ::/128
  if (isAllZeroPrefix96 && h[6] === 0 && h[7] === 0) {
    return {
      ip: rawIp,
      family: 6,
      blocked: true,
      category: "reserved",
      reason: `Access to unspecified IPv6 address (${rawIp}) is forbidden.`,
    };
  }

  // Loopback ::1/128
  if (isAllZeroPrefix96 && h[6] === 0 && h[7] === 1) {
    return {
      ip: rawIp,
      family: 6,
      blocked: true,
      category: "loopback",
      reason: `Access to loopback IPv6 address (${rawIp}) is forbidden.`,
    };
  }

  // IPv4-mapped IPv6 ::ffff:0:0/96 (also check IPv4-compatible ::/96 and ::ffff:0:0:0/96)
  const isV4Mapped = isAllZeroPrefix64 && h[4] === 0 && h[5] === 0xffff;
  const isV4Translated = isAllZeroPrefix64 && h[4] === 0xffff && h[5] === 0;
  const isV4Compatible = isAllZeroPrefix96 && !(h[6] === 0 && h[7] <= 1);
  if (isV4Mapped || isV4Translated || isV4Compatible) {
    const v4Num = (((h[6] & 0xffff) << 16) | (h[7] & 0xffff)) >>> 0;
    const embeddedV4 = uint32ToIpv4String(v4Num);
    const v4Check = classifyIpv4Address(embeddedV4);
    if (v4Check.blocked) {
      return {
        ip: rawIp,
        family: 6,
        blocked: true,
        category: v4Check.category,
        reason: `Mapped IPv4 inside IPv6 (${rawIp} -> ${embeddedV4}) blocked: ${v4Check.reason}`,
      };
    }
    return { ip: rawIp, family: 6, blocked: false, category: "public" };
  }

  // NAT64 64:ff9b::/96 -> inspect embedded IPv4
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
    const v4Num = (((h[6] & 0xffff) << 16) | (h[7] & 0xffff)) >>> 0;
    const embeddedV4 = uint32ToIpv4String(v4Num);
    const v4Check = classifyIpv4Address(embeddedV4);
    if (v4Check.blocked) {
      return {
        ip: rawIp,
        family: 6,
        blocked: true,
        category: v4Check.category,
        reason: `NAT64 mapped address (${rawIp} -> ${embeddedV4}) is forbidden.`,
      };
    }
  }

  // AWS IPv6 IMDS fd00:ec2::254
  if (
    h[0] === 0xfd00 &&
    h[1] === 0x0ec2 &&
    h[2] === 0 &&
    h[3] === 0 &&
    h[4] === 0 &&
    h[5] === 0 &&
    h[6] === 0 &&
    h[7] === 0x0254
  ) {
    return {
      ip: rawIp,
      family: 6,
      blocked: true,
      category: "cloud-metadata",
      reason: `Access to cloud metadata destination "${rawIp}" is forbidden.`,
    };
  }

  // Link-local fe80::/10
  if ((h[0] & 0xffc0) === 0xfe80) {
    return {
      ip: rawIp,
      family: 6,
      blocked: true,
      category: "link-local",
      reason: `Access to link-local address (${rawIp}) is forbidden.`,
    };
  }

  // Unique Local Addresses fc00::/7 (RFC 4193)
  if ((h[0] & 0xfe00) === 0xfc00) {
    return {
      ip: rawIp,
      family: 6,
      blocked: true,
      category: "private",
      reason: `Access to private IPv6 ULA address (${rawIp}) is forbidden.`,
    };
  }

  // Multicast ff00::/8
  if ((h[0] & 0xff00) === 0xff00) {
    return {
      ip: rawIp,
      family: 6,
      blocked: true,
      category: "multicast",
      reason: `Access to multicast IPv6 address (${rawIp}) is forbidden.`,
    };
  }

  // Discard (100::/64), Teredo (2001::/32), Documentation (2001:db8::/32), 6to4 (2002::/16), 64:ff9b:1::/48
  if (
    (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) ||
    (h[0] === 0x2001 && h[1] === 0x0000) ||
    (h[0] === 0x2001 && h[1] === 0x0db8) ||
    h[0] === 0x2002 ||
    (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0x0001)
  ) {
    return {
      ip: rawIp,
      family: 6,
      blocked: true,
      category: "reserved",
      reason: `Access to reserved/tunneling IPv6 address (${rawIp}) is forbidden.`,
    };
  }

  return { ip: rawIp, family: 6, blocked: false, category: "public" };
}

/**
 * Classifies either an IPv4 or IPv6 literal address.
 */
export function classifyIpAddress(rawIp: string): IpClassificationResult {
  const trimmed = rawIp.trim();
  if (parseIpv4ToUint32(trimmed) !== null) {
    return classifyIpv4Address(trimmed);
  }
  if (trimmed.includes(":")) {
    return classifyIpv6Address(trimmed);
  }
  return {
    ip: trimmed,
    family: 0,
    blocked: true,
    category: "invalid",
    reason: `Invalid IP address "${rawIp}".`,
  };
}

/**
 * Validates that a target URL is safe for server-side outbound HTTP execution.
 * Enforces http/https protocols, rejects credentials, blocks cloud metadata,
 * loopback, link-local, private, reserved, and IPv4-mapped IPv6 addresses.
 */
export function validateTargetUrl(rawUrl: string): {
  valid: boolean;
  error?: string;
  url?: URL;
} {
  if (!rawUrl || typeof rawUrl !== "string" || !rawUrl.trim()) {
    return { valid: false, error: "Target URL is empty." };
  }

  const trimmed = rawUrl.trim();
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) {
    return { valid: false, error: "Target URL contains unsafe control characters." };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, error: `Invalid URL format: "${rawUrl}"` };
  }

  // 1. Protocol validation: Only http: and https: are permitted
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      valid: false,
      error: `Forbidden protocol "${parsed.protocol}". Only HTTP and HTTPS are supported.`,
    };
  }

  // 2. Reject embedded URL username/password credentials
  if (parsed.username || parsed.password) {
    return {
      valid: false,
      error: "Embedded URL credentials (username or password) are forbidden.",
    };
  }

  const hostnameLower = parsed.hostname.replace(/\.+$/, "").toLowerCase();
  if (!hostnameLower) {
    return { valid: false, error: "Target URL is missing a hostname." };
  }

  // 3. Explicit cloud metadata & sensitive internal hostnames blocklist
  if (
    BLOCKED_METADATA_HOSTNAMES.has(hostnameLower) ||
    BLOCKED_METADATA_HOSTNAMES.has(parsed.hostname.toLowerCase())
  ) {
    return {
      valid: false,
      error: `Access to cloud metadata destination "${parsed.hostname}" is forbidden.`,
    };
  }

  // 4. Explicit loopback/internal domain suffixes
  if (
    hostnameLower === "localhost" ||
    INTERNAL_HOSTNAME_SUFFIXES.some((suffix) => hostnameLower.endsWith(suffix))
  ) {
    return {
      valid: false,
      error: `Access to loopback or internal hostname "${parsed.hostname}" is forbidden.`,
    };
  }

  // 5. Numeric IPv4/IPv6 literal validation (including IPv4-mapped IPv6)
  const isIpv4 = parseIpv4ToUint32(hostnameLower) !== null;
  const isBracketedOrV6 = parsed.hostname.startsWith("[") || hostnameLower.includes(":");
  if (isIpv4 || isBracketedOrV6) {
    const ipCheck = classifyIpAddress(hostnameLower);
    if (ipCheck.blocked) {
      return {
        valid: false,
        error: ipCheck.reason || `Access to non-public address "${parsed.hostname}" is forbidden.`,
      };
    }
    return { valid: true, url: parsed };
  }

  // 6. Block unqualified single-label internal DNS hostnames (e.g. redis, db, kubernetes)
  if (!hostnameLower.includes(".")) {
    return {
      valid: false,
      error: `Access to unqualified internal hostname "${parsed.hostname}" is forbidden.`,
    };
  }

  return { valid: true, url: parsed };
}

/**
 * Validates HTTP method execution against Reqly's server-side destructive-method policy.
 * - DELETE, PUT, PATCH are blocked by default unless explicitly authorized by the user.
 * - POST is state-changing and allowed only when not running read-only / non-destructive checks.
 */
export function evaluateHttpMethodPolicy(
  rawMethod: string,
  authorization?: OutboundExecutionAuthorization
): MethodPolicyDecision {
  const method = (rawMethod || "").toUpperCase().trim();
  if (!method) {
    return {
      allowed: false,
      method: "",
      destructive: false,
      stateChanging: false,
      code: "INVALID_METHOD",
      reason: "HTTP method is missing or empty.",
    };
  }

  const destructive = DESTRUCTIVE_HTTP_METHODS.has(method);
  const stateChanging = STATE_CHANGING_HTTP_METHODS.has(method);

  if (destructive) {
    const isAuthorized =
      authorization?.allowDestructiveMethods === true &&
      authorization?.explicitUserConfirmation === true;
    if (!isAuthorized) {
      return {
        allowed: false,
        method,
        destructive: true,
        stateChanging: true,
        code: "DESTRUCTIVE_METHOD_BLOCKED",
        reason: `Destructive HTTP method ${method} is blocked by default and requires explicit user authorization.`,
      };
    }
  }

  if (method === "POST" && authorization?.allowStateChangingPosts === false) {
    return {
      allowed: false,
      method,
      destructive: false,
      stateChanging: true,
      code: "POST_METHOD_BLOCKED",
      reason: "State-changing POST request is blocked during non-destructive execution.",
    };
  }

  return { allowed: true, method, destructive, stateChanging };
}

/**
 * Validates a redirect Location header URL relative to the current request URL,
 * preventing protocol downgrades, unsafe URL credentials, or SSRF redirects.
 */
export function validateRedirectUrlSyntax(
  currentUrl: string,
  locationHeader: string
): { valid: true; url: URL } | { valid: false; error: string } {
  if (!locationHeader || typeof locationHeader !== "string" || !locationHeader.trim()) {
    return { valid: false, error: "Redirect Location header is empty." };
  }

  let baseParsed: URL;
  try {
    baseParsed = new URL(currentUrl);
  } catch {
    return { valid: false, error: "Invalid base URL for redirect resolution." };
  }

  let resolved: URL;
  try {
    resolved = new URL(locationHeader.trim(), baseParsed);
  } catch {
    return { valid: false, error: "Malformed redirect Location URL." };
  }

  // Disallow HTTPS -> HTTP protocol downgrade on redirect
  if (baseParsed.protocol === "https:" && resolved.protocol !== "https:") {
    return {
      valid: false,
      error: `Redirect downgraded protocol from https: to ${resolved.protocol}.`,
    };
  }

  const ssrfCheck = validateTargetUrl(resolved.toString());
  if (!ssrfCheck.valid || !ssrfCheck.url) {
    return {
      valid: false,
      error: ssrfCheck.error || "Redirect target failed SSRF verification.",
    };
  }

  return { valid: true, url: ssrfCheck.url };
}

/**
 * Sensitive header keys that must be redacted for safe display and audit logs.
 */
export const SENSITIVE_HEADER_KEYS = new Set([
  "authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "api-key",
  "apikey",
  "proxy-authorization",
  "x-auth-token",
  "access-token",
  "x-access-token",
  "x-secret-key",
  "secret",
]);

export const SENSITIVE_QUERY_PARAM_PATTERN =
  /(api[-_]?key|token|access[-_]?token|auth|secret|password|passwd|session)/i;

export function isSensitiveHeaderName(headerName: string): boolean {
  const lower = headerName.trim().toLowerCase();
  if (SENSITIVE_HEADER_KEYS.has(lower)) return true;
  return (
    lower.includes("token") ||
    lower.includes("secret") ||
    lower.includes("password") ||
    lower.includes("api-key") ||
    lower.includes("apikey") ||
    lower.includes("credential") ||
    lower.includes("bearer") ||
    lower === "auth" ||
    lower.startsWith("x-auth")
  );
}

export function isSensitiveQueryParamName(paramName: string): boolean {
  return SENSITIVE_QUERY_PARAM_PATTERN.test(paramName.trim());
}

/**
 * Extracts raw sensitive credential values from a URL (userinfo or sensitive query params)
 * so downstream sanitizers can scrub them if an error echoes the URL or substrings.
 */
export function extractSecretsFromUrl(rawUrl: string): string[] {
  const secrets: string[] = [];
  try {
    const parsed = new URL(rawUrl);
    if (parsed.password) secrets.push(decodeURIComponent(parsed.password));
    if (parsed.username && parsed.password) secrets.push(decodeURIComponent(parsed.username));
    for (const [key, value] of parsed.searchParams.entries()) {
      if (isSensitiveQueryParamName(key) && value) {
        secrets.push(value);
      }
    }
  } catch {
    // Ignore malformed URLs
  }
  return secrets;
}

/**
 * Redacts sensitive authentication tokens and headers before logging or storing in the database.
 */
export function sanitizeHeaders(
  headers: Record<string, unknown> | undefined | null
): Record<string, string> {
  if (!headers || typeof headers !== "object") {
    return {};
  }

  const sanitized: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (isSensitiveHeaderName(key)) {
      sanitized[key] = "[REDACTED]";
    } else if (typeof value === "string") {
      sanitized[key] = value;
    }
  }

  return sanitized;
}

/**
 * Redacts credentials and sensitive query parameters from a URL string before storage/display.
 */
export function sanitizeUrlForDisplay(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    parsed.username = "";
    parsed.password = "";
    for (const key of Array.from(parsed.searchParams.keys())) {
      if (SENSITIVE_QUERY_PARAM_PATTERN.test(key)) {
        parsed.searchParams.set(key, "[REDACTED]");
      }
    }
    return parsed.toString();
  } catch {
    return "[INVALID_URL]";
  }
}

/**
 * Sanitizes a relative endpoint path or URL for safe display/export/AI prompts,
 * masking any sensitive query parameter values without corrupting relative routes.
 */
export function sanitizeEndpointForDisplay(endpoint: string): string {
  if (!endpoint || typeof endpoint !== "string") return "";
  const trimmed = endpoint.trim();
  if (/^[a-zA-Z][a-zA-Z\d+.-]*:\/\//.test(trimmed)) {
    return sanitizeUrlForDisplay(trimmed);
  }
  if (!trimmed.includes("?")) return trimmed;
  try {
    const placeholderOrigin = "https://reqly-placeholder.invalid";
    const parsed = new URL(trimmed.startsWith("/") ? trimmed : `/${trimmed}`, placeholderOrigin);
    for (const key of Array.from(parsed.searchParams.keys())) {
      if (isSensitiveQueryParamName(key)) {
        parsed.searchParams.set(key, "[REDACTED]");
      }
    }
    const rebuilt = `${parsed.pathname}${parsed.search}${parsed.hash}`;
    return trimmed.startsWith("/") ? rebuilt : rebuilt.replace(/^\//, "");
  } catch {
    return trimmed.replace(
      /([?&](?:api[-_]?key|token|access[-_]?token|auth|secret|password|passwd|session)=)([^&\s]+)/gi,
      "$1[REDACTED]"
    );
  }
}

/**
 * Formats a clean, safe diagnostic error message without leaking sensitive internal details
 * or any active target credentials.
 */
export function sanitizeErrorMessage(
  error: unknown,
  secretsToScrub: string[] = []
): string {
  let msg = "Unknown execution error";

  if (error) {
    if (error instanceof Error) {
      if (error.name === "AbortError" || error.message.includes("timed out") || error.message.includes("timeout")) {
        msg = "Request timed out after execution deadline.";
      } else if (error.message.includes("ECONNREFUSED")) {
        msg = "Connection refused: The target server is unreachable or offline.";
      } else if (error.message.includes("ENOTFOUND")) {
        msg = "DNS lookup failed: Could not resolve target host.";
      } else if (error.message.includes("fetch failed")) {
        msg =
          error.cause instanceof Error
            ? `Network connection failed: ${error.cause.message}`
            : "Network connection failed. Check target server availability.";
      } else {
        msg = error.message;
      }
    } else {
      msg = String(error);
    }
  }

  // Redact Bearer/Basic/API token patterns, sensitive URL query params, and exact known secrets
  msg = msg.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}/gi, "$1 [REDACTED]");
  msg = msg.replace(
    /([?&](?:api[-_]?key|token|access[-_]?token|auth|secret|password|passwd|session)=)([^&\s"']+)/gi,
    "$1[REDACTED]"
  );
  for (const secret of secretsToScrub) {
    if (secret && secret.length >= 4) {
      msg = msg.split(secret).join("[REDACTED]");
    }
  }

  return msg;
}
