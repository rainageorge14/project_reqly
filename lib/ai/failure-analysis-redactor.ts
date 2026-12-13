import { FailedTestContext } from "./failure-analysis-schema";
import {
  redactSecretPatternsInString,
  sanitizeUntrustedText,
} from "./prompt-security";
import {
  isSensitiveHeaderName,
  isSensitiveQueryParamName,
  sanitizeEndpointForDisplay,
  sanitizeErrorMessage,
} from "@/lib/api-testing/security";

const SENSITIVE_HEADER_KEYS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "api-key",
  "apikey",
  "x-auth-token",
  "x-access-token",
  "token",
  "bearer",
  "secret",
  "session",
]);

const SENSITIVE_KEY_PATTERN =
  /password|secret|token|apiKey|api_key|access_token|refresh_token|client_secret|private_key|credential|auth/i;

const JWT_BEARER_PATTERN =
  /^(Bearer\s+)?[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*$/;

const MAX_STRING_LENGTH = 2000;

/**
 * Deep-walks an arbitrary object, map, or array and sanitizes any sensitive
 * keys or values, replacing them with [REDACTED].
 */
export function deepRedact(value: unknown): unknown {
  if (value === null || value === undefined) {
    return value;
  }

  if (typeof value === "string") {
    const scrubbed = sanitizeUntrustedText(value, MAX_STRING_LENGTH);
    if (JWT_BEARER_PATTERN.test(value.trim()) && value.trim().length > 30) {
      return "[REDACTED_TOKEN]";
    }
    return scrubbed;
  }

  if (typeof value === "number" || typeof value === "boolean") {
    return value;
  }

  if (Array.isArray(value)) {
    return value.map(deepRedact);
  }

  if (typeof value === "object") {
    const cleaned: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (typeof v === "object" && v !== null) {
        cleaned[k] = deepRedact(v);
      } else if (SENSITIVE_KEY_PATTERN.test(k)) {
        cleaned[k] = "[REDACTED]";
      } else {
        cleaned[k] = deepRedact(v);
      }
    }
    return cleaned;
  }

  return String(value);
}

/**
 * Redacts headers map, removing or masking credentials.
 */
export function redactHeaders(
  headers?: Record<string, string> | null
): Record<string, string> {
  if (!headers || typeof headers !== "object") return {};

  const cleaned: Record<string, string> = {};
  for (const [key, val] of Object.entries(headers as Record<string, unknown>)) {
    const lower = key.toLowerCase();
    if (
      SENSITIVE_HEADER_KEYS.has(lower) ||
      isSensitiveHeaderName(key) ||
      SENSITIVE_KEY_PATTERN.test(lower) ||
      (val !== null && typeof val === "object")
    ) {
      cleaned[key] = "[REDACTED]";
    } else if (typeof val === "string" && JWT_BEARER_PATTERN.test(val.trim())) {
      cleaned[key] = "[REDACTED_TOKEN]";
    } else {
      const str = typeof val === "string" ? sanitizeUntrustedText(val, 500) : String(val);
      cleaned[key] = redactSecretPatternsInString(str);
    }
  }
  return cleaned;
}

/**
 * Sanitizes and securely redacts a list of failed test execution contexts
 * before passing them to the Gemini AI model.
 */
export function sanitizeFailuresForAi(
  failures: FailedTestContext[]
): FailedTestContext[] {
  return failures.map((f) => {
    // Redact headers
    const sanitizedHeaders = redactHeaders(f.headers);

    // Redact body
    const sanitizedBody = deepRedact(f.requestBody);

    // Redact query params
    let sanitizedParams: Record<string, string> | undefined = undefined;
    if (f.queryParams && typeof f.queryParams === "object") {
      sanitizedParams = {};
      for (const [k, v] of Object.entries(f.queryParams as Record<string, unknown>)) {
        if (
          SENSITIVE_KEY_PATTERN.test(k) ||
          isSensitiveQueryParamName(k) ||
          (v !== null && typeof v === "object")
        ) {
          sanitizedParams[k] = "[REDACTED]";
        } else {
          const str = typeof v === "string" ? sanitizeUntrustedText(v, 500) : String(v);
          sanitizedParams[k] = redactSecretPatternsInString(str);
        }
      }
    }

    // Sanitize error message against credential exposure and prompt-injection tags
    const scrubbedError = f.error ? sanitizeErrorMessage(f.error) : null;
    const sanitizedError = scrubbedError
      ? sanitizeUntrustedText(scrubbedError, MAX_STRING_LENGTH)
      : null;

    return {
      testCaseId: f.testCaseId,
      name: sanitizeUntrustedText(f.name, 160),
      method: f.method,
      endpoint: sanitizeUntrustedText(sanitizeEndpointForDisplay(f.endpoint), 250),
      expectedStatus: f.expectedStatus,
      actualStatus: f.actualStatus,
      category: f.category,
      responseTimeMs: f.responseTimeMs,
      error: sanitizedError,
      headers: sanitizedHeaders,
      requestBody: sanitizedBody,
      queryParams: sanitizedParams,
    };
  });
}
