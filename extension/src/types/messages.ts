import {
  AuthenticationConfiguration,
  AuthSecretStatus,
  DiscoveryDiagnostic,
  DiscoveryResult,
  DiscoveredEndpoint,
  HTTP_METHODS,
  HttpMethod,
  HttpResponse,
  KeyValueEntry,
  RequestBodyContentType,
  RequestConfiguration,
  RequestExecutionError,
  RequestHistoryEntry,
} from "./api";

export type SurfaceKind = "sidebar" | "panel";

export type DiscoveryPhaseStatus =
  | "idle"
  | "scanning"
  | "completed"
  | "cancelled"
  | "failed";

export interface ExtensionViewState {
  workspaceTrusted: boolean;
  hasWorkspace: boolean;
  workspaceNames: string[];
  scanStatus: DiscoveryPhaseStatus;
  scannedFiles: number;
  baseUrl: string;
  endpoints: DiscoveredEndpoint[];
  diagnostics: DiscoveryDiagnostic[];
  selectedEndpointId?: string;
  isScanning: boolean;
  activeRequestId?: string;
  requestConfig: RequestConfiguration;
  lastResponse?: HttpResponse;
  lastResponseEndpointId?: string;
  lastRequestError?: RequestExecutionError;
  history: RequestHistoryEntry[];
  authSecretStatuses: AuthSecretStatus[];
}

export type WebviewToHostMessage =
  | { type: "ready" }
  | { type: "openDashboardPanel" }
  | { type: "scanWorkspace" }
  | { type: "cancelScan" }
  | { type: "importOpenApi" }
  | { type: "updateBaseUrl"; payload: { baseUrl: string } }
  | { type: "selectEndpoint"; payload: { endpointId: string } }
  | { type: "updateRequestConfig"; payload: { config: RequestConfiguration } }
  | {
      type: "saveAuthSecret";
      payload: {
        scopeKey: string;
        authType: "bearer" | "apiKey" | "basic";
        headerName?: string;
        location?: "header" | "query";
        username?: string;
      };
    }
  | { type: "clearAuthSecret"; payload: { scopeKey: string } }
  | {
      type: "executeRequest";
      payload: { requestId: string; config: RequestConfiguration };
    }
  | { type: "cancelRequest"; payload: { requestId: string } }
  | { type: "loadHistory" }
  | { type: "clearHistory" };

export type HostToWebviewMessage =
  | {
      type: "init";
      payload: {
        version: string;
        surface: SurfaceKind;
        workspaceTrusted: boolean;
        iconUri: string;
        state?: ExtensionViewState;
      };
    }
  | { type: "stateSync"; payload: { state: ExtensionViewState } }
  | { type: "scanStarted" }
  | {
      type: "scanProgress";
      payload: { scannedFiles: number; discoveredCount: number };
    }
  | { type: "scanCompleted"; payload: { result: DiscoveryResult } }
  | { type: "scanCancelled"; payload: { scannedFiles: number } }
  | { type: "scanError"; payload: { message: string } }
  | { type: "requestStarted"; payload: { requestId: string } }
  | {
      type: "requestCompleted";
      payload: { requestId: string; response: HttpResponse };
    }
  | { type: "requestFailed"; payload: { error: RequestExecutionError } }
  | { type: "historyUpdated"; payload: { history: RequestHistoryEntry[] } }
  | { type: "authStatusUpdated"; payload: { status: AuthSecretStatus } }
  | { type: "error"; payload: { code: string; message: string } };

export const PROTOCOL_LIMITS = {
  MIN_TIMEOUT_MS: 100,
  MAX_TIMEOUT_MS: 30_000,
  MAX_ID_LENGTH: 128,
  MAX_BASE_URL_LENGTH: 512,
  MAX_PATH_LENGTH: 2048,
  MAX_KEY_LENGTH: 256,
  MAX_VALUE_LENGTH: 8192,
  MAX_PARAM_ENTRIES: 100,
  MAX_PATH_PARAM_ENTRIES: 50,
  MAX_BODY_LENGTH: 1_048_576, // 1 MB
  MAX_SECRET_LENGTH: 16_384,
  MAX_HEADER_NAME_LENGTH: 128,
  MAX_USERNAME_LENGTH: 256,
} as const;

const SAFE_ID_PATTERN = /^[a-zA-Z0-9._:@/-]{1,128}$/;
const SAFE_REQUEST_ID_PATTERN = /^[a-zA-Z0-9._:-]{1,128}$/;
const HEADER_NAME_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/;
const HTTP_METHOD_SET: ReadonlySet<string> = new Set(HTTP_METHODS);
const BODY_CONTENT_TYPES: ReadonlySet<string> = new Set<RequestBodyContentType>([
  "application/json",
  "text/plain",
  "none",
]);

export type MessageValidationResult =
  | { valid: true; message: WebviewToHostMessage }
  | { valid: false; reason: string };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isNonEmptyString(value: unknown, maxLength: number): value is string {
  return (
    typeof value === "string" &&
    value.trim().length > 0 &&
    value.length <= maxLength
  );
}

function isBoundedString(value: unknown, maxLength: number): value is string {
  return typeof value === "string" && value.length <= maxLength;
}

function validateSafeRequestId(value: unknown, label: string): string | null {
  if (typeof value !== "string" || !SAFE_REQUEST_ID_PATTERN.test(value)) {
    return `${label} must be a non-empty identifier (1-${PROTOCOL_LIMITS.MAX_ID_LENGTH} safe chars).`;
  }
  return null;
}

function validateSafeIdentifier(value: unknown, label: string): string | null {
  if (
    typeof value !== "string" ||
    !SAFE_ID_PATTERN.test(value) ||
    value.includes("..")
  ) {
    return `${label} must be a valid identifier (1-${PROTOCOL_LIMITS.MAX_ID_LENGTH} chars).`;
  }
  return null;
}

function validateKeyValueList(
  value: unknown,
  label: string
): { valid: true; entries: KeyValueEntry[] } | { valid: false; reason: string } {
  if (!Array.isArray(value)) {
    return { valid: false, reason: `${label} must be an array.` };
  }
  if (value.length > PROTOCOL_LIMITS.MAX_PARAM_ENTRIES) {
    return {
      valid: false,
      reason: `${label} cannot exceed ${PROTOCOL_LIMITS.MAX_PARAM_ENTRIES} entries.`,
    };
  }

  const entries: KeyValueEntry[] = [];
  for (let i = 0; i < value.length; i++) {
    const item = value[i];
    if (!isPlainObject(item)) {
      return { valid: false, reason: `${label}[${i}] must be an object.` };
    }
    if (
      !isBoundedString(item.key, PROTOCOL_LIMITS.MAX_KEY_LENGTH) ||
      !isBoundedString(item.value, PROTOCOL_LIMITS.MAX_VALUE_LENGTH) ||
      typeof item.enabled !== "boolean"
    ) {
      return {
        valid: false,
        reason: `${label}[${i}] must contain bounded string key/value and boolean enabled.`,
      };
    }
    entries.push({
      key: item.key,
      value: item.value,
      enabled: item.enabled,
    });
  }

  return { valid: true, entries };
}

function validatePathParams(
  value: unknown
): { valid: true; pathParams: Record<string, string> } | { valid: false; reason: string } {
  if (!isPlainObject(value)) {
    return { valid: false, reason: "pathParams must be a plain object." };
  }
  const entries = Object.entries(value);
  if (entries.length > PROTOCOL_LIMITS.MAX_PATH_PARAM_ENTRIES) {
    return {
      valid: false,
      reason: `pathParams cannot exceed ${PROTOCOL_LIMITS.MAX_PATH_PARAM_ENTRIES} entries.`,
    };
  }

  const pathParams: Record<string, string> = {};
  for (const [k, v] of entries) {
    if (!isNonEmptyString(k, PROTOCOL_LIMITS.MAX_ID_LENGTH)) {
      return { valid: false, reason: "pathParams contains an invalid parameter key." };
    }
    if (!isBoundedString(v, 1024)) {
      return {
        valid: false,
        reason: `pathParams["${k}"] must be a string <= 1024 chars.`,
      };
    }
    pathParams[k] = v;
  }

  return { valid: true, pathParams };
}

function validateAuthConfiguration(
  value: unknown
): { valid: true; auth: AuthenticationConfiguration } | { valid: false; reason: string } {
  if (!isPlainObject(value)) {
    return { valid: false, reason: "auth configuration must be an object." };
  }

  // Reject any accidental raw credential properties inside persistent auth config
  if ("token" in value || "password" in value || "apiKey" in value || "secret" in value) {
    return {
      valid: false,
      reason: "auth configuration must reference a secretKeyId, not raw credentials.",
    };
  }

  switch (value.type) {
    case "none":
      return { valid: true, auth: { type: "none" } };
    case "bearer": {
      const err = validateSafeRequestId(value.secretKeyId, "auth.secretKeyId");
      if (err) return { valid: false, reason: err };
      return {
        valid: true,
        auth: { type: "bearer", secretKeyId: value.secretKeyId as string },
      };
    }
    case "apiKey": {
      if (
        typeof value.headerName !== "string" ||
        !HEADER_NAME_PATTERN.test(value.headerName)
      ) {
        return {
          valid: false,
          reason: "auth.headerName must be a valid HTTP header/query key name.",
        };
      }
      if (value.location !== "header" && value.location !== "query") {
        return {
          valid: false,
          reason: "auth.location must be 'header' or 'query'.",
        };
      }
      const err = validateSafeRequestId(value.secretKeyId, "auth.secretKeyId");
      if (err) return { valid: false, reason: err };
      return {
        valid: true,
        auth: {
          type: "apiKey",
          headerName: value.headerName,
          location: value.location,
          secretKeyId: value.secretKeyId as string,
        },
      };
    }
    case "basic": {
      if (!isNonEmptyString(value.username, PROTOCOL_LIMITS.MAX_USERNAME_LENGTH)) {
        return {
          valid: false,
          reason: "auth.username must be a non-empty string.",
        };
      }
      const err = validateSafeRequestId(value.secretKeyId, "auth.secretKeyId");
      if (err) return { valid: false, reason: err };
      return {
        valid: true,
        auth: {
          type: "basic",
          username: value.username,
          secretKeyId: value.secretKeyId as string,
        },
      };
    }
    default:
      return { valid: false, reason: "Unsupported auth.type." };
  }
}

function validateRequestConfiguration(
  value: unknown
): { valid: true; config: RequestConfiguration } | { valid: false; reason: string } {
  if (!isPlainObject(value)) {
    return { valid: false, reason: "config must be an object." };
  }

  if (value.endpointId !== undefined) {
    const idErr = validateSafeIdentifier(value.endpointId, "config.endpointId");
    if (idErr) return { valid: false, reason: idErr };
  }

  if (typeof value.method !== "string" || !HTTP_METHOD_SET.has(value.method)) {
    return { valid: false, reason: "config.method is not an allowed HTTP method." };
  }

  if (!isNonEmptyString(value.baseUrl, PROTOCOL_LIMITS.MAX_BASE_URL_LENGTH)) {
    return { valid: false, reason: "config.baseUrl must be a non-empty bounded string." };
  }

  if (!isNonEmptyString(value.path, PROTOCOL_LIMITS.MAX_PATH_LENGTH)) {
    return { valid: false, reason: "config.path must be a non-empty bounded string." };
  }

  const pathParamsRes = validatePathParams(value.pathParams);
  if (!pathParamsRes.valid) return pathParamsRes;

  const queryParamsRes = validateKeyValueList(value.queryParams, "config.queryParams");
  if (!queryParamsRes.valid) return queryParamsRes;

  const headersRes = validateKeyValueList(value.headers, "config.headers");
  if (!headersRes.valid) return headersRes;

  if (!isBoundedString(value.body, PROTOCOL_LIMITS.MAX_BODY_LENGTH)) {
    return {
      valid: false,
      reason: `config.body must be a string <= ${PROTOCOL_LIMITS.MAX_BODY_LENGTH} bytes.`,
    };
  }

  if (
    typeof value.bodyContentType !== "string" ||
    !BODY_CONTENT_TYPES.has(value.bodyContentType)
  ) {
    return { valid: false, reason: "config.bodyContentType is invalid." };
  }

  const authRes = validateAuthConfiguration(value.auth);
  if (!authRes.valid) return authRes;

  if (
    typeof value.timeoutMs !== "number" ||
    !Number.isFinite(value.timeoutMs) ||
    !Number.isInteger(value.timeoutMs) ||
    value.timeoutMs < PROTOCOL_LIMITS.MIN_TIMEOUT_MS ||
    value.timeoutMs > PROTOCOL_LIMITS.MAX_TIMEOUT_MS
  ) {
    return {
      valid: false,
      reason: `config.timeoutMs must be an integer between ${PROTOCOL_LIMITS.MIN_TIMEOUT_MS} and ${PROTOCOL_LIMITS.MAX_TIMEOUT_MS}.`,
    };
  }

  return {
    valid: true,
    config: {
      endpointId: value.endpointId as string | undefined,
      method: value.method as HttpMethod,
      baseUrl: value.baseUrl,
      path: value.path,
      pathParams: pathParamsRes.pathParams,
      queryParams: queryParamsRes.entries,
      headers: headersRes.entries,
      body: value.body,
      bodyContentType: value.bodyContentType as RequestBodyContentType,
      auth: authRes.auth,
      timeoutMs: value.timeoutMs,
    },
  };
}

/**
 * Strictly validates every incoming message from the webview at runtime.
 * Unknown, malformed, or out-of-bounds payloads are rejected before dispatch.
 */
export function validateWebviewToHostMessage(
  raw: unknown
): MessageValidationResult {
  if (!isPlainObject(raw)) {
    return { valid: false, reason: "Message must be a plain object." };
  }

  if (typeof raw.type !== "string" || raw.type.length === 0) {
    return { valid: false, reason: "Message must include a string 'type'." };
  }

  switch (raw.type) {
    case "ready":
    case "openDashboardPanel":
    case "scanWorkspace":
    case "cancelScan":
    case "importOpenApi":
    case "loadHistory":
    case "clearHistory":
      return { valid: true, message: { type: raw.type } };

    case "updateBaseUrl": {
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "updateBaseUrl requires a payload object." };
      }
      if (!isNonEmptyString(raw.payload.baseUrl, PROTOCOL_LIMITS.MAX_BASE_URL_LENGTH)) {
        return { valid: false, reason: "payload.baseUrl must be a non-empty bounded string." };
      }
      return {
        valid: true,
        message: {
          type: "updateBaseUrl",
          payload: { baseUrl: raw.payload.baseUrl },
        },
      };
    }

    case "selectEndpoint": {
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "selectEndpoint requires a payload object." };
      }
      const idErr = validateSafeIdentifier(raw.payload.endpointId, "payload.endpointId");
      if (idErr) return { valid: false, reason: idErr };
      return {
        valid: true,
        message: {
          type: "selectEndpoint",
          payload: { endpointId: raw.payload.endpointId as string },
        },
      };
    }

    case "updateRequestConfig": {
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "updateRequestConfig requires a payload object." };
      }
      const cfgRes = validateRequestConfiguration(raw.payload.config);
      if (!cfgRes.valid) return cfgRes;
      return {
        valid: true,
        message: {
          type: "updateRequestConfig",
          payload: { config: cfgRes.config },
        },
      };
    }

    case "saveAuthSecret": {
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "saveAuthSecret requires a payload object." };
      }
      const p = raw.payload;
      if (
        "value" in p ||
        "secret" in p ||
        "token" in p ||
        "password" in p ||
        "apiKey" in p
      ) {
        return {
          valid: false,
          reason:
            "saveAuthSecret must not contain raw credentials; use native host masked prompts.",
        };
      }

      const keyErr = validateSafeRequestId(p.scopeKey, "payload.scopeKey");
      if (keyErr) return { valid: false, reason: keyErr };

      if (p.authType !== "bearer" && p.authType !== "apiKey" && p.authType !== "basic") {
        return { valid: false, reason: "payload.authType must be bearer, apiKey, or basic." };
      }

      if (p.authType === "apiKey") {
        if (
          typeof p.headerName !== "string" ||
          !HEADER_NAME_PATTERN.test(p.headerName)
        ) {
          return {
            valid: false,
            reason: "apiKey secret requires a valid payload.headerName.",
          };
        }
        if (p.location !== "header" && p.location !== "query") {
          return {
            valid: false,
            reason: "apiKey secret requires payload.location ('header' | 'query').",
          };
        }
      }

      if (
        p.authType === "basic" &&
        !isNonEmptyString(p.username, PROTOCOL_LIMITS.MAX_USERNAME_LENGTH)
      ) {
        return {
          valid: false,
          reason: "basic secret requires a non-empty payload.username.",
        };
      }

      return {
        valid: true,
        message: {
          type: "saveAuthSecret",
          payload: {
            scopeKey: p.scopeKey as string,
            authType: p.authType,
            headerName: typeof p.headerName === "string" ? p.headerName : undefined,
            location:
              p.location === "header" || p.location === "query"
                ? p.location
                : undefined,
            username: typeof p.username === "string" ? p.username : undefined,
          },
        },
      };
    }

    case "clearAuthSecret": {
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "clearAuthSecret requires a payload object." };
      }
      const keyErr = validateSafeRequestId(raw.payload.scopeKey, "payload.scopeKey");
      if (keyErr) return { valid: false, reason: keyErr };
      return {
        valid: true,
        message: {
          type: "clearAuthSecret",
          payload: { scopeKey: raw.payload.scopeKey as string },
        },
      };
    }

    case "executeRequest": {
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "executeRequest requires a payload object." };
      }
      const idErr = validateSafeRequestId(raw.payload.requestId, "payload.requestId");
      if (idErr) return { valid: false, reason: idErr };
      const cfgRes = validateRequestConfiguration(raw.payload.config);
      if (!cfgRes.valid) return cfgRes;
      return {
        valid: true,
        message: {
          type: "executeRequest",
          payload: {
            requestId: raw.payload.requestId as string,
            config: cfgRes.config,
          },
        },
      };
    }

    case "cancelRequest": {
      if (!isPlainObject(raw.payload)) {
        return { valid: false, reason: "cancelRequest requires a payload object." };
      }
      const idErr = validateSafeRequestId(raw.payload.requestId, "payload.requestId");
      if (idErr) return { valid: false, reason: idErr };
      return {
        valid: true,
        message: {
          type: "cancelRequest",
          payload: { requestId: raw.payload.requestId as string },
        },
      };
    }

    default:
      return { valid: false, reason: `Unsupported message type "${raw.type}".` };
  }
}
