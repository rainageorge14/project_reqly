import * as http from "node:http";
import * as https from "node:https";
import {
  AiErrorCode,
  AiModelMetadata,
  AiModelVerificationResult,
  AiProvider,
  AiProviderError,
  AiProviderRequest,
  AiProviderResponse,
} from "../types/ai";
import { sanitizeErrorMessage } from "./auth-resolver";
import { AiCredentialService, normalizeGeminiModelId } from "./ai-credentials";

export const GEMINI_API_ORIGIN = "https://generativelanguage.googleapis.com";
export const GEMINI_API_HOSTNAME = "generativelanguage.googleapis.com";
export const GEMINI_API_PORT = 443;

export const DEFAULT_AI_TIMEOUT_MS = 25_000;
export const MIN_AI_TIMEOUT_MS = 1_000;
export const MAX_AI_TIMEOUT_MS = 60_000;
export const MAX_AI_REQUEST_BYTES = 64 * 1024; // 64 KiB
export const MAX_AI_RESPONSE_BYTES = 512 * 1024; // 512 KiB
export const MAX_AI_RESPONSE_HEADERS = 64;
export const MAX_MODEL_PAGES = 5;
export const MAX_RETAINED_MODELS = 100;
export const MAX_SYSTEM_INSTRUCTION_CHARS = 8_000;
export const MAX_PROMPT_CHARS = 24_000;

const SAFE_PAGE_TOKEN_PATTERN = /^[a-zA-Z0-9._~+/=-]{1,256}$/;
const SAFE_PROVIDER_PATH_PATTERN =
  /^\/v1beta\/models(?:\/[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}(?::generateContent)?)?$/;

const TLS_ERROR_CODES = new Set([
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "SELF_SIGNED_CERT_IN_CHAIN",
  "CERT_HAS_EXPIRED",
  "CERT_NOT_YET_VALID",
  "ERR_TLS_CERT_ALTNAME_INVALID",
  "HOSTNAME_MISMATCH",
]);

export interface AiTransportRequestOptions {
  protocol: "https:";
  hostname: string;
  port: number;
  path: string;
  method: "GET" | "POST";
  headers: Record<string, string>;
  rejectUnauthorized: true;
  servername: string;
  agent: false;
}

export interface AiTransportResponse {
  statusCode: number;
  headers: Record<string, string | string[] | undefined>;
  bodyBuffer: Buffer;
}

export type AiHttpsRequestExecutor = (
  reqOptions: AiTransportRequestOptions,
  bodyBuffer: Buffer | undefined,
  timeoutMs: number,
  signal: AbortSignal | undefined
) => Promise<AiTransportResponse>;

export interface AiSecurityContext {
  isWorkspaceTrusted: () => boolean;
}

/**
 * Validates that a composed provider URL strictly targets the fixed Gemini HTTPS endpoint,
 * preventing host overrides, non-HTTPS protocols, embedded credentials, and path traversal.
 */
export function validateGeminiDestinationUrl(
  rawUrl: string
): { valid: true; url: URL } | { valid: false; reason: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { valid: false, reason: "Invalid Gemini API URL." };
  }

  if (parsed.protocol !== "https:") {
    return { valid: false, reason: "AI provider requests require HTTPS." };
  }
  if (parsed.hostname.toLowerCase() !== GEMINI_API_HOSTNAME) {
    return {
      valid: false,
      reason: "AI provider hostname is restricted to the approved Gemini host.",
    };
  }
  if (parsed.port !== "" && parsed.port !== String(GEMINI_API_PORT)) {
    return {
      valid: false,
      reason: "AI provider port is restricted to standard HTTPS port 443.",
    };
  }
  if (parsed.username || parsed.password) {
    return {
      valid: false,
      reason: "Embedded URL credentials are not permitted.",
    };
  }
  if (parsed.hash) {
    return { valid: false, reason: "URL fragments are not permitted." };
  }

  const lowerPath = parsed.pathname.toLowerCase();
  if (
    lowerPath.includes("..") ||
    lowerPath.includes("\\") ||
    lowerPath.includes("%2e") ||
    lowerPath.includes("%2f") ||
    lowerPath.includes("%5c")
  ) {
    return {
      valid: false,
      reason: "AI provider path contains forbidden traversal characters.",
    };
  }
  if (!SAFE_PROVIDER_PATH_PATTERN.test(parsed.pathname)) {
    return {
      valid: false,
      reason: "AI provider path is outside supported Gemini v1beta model endpoints.",
    };
  }

  // Strictly forbid query parameters containing credentials (`key`) or unknown fields
  for (const key of parsed.searchParams.keys()) {
    if (key !== "pageSize" && key !== "pageToken") {
      return {
        valid: false,
        reason: `Unsupported query parameter "${key}" in Gemini API URL.`,
      };
    }
  }

  return { valid: true, url: parsed };
}

function parseRetryAfterSeconds(
  rawHeader: string | string[] | undefined
): number | undefined {
  const first = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;
  if (!first || typeof first !== "string") return undefined;
  const trimmed = first.trim();
  if (/^\d+$/.test(trimmed)) {
    const secs = Number(trimmed);
    if (Number.isFinite(secs) && secs >= 1) {
      return Math.min(3600, Math.floor(secs));
    }
    return undefined;
  }
  const timestampMs = Date.parse(trimmed);
  if (Number.isFinite(timestampMs)) {
    const deltaSecs = Math.ceil((timestampMs - Date.now()) / 1000);
    if (deltaSecs >= 1) {
      return Math.min(3600, deltaSecs);
    }
  }
  return undefined;
}

function normalizeResponseHeaders(
  raw: http.IncomingHttpHeaders
): {
  ok: true;
  headers: Record<string, string | string[] | undefined>;
} | { ok: false } {
  const entries = Object.entries(raw);
  if (entries.length > MAX_AI_RESPONSE_HEADERS) {
    return { ok: false };
  }
  const normalized: Record<string, string | string[] | undefined> = {};
  for (const [k, v] of entries) {
    normalized[k.toLowerCase()] = v;
  }
  return { ok: true, headers: normalized };
}

/**
 * Default native `node:https` transport implementation with strict TLS verification,
 * disabled proxy/agent pooling, bounded response headers/body, and single settlement.
 */
function executeNativeHttpsRequest(
  reqOptions: AiTransportRequestOptions,
  bodyBuffer: Buffer | undefined,
  timeoutMs: number,
  signal: AbortSignal | undefined,
  httpsRequestImpl: typeof https.request = https.request
): Promise<AiTransportResponse> {
  return new Promise<AiTransportResponse>((resolve, reject) => {
    let settled = false;
    let timer: NodeJS.Timeout | undefined;
    let req: http.ClientRequest | undefined;
    let resRef: http.IncomingMessage | undefined;

    const cleanup = (): void => {
      if (timer) {
        clearTimeout(timer);
        timer = undefined;
      }
      if (signal) {
        signal.removeEventListener("abort", onAbort);
      }
    };

    const destroyStreams = (): void => {
      if (resRef && !resRef.destroyed) {
        resRef.destroy();
      }
      if (req && !req.destroyed) {
        req.destroy();
      }
    };

    const fail = (err: Error & { aiCode?: AiErrorCode }): void => {
      if (settled) return;
      settled = true;
      cleanup();
      destroyStreams();
      reject(err);
    };

    const succeed = (res: AiTransportResponse): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(res);
    };

    const onAbort = (): void => {
      const err = new Error("AI request cancelled.") as Error & { aiCode?: AiErrorCode };
      err.aiCode = "AI_CANCELLED";
      fail(err);
    };

    if (signal?.aborted) {
      onAbort();
      return;
    }
    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }

    timer = setTimeout(() => {
      const err = new Error(`AI request timed out after ${timeoutMs} ms.`) as Error & {
        aiCode?: AiErrorCode;
      };
      err.aiCode = "AI_TIMEOUT";
      fail(err);
    }, timeoutMs);

    try {
      req = httpsRequestImpl(
        {
          protocol: reqOptions.protocol,
          hostname: reqOptions.hostname,
          port: reqOptions.port,
          path: reqOptions.path,
          method: reqOptions.method,
          headers: reqOptions.headers,
          rejectUnauthorized: true,
          servername: reqOptions.servername,
          agent: false,
        },
        (res) => {
          resRef = res;
          const headerCheck = normalizeResponseHeaders(res.headers);
          if (!headerCheck.ok) {
            const err = new Error("AI provider returned too many response headers.") as Error & {
              aiCode?: AiErrorCode;
            };
            err.aiCode = "AI_MALFORMED_RESPONSE";
            fail(err);
            return;
          }

          const statusCode = res.statusCode ?? 0;
          if (statusCode >= 300 && statusCode < 400) {
            const err = new Error(
              "Redirect responses from AI provider endpoints are rejected."
            ) as Error & { aiCode?: AiErrorCode };
            err.aiCode = "AI_PROVIDER_UNAVAILABLE";
            fail(err);
            return;
          }

          const encodingHeader = headerCheck.headers["content-encoding"];
          const rawEncoding = Array.isArray(encodingHeader)
            ? encodingHeader[0]
            : encodingHeader;
          if (rawEncoding && rawEncoding.trim().toLowerCase() !== "identity") {
            const err = new Error("Unsupported content encoding in AI response.") as Error & {
              aiCode?: AiErrorCode;
            };
            err.aiCode = "AI_MALFORMED_RESPONSE";
            fail(err);
            return;
          }

          const chunks: Buffer[] = [];
          let totalBytes = 0;

          res.on("data", (chunk: Buffer) => {
            totalBytes += chunk.length;
            if (totalBytes > MAX_AI_RESPONSE_BYTES) {
              const err = new Error(
                `AI provider response exceeded the ${MAX_AI_RESPONSE_BYTES}-byte limit.`
              ) as Error & { aiCode?: AiErrorCode };
              err.aiCode = "AI_RESPONSE_TOO_LARGE";
              fail(err);
              return;
            }
            chunks.push(chunk);
          });

          res.on("end", () => {
            if (settled) return;
            succeed({
              statusCode,
              headers: headerCheck.headers,
              bodyBuffer: Buffer.concat(chunks, totalBytes),
            });
          });

          res.on("error", (err: Error) => {
            fail(err);
          });
        }
      );
    } catch (err: unknown) {
      fail(err instanceof Error ? err : new Error(String(err)));
      return;
    }

    req.on("error", (err: Error) => {
      fail(err);
    });

    if (bodyBuffer && bodyBuffer.length > 0) {
      req.write(bodyBuffer);
    }
    req.end();
  });
}

function classifyProviderErrorResponse(
  statusCode: number,
  bodyText: string,
  headers: Record<string, string | string[] | undefined>,
  sensitiveValues: readonly string[]
): AiProviderError {
  let providerStatus = "";
  let providerReason = "";
  let providerMessageLower = "";

  try {
    const parsed = JSON.parse(bodyText) as {
      error?: {
        status?: unknown;
        message?: unknown;
        details?: Array<{ reason?: unknown; metadata?: Record<string, unknown> }>;
      };
    };
    const errObj = parsed?.error;
    if (errObj && typeof errObj === "object") {
      if (typeof errObj.status === "string") {
        providerStatus = errObj.status.toUpperCase();
      }
      if (typeof errObj.message === "string") {
        providerMessageLower = errObj.message.toLowerCase();
      }
      if (Array.isArray(errObj.details)) {
        for (const d of errObj.details) {
          if (typeof d?.reason === "string" && !providerReason) {
            providerReason = d.reason.toUpperCase();
          }
        }
      }
    }
  } catch {
    // Non-JSON error body; rely strictly on status code without leaking raw text
  }

  const retryAfterSeconds = parseRetryAfterSeconds(headers["retry-after"]);

  if (statusCode === 400) {
    if (
      providerReason === "API_KEY_INVALID" ||
      providerMessageLower.includes("api key not valid") ||
      providerMessageLower.includes("api_key_invalid")
    ) {
      return {
        code: "AI_KEY_INVALID",
        provider: "gemini",
        httpStatus: statusCode,
        retryable: false,
        message: "Gemini rejected the configured API key as invalid.",
      };
    }
    if (
      providerMessageLower.includes("model") &&
      (providerMessageLower.includes("not found") ||
        providerMessageLower.includes("not supported"))
    ) {
      return {
        code: "AI_MODEL_UNSUPPORTED",
        provider: "gemini",
        httpStatus: statusCode,
        retryable: false,
        message: "The selected Gemini model is unsupported for this operation.",
      };
    }
    return {
      code: "AI_MALFORMED_RESPONSE",
      provider: "gemini",
      httpStatus: statusCode,
      retryable: false,
      message: "Gemini rejected the request payload format.",
    };
  }

  if (statusCode === 401) {
    return {
      code: "AI_KEY_INVALID",
      provider: "gemini",
      httpStatus: statusCode,
      retryable: false,
      message: "Gemini authentication failed (HTTP 401). Check your API key.",
    };
  }

  if (statusCode === 403) {
    // Do NOT treat all 403s as invalid keys; check explicit invalid-key metadata first
    if (
      providerReason === "API_KEY_INVALID" ||
      providerMessageLower.includes("api key not valid")
    ) {
      return {
        code: "AI_KEY_INVALID",
        provider: "gemini",
        httpStatus: statusCode,
        retryable: false,
        message: "Gemini rejected the configured API key (HTTP 403).",
      };
    }
    return {
      code: "AI_ACCESS_DENIED",
      provider: "gemini",
      httpStatus: statusCode,
      retryable: false,
      message:
        "Gemini access denied (HTTP 403). Verify API enablement, project permissions, or regional access.",
    };
  }

  if (statusCode === 404) {
    return {
      code: "AI_MODEL_UNSUPPORTED",
      provider: "gemini",
      httpStatus: statusCode,
      retryable: false,
      message: "The requested Gemini model was not found (HTTP 404).",
    };
  }

  if (statusCode === 429) {
    // Conservatively distinguish recognized quota exhaustion vs transient rate limit
    const indicatesQuotaExhaustion =
      providerReason === "QUOTA_EXHAUSTED" ||
      (providerReason !== "RATE_LIMIT_EXCEEDED" &&
        (providerMessageLower.includes("exceeded your current quota") ||
          providerMessageLower.includes("quota exceeded") ||
          providerMessageLower.includes("quota_exhausted") ||
          providerMessageLower.includes("limit: 0") ||
          providerMessageLower.includes("billing"))) ||
      (providerStatus === "RESOURCE_EXHAUSTED" &&
        (providerMessageLower.includes("quota") ||
          providerMessageLower.includes("limit: 0")));

    if (indicatesQuotaExhaustion) {
      return {
        code: "AI_QUOTA_EXHAUSTED",
        provider: "gemini",
        httpStatus: statusCode,
        retryAfterSeconds,
        retryable: false,
        message:
          "Gemini API quota appears exhausted (HTTP 429). Check your Google AI quota/billing or try another key.",
      };
    }

    return {
      code: "AI_RATE_LIMITED",
      provider: "gemini",
      httpStatus: statusCode,
      retryAfterSeconds,
      retryable: true,
      message: retryAfterSeconds
        ? `Gemini rate limit reached (HTTP 429). Retry after approximately ${retryAfterSeconds}s.`
        : "Gemini rate limit reached (HTTP 429). Wait briefly before retrying.",
    };
  }

  if (statusCode >= 500 && statusCode <= 599) {
    return {
      code: "AI_PROVIDER_UNAVAILABLE",
      provider: "gemini",
      httpStatus: statusCode,
      retryAfterSeconds,
      retryable: true,
      message: `Gemini service is temporarily unavailable (HTTP ${statusCode}).`,
    };
  }

  return {
    code: "AI_PROVIDER_UNAVAILABLE",
    provider: "gemini",
    httpStatus: statusCode,
    retryable: false,
    message: sanitizeErrorMessage(
      `Gemini returned unexpected HTTP status ${statusCode}.`,
      sensitiveValues
    ),
  };
}

function classifyCaughtTransportError(
  err: unknown,
  sensitiveValues: readonly string[]
): AiProviderError {
  const anyErr = err as { aiCode?: AiErrorCode; code?: string; message?: string };
  if (anyErr?.aiCode === "AI_CANCELLED") {
    return {
      code: "AI_CANCELLED",
      provider: "gemini",
      retryable: false,
      message: "AI request was cancelled.",
    };
  }
  if (anyErr?.aiCode === "AI_TIMEOUT") {
    return {
      code: "AI_TIMEOUT",
      provider: "gemini",
      retryable: true,
      message: "Gemini API request timed out.",
    };
  }
  if (anyErr?.aiCode === "AI_RESPONSE_TOO_LARGE") {
    return {
      code: "AI_RESPONSE_TOO_LARGE",
      provider: "gemini",
      retryable: false,
      message: `Gemini API response exceeded the ${MAX_AI_RESPONSE_BYTES}-byte safety limit.`,
    };
  }
  if (anyErr?.aiCode === "AI_MALFORMED_RESPONSE") {
    return {
      code: "AI_MALFORMED_RESPONSE",
      provider: "gemini",
      retryable: false,
      message: sanitizeErrorMessage(
        anyErr.message || "Malformed response from Gemini API.",
        sensitiveValues
      ),
    };
  }
  if (anyErr?.aiCode === "AI_PROVIDER_UNAVAILABLE") {
    return {
      code: "AI_PROVIDER_UNAVAILABLE",
      provider: "gemini",
      retryable: false,
      message: sanitizeErrorMessage(
        anyErr.message || "AI provider unavailable.",
        sensitiveValues
      ),
    };
  }

  const sysCode = typeof anyErr?.code === "string" ? anyErr.code.toUpperCase() : "";
  if (TLS_ERROR_CODES.has(sysCode) || sysCode.startsWith("ERR_TLS_")) {
    return {
      code: "AI_NETWORK_ERROR",
      provider: "gemini",
      retryable: false,
      message: `TLS certificate verification failed while connecting to Gemini (${sysCode}).`,
    };
  }

  return {
    code: "AI_NETWORK_ERROR",
    provider: "gemini",
    retryable: true,
    message: sanitizeErrorMessage(
      sysCode
        ? `Network error while contacting Gemini (${sysCode}).`
        : "Network error while contacting Gemini.",
      sensitiveValues
    ),
  };
}

function parseGeminiModelRecord(raw: unknown): AiModelMetadata | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return undefined;
  }
  const obj = raw as Record<string, unknown>;
  const normalized = normalizeGeminiModelId(obj.name);
  if (!normalized.valid) {
    return undefined;
  }
  if (!Array.isArray(obj.supportedGenerationMethods)) {
    return undefined;
  }
  const methods = obj.supportedGenerationMethods
    .filter((m): m is string => typeof m === "string" && m.trim().length > 0)
    .slice(0, 32);

  const supportsGenerateContent = methods.includes("generateContent");
  const displayName =
    typeof obj.displayName === "string" && obj.displayName.trim()
      ? obj.displayName.trim().slice(0, 128)
      : normalized.modelId;

  const description =
    typeof obj.description === "string" && obj.description.trim()
      ? obj.description.trim().slice(0, 512)
      : undefined;

  const inputTokenLimit =
    typeof obj.inputTokenLimit === "number" &&
    Number.isInteger(obj.inputTokenLimit) &&
    obj.inputTokenLimit > 0
      ? obj.inputTokenLimit
      : undefined;

  const outputTokenLimit =
    typeof obj.outputTokenLimit === "number" &&
    Number.isInteger(obj.outputTokenLimit) &&
    obj.outputTokenLimit > 0
      ? obj.outputTokenLimit
      : undefined;

  return {
    id: normalized.modelId,
    displayName,
    description,
    supportedGenerationMethods: methods,
    inputTokenLimit,
    outputTokenLimit,
    supportsGenerateContent,
    metadataVerifiedOnly: true,
  };
}

/**
 * Isolated HTTPS-only Google Gemini provider using BYOK SecretStorage credentials.
 * Completely independent from `LoopbackHttpExecutor` and never modifies tests/scores.
 */
export class GeminiAiProvider implements AiProvider {
  public readonly providerId = "gemini" as const;

  private readonly transport: AiHttpsRequestExecutor;

  constructor(
    private readonly deps: {
      credentialService: AiCredentialService;
      securityContext?: AiSecurityContext;
      transportOverride?: AiHttpsRequestExecutor;
      httpsRequestOverride?: typeof https.request;
    }
  ) {
    this.transport =
      deps.transportOverride ??
      ((opts, body, timeout, signal) =>
        executeNativeHttpsRequest(
          opts,
          body,
          timeout,
          signal,
          deps.httpsRequestOverride
        ));
  }

  private clampTimeout(timeoutMs?: number): number {
    if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs)) {
      return DEFAULT_AI_TIMEOUT_MS;
    }
    return Math.min(MAX_AI_TIMEOUT_MS, Math.max(MIN_AI_TIMEOUT_MS, Math.floor(timeoutMs)));
  }

  private checkWorkspaceTrust(): AiProviderError | undefined {
    if (this.deps.securityContext && !this.deps.securityContext.isWorkspaceTrusted()) {
      return {
        code: "AI_ACCESS_DENIED",
        provider: "gemini",
        retryable: false,
        message: "External AI provider requests are blocked in Restricted Mode.",
      };
    }
    return undefined;
  }

  private async dispatchJsonRequest(params: {
    pathWithQuery: string;
    method: "GET" | "POST";
    bodyObject?: Record<string, unknown>;
    timeoutMs?: number;
    signal?: AbortSignal;
  }): Promise<
    | { ok: true; statusCode: number; json: unknown; latencyMs: number }
    | { ok: false; error: AiProviderError }
  > {
    const trustError = this.checkWorkspaceTrust();
    if (trustError) {
      return { ok: false, error: trustError };
    }

    if (params.signal?.aborted) {
      return {
        ok: false,
        error: {
          code: "AI_CANCELLED",
          provider: "gemini",
          retryable: false,
          message: "AI request was cancelled before dispatch.",
        },
      };
    }

    const apiKey = await this.deps.credentialService.getApiKey("gemini");
    if (!apiKey) {
      return {
        ok: false,
        error: {
          code: "AI_KEY_MISSING",
          provider: "gemini",
          retryable: false,
          message: "No Gemini API key is configured in VS Code SecretStorage.",
        },
      };
    }

    const composedUrl = `${GEMINI_API_ORIGIN}${params.pathWithQuery}`;
    const urlCheck = validateGeminiDestinationUrl(composedUrl);
    if (!urlCheck.valid) {
      return {
        ok: false,
        error: {
          code: "AI_ACCESS_DENIED",
          provider: "gemini",
          retryable: false,
          message: urlCheck.reason,
        },
      };
    }

    let bodyBuffer: Buffer | undefined;
    const headers: Record<string, string> = {
      Accept: "application/json",
      "Accept-Encoding": "identity",
      "x-goog-api-key": apiKey,
      "User-Agent": "Reqly-VSCode-Extension/0.1",
    };

    if (params.method === "POST") {
      const jsonString = JSON.stringify(params.bodyObject ?? {});
      bodyBuffer = Buffer.from(jsonString, "utf8");
      if (bodyBuffer.length > MAX_AI_REQUEST_BYTES) {
        return {
          ok: false,
          error: {
            code: "AI_MALFORMED_RESPONSE",
            provider: "gemini",
            retryable: false,
            message: `AI request payload exceeds ${MAX_AI_REQUEST_BYTES}-byte safety cap.`,
          },
        };
      }
      headers["Content-Type"] = "application/json; charset=utf-8";
      headers["Content-Length"] = String(bodyBuffer.length);
    }

    const timeoutMs = this.clampTimeout(params.timeoutMs);
    const startMs = Date.now();

    let rawRes: AiTransportResponse;
    try {
      rawRes = await this.transport(
        {
          protocol: "https:",
          hostname: GEMINI_API_HOSTNAME,
          port: GEMINI_API_PORT,
          path: `${urlCheck.url.pathname}${urlCheck.url.search}`,
          method: params.method,
          headers,
          rejectUnauthorized: true,
          servername: GEMINI_API_HOSTNAME,
          agent: false,
        },
        bodyBuffer,
        timeoutMs,
        params.signal
      );
    } catch (err: unknown) {
      return {
        ok: false,
        error: classifyCaughtTransportError(err, [apiKey]),
      };
    }

    const latencyMs = Math.max(0, Date.now() - startMs);
    const bodyText = rawRes.bodyBuffer.toString("utf8");

    if (rawRes.statusCode >= 300 && rawRes.statusCode < 400) {
      return {
        ok: false,
        error: {
          code: "AI_PROVIDER_UNAVAILABLE",
          provider: "gemini",
          httpStatus: rawRes.statusCode,
          retryable: false,
          message: "Redirect responses from AI provider endpoints are rejected.",
        },
      };
    }

    if (rawRes.statusCode < 200 || rawRes.statusCode >= 300) {
      return {
        ok: false,
        error: classifyProviderErrorResponse(
          rawRes.statusCode,
          bodyText,
          rawRes.headers,
          [apiKey]
        ),
      };
    }

    if (!bodyText.trim()) {
      return {
        ok: false,
        error: {
          code: "AI_MALFORMED_RESPONSE",
          provider: "gemini",
          httpStatus: rawRes.statusCode,
          retryable: false,
          message: "Gemini returned an empty response body.",
        },
      };
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(bodyText);
    } catch {
      return {
        ok: false,
        error: {
          code: "AI_MALFORMED_RESPONSE",
          provider: "gemini",
          httpStatus: rawRes.statusCode,
          retryable: false,
          message: "Gemini returned malformed JSON.",
        },
      };
    }

    return { ok: true, statusCode: rawRes.statusCode, json: parsedJson, latencyMs };
  }

  public async listModels(options?: {
    signal?: AbortSignal;
    timeoutMs?: number;
    maxModels?: number;
  }): Promise<
    | { ok: true; models: AiModelMetadata[] }
    | { ok: false; error: AiProviderError }
  > {
    const maxModels = Math.min(
      MAX_RETAINED_MODELS,
      Math.max(1, Math.floor(options?.maxModels ?? MAX_RETAINED_MODELS))
    );
    const models: AiModelMetadata[] = [];
    const seenIds = new Set<string>();
    const seenTokens = new Set<string>();
    let pageToken: string | undefined;

    for (let page = 0; page < MAX_MODEL_PAGES && models.length < maxModels; page++) {
      const qs = new URLSearchParams({ pageSize: "50" });
      if (pageToken) {
        qs.set("pageToken", pageToken);
      }
      const res = await this.dispatchJsonRequest({
        pathWithQuery: `/v1beta/models?${qs.toString()}`,
        method: "GET",
        timeoutMs: options?.timeoutMs,
        signal: options?.signal,
      });
      if (!res.ok) {
        return res;
      }

      if (!res.json || typeof res.json !== "object" || Array.isArray(res.json)) {
        return {
          ok: false,
          error: {
            code: "AI_MALFORMED_RESPONSE",
            provider: "gemini",
            retryable: false,
            message: "Gemini models response has an unexpected structure.",
          },
        };
      }

      const payload = res.json as Record<string, unknown>;
      if (payload.models !== undefined && !Array.isArray(payload.models)) {
        return {
          ok: false,
          error: {
            code: "AI_MALFORMED_RESPONSE",
            provider: "gemini",
            retryable: false,
            message: "Gemini models list field is not an array.",
          },
        };
      }

      for (const rawModel of (payload.models as unknown[]) ?? []) {
        const parsed = parseGeminiModelRecord(rawModel);
        if (!parsed || !parsed.supportsGenerateContent) {
          continue;
        }
        if (!seenIds.has(parsed.id)) {
          seenIds.add(parsed.id);
          models.push(parsed);
          if (models.length >= maxModels) break;
        }
      }

      const nextToken =
        typeof payload.nextPageToken === "string" && payload.nextPageToken.trim()
          ? payload.nextPageToken.trim()
          : undefined;
      if (
        !nextToken ||
        seenTokens.has(nextToken) ||
        !SAFE_PAGE_TOKEN_PATTERN.test(nextToken)
      ) {
        break;
      }
      seenTokens.add(nextToken);
      pageToken = nextToken;
    }

    return { ok: true, models };
  }

  public async verifyModel(
    rawModel: string,
    options?: {
      signal?: AbortSignal;
      timeoutMs?: number;
    }
  ): Promise<AiModelVerificationResult> {
    const modelCheck = normalizeGeminiModelId(rawModel);
    if (!modelCheck.valid) {
      return {
        provider: "gemini",
        model: String(rawModel ?? "").slice(0, 100),
        status: "invalid",
        error: {
          code: "AI_MODEL_UNSUPPORTED",
          provider: "gemini",
          retryable: false,
          message: modelCheck.reason,
        },
      };
    }

    const res = await this.dispatchJsonRequest({
      pathWithQuery: `/v1beta/models/${encodeURIComponent(modelCheck.modelId)}`,
      method: "GET",
      timeoutMs: options?.timeoutMs,
      signal: options?.signal,
    });

    const isSelected =
      this.deps.credentialService.getSelectedModel("gemini") === modelCheck.modelId;

    if (!res.ok) {
      if (isSelected) {
        this.deps.credentialService.markModelVerification(
          "gemini",
          res.error.code === "AI_MODEL_UNSUPPORTED" ? "invalid" : "unverified"
        );
      }
      return {
        provider: "gemini",
        model: modelCheck.modelId,
        status: res.error.code === "AI_MODEL_UNSUPPORTED" ? "invalid" : "unverified",
        error: res.error,
      };
    }

    const parsed = parseGeminiModelRecord(res.json);
    if (!parsed) {
      if (isSelected) {
        this.deps.credentialService.markModelVerification("gemini", "invalid");
      }
      return {
        provider: "gemini",
        model: modelCheck.modelId,
        status: "invalid",
        error: {
          code: "AI_MALFORMED_RESPONSE",
          provider: "gemini",
          retryable: false,
          message: "Gemini returned invalid model metadata.",
        },
      };
    }

    if (!parsed.supportsGenerateContent) {
      if (isSelected) {
        this.deps.credentialService.markModelVerification("gemini", "invalid");
      }
      return {
        provider: "gemini",
        model: parsed.id,
        status: "invalid",
        modelMetadata: parsed,
        error: {
          code: "AI_MODEL_UNSUPPORTED",
          provider: "gemini",
          retryable: false,
          message: `Model "${parsed.id}" does not support generateContent.`,
        },
      };
    }

    const verifiedAt = new Date().toISOString();
    if (isSelected) {
      this.deps.credentialService.markModelVerification("gemini", "verified", {
        verifiedAt,
      });
    }

    return {
      provider: "gemini",
      model: parsed.id,
      status: "verified",
      verifiedAt,
      modelMetadata: parsed,
    };
  }

  public async generateContent(
    request: AiProviderRequest
  ): Promise<
    | { ok: true; response: AiProviderResponse }
    | { ok: false; error: AiProviderError }
  > {
    const modelCheck = normalizeGeminiModelId(request.model);
    if (!modelCheck.valid) {
      return {
        ok: false,
        error: {
          code: "AI_MODEL_UNSUPPORTED",
          provider: "gemini",
          retryable: false,
          message: modelCheck.reason,
        },
      };
    }

    const sysInstruction = String(request.systemInstruction ?? "").trim();
    const promptText = String(request.prompt ?? "").trim();
    if (!promptText) {
      return {
        ok: false,
        error: {
          code: "AI_MALFORMED_RESPONSE",
          provider: "gemini",
          retryable: false,
          message: "Prompt text cannot be empty.",
        },
      };
    }
    if (
      sysInstruction.length > MAX_SYSTEM_INSTRUCTION_CHARS ||
      promptText.length > MAX_PROMPT_CHARS
    ) {
      return {
        ok: false,
        error: {
          code: "AI_MALFORMED_RESPONSE",
          provider: "gemini",
          retryable: false,
          message: "AI prompt or system instruction exceeds bounded size limits.",
        },
      };
    }

    const temperature =
      typeof request.temperature === "number" && Number.isFinite(request.temperature)
        ? Math.min(1, Math.max(0, request.temperature))
        : 0.2;
    const maxOutputTokens =
      typeof request.maxOutputTokens === "number" &&
      Number.isInteger(request.maxOutputTokens)
        ? Math.min(8192, Math.max(64, request.maxOutputTokens))
        : 4096;

    const generationConfig: Record<string, unknown> = {
      temperature,
      maxOutputTokens,
    };
    if (request.responseMimeType === "application/json") {
      generationConfig.responseMimeType = "application/json";
    }
    if (request.responseSchema && typeof request.responseSchema === "object") {
      generationConfig.responseSchema = request.responseSchema;
    }

    const bodyObject: Record<string, unknown> = {
      contents: [{ role: "user", parts: [{ text: promptText }] }],
      generationConfig,
    };
    if (sysInstruction.length > 0) {
      bodyObject.systemInstruction = {
        parts: [{ text: sysInstruction }],
      };
    }

    const res = await this.dispatchJsonRequest({
      pathWithQuery: `/v1beta/models/${encodeURIComponent(
        modelCheck.modelId
      )}:generateContent`,
      method: "POST",
      bodyObject,
      timeoutMs: request.timeoutMs,
      signal: request.signal,
    });

    if (!res.ok) {
      return res;
    }

    if (!res.json || typeof res.json !== "object" || Array.isArray(res.json)) {
      return {
        ok: false,
        error: {
          code: "AI_MALFORMED_RESPONSE",
          provider: "gemini",
          retryable: false,
          message: "Gemini returned an unexpected response shape.",
        },
      };
    }

    const payload = res.json as Record<string, unknown>;
    const candidates = Array.isArray(payload.candidates) ? payload.candidates : [];
    const first = candidates[0] as Record<string, unknown> | undefined;
    const content =
      first && typeof first.content === "object"
        ? (first.content as Record<string, unknown>)
        : undefined;
    const parts = Array.isArray(content?.parts) ? content.parts : [];
    const textChunks: string[] = [];
    for (const part of parts) {
      if (part && typeof part === "object" && typeof (part as { text?: unknown }).text === "string") {
        textChunks.push((part as { text: string }).text);
      }
    }
    const text = textChunks.join("").trim();
    if (!text) {
      return {
        ok: false,
        error: {
          code: "AI_MALFORMED_RESPONSE",
          provider: "gemini",
          retryable: false,
          message: "Gemini returned no text candidates.",
        },
      };
    }

    const usageRaw =
      payload.usageMetadata && typeof payload.usageMetadata === "object"
        ? (payload.usageMetadata as Record<string, unknown>)
        : undefined;

    return {
      ok: true,
      response: {
        provider: "gemini",
        model: modelCheck.modelId,
        text,
        finishReason:
          typeof first?.finishReason === "string"
            ? first.finishReason.slice(0, 64)
            : undefined,
        usageMetadata: usageRaw
          ? {
              promptTokenCount:
                typeof usageRaw.promptTokenCount === "number"
                  ? usageRaw.promptTokenCount
                  : undefined,
              candidatesTokenCount:
                typeof usageRaw.candidatesTokenCount === "number"
                  ? usageRaw.candidatesTokenCount
                  : undefined,
              totalTokenCount:
                typeof usageRaw.totalTokenCount === "number"
                  ? usageRaw.totalTokenCount
                  : undefined,
            }
          : undefined,
        latencyMs: res.latencyMs,
      },
    };
  }
}
