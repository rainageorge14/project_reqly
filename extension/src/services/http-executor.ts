import * as http from "node:http";
import * as https from "node:https";
import * as net from "node:net";
import type * as stream from "node:stream";
import * as tls from "node:tls";
import {
  HttpMethod,
  HttpResponse,
  RequestConfiguration,
  RequestExecutionError,
  RequestExecutionErrorCode,
  STATE_CHANGING_METHODS,
} from "../types/api";
import { AuthResolver, sanitizeErrorMessage } from "./auth-resolver";
import {
  APPROVED_LOOPBACK_PEER_IPS,
  LOOPBACK_TRANSPORT_REQUIREMENTS,
  validateLoopbackUrl,
} from "./loopback-policy";
import { buildLoopbackHttpRequest } from "./request-builder";
import { RequestHistoryService } from "./request-history";

export const MAX_RESPONSE_BODY_BYTES = 2 * 1024 * 1024; // 2 MiB
export const MAX_RESPONSE_HEADER_BYTES = 16 * 1024; // 16 KB
export const MAX_CONCURRENT_REQUESTS = 3;

const SAFE_REQUEST_ID_PATTERN = /^[a-zA-Z0-9._:-]{1,128}$/;

/**
 * Injectable workspace trust + native modal confirmation boundary so HTTP
 * execution remains decoupled from `vscode` in standalone unit tests.
 */
export interface ExecutionSecurityContext {
  isWorkspaceTrusted(): boolean;
  confirmStateChangingRequest(prompt: {
    method: HttpMethod;
    sanitizedTarget: string;
    endpointId?: string;
  }): Promise<boolean>;
}

export interface ExecuteRequestOptions {
  requestId: string;
  config: RequestConfiguration;
  workspaceId: string;
  signal?: AbortSignal;
  /**
   * Optional trusted catalog template path/URL supplied by host controller for history labels.
   */
  trustedTemplateUrl?: string;
  /**
   * Host-only flag preventing automated test runs from polluting or evicting
   * manual request history entries. Defaults to `true` for manual execution.
   */
  recordInHistory?: boolean;
  /**
   * Optional CA certificates for controlled local HTTPS tests. Never weakens
   * `rejectUnauthorized` (TLS verification always remains strictly enabled).
   */
  trustedCa?: string | Buffer | Array<string | Buffer>;
  /**
   * Optional override used strictly to verify transport rejection paths against
   * non-loopback lookups in security unit tests.
   */
  customLookupOverride?: (
    hostname: string,
    options: number | { all?: boolean } | undefined,
    callback: (
      err: NodeJS.ErrnoException | null,
      address: string | Array<{ address: string; family: number }>,
      family?: number
    ) => void
  ) => void;
}

export type ExecuteRequestResult =
  | { ok: true; response: HttpResponse }
  | { ok: false; error: RequestExecutionError };

class PolicyViolationError extends Error {
  constructor(
    public readonly code: RequestExecutionErrorCode,
    message: string
  ) {
    super(message);
    this.name = "PolicyViolationError";
  }
}

export function normalizeRemoteIpAddress(remoteAddress: string | undefined): string | null {
  if (!remoteAddress) {
    return null;
  }
  const lower = remoteAddress.toLowerCase();
  if (lower.startsWith("::ffff:")) {
    return lower.slice("::ffff:".length);
  }
  return lower;
}

export function isApprovedLoopbackPeerIp(remoteAddress: string | undefined): boolean {
  const normalized = normalizeRemoteIpAddress(remoteAddress);
  return normalized !== null && APPROVED_LOOPBACK_PEER_IPS.has(normalized);
}

/**
 * Pinned loopback DNS lookup that never delegates `localhost` or IP literals to
 * external OS DNS resolution.
 */
export function pinnedLoopbackLookup(
  hostname: string,
  options: { all?: boolean } | number | undefined,
  callback: (
    err: NodeJS.ErrnoException | null,
    address: string | Array<{ address: string; family: number }>,
    family?: number
  ) => void
): void {
  const wantAll = typeof options === "object" && options !== null && Boolean(options.all);
  const lower = hostname.replace(/^\[|\]$/g, "").toLowerCase();

  if (lower === "127.0.0.1") {
    if (wantAll) {
      callback(null, [{ address: "127.0.0.1", family: 4 }]);
    } else {
      callback(null, "127.0.0.1", 4);
    }
    return;
  }

  if (lower === "::1") {
    if (wantAll) {
      callback(null, [{ address: "::1", family: 6 }]);
    } else {
      callback(null, "::1", 6);
    }
    return;
  }

  if (lower === "localhost") {
    if (wantAll) {
      callback(null, [
        { address: "127.0.0.1", family: 4 },
        { address: "::1", family: 6 },
      ]);
    } else {
      callback(null, "127.0.0.1", 4);
    }
    return;
  }

  callback(
    new PolicyViolationError(
      "POLICY_VIOLATION",
      `Blocked external DNS lookup for host "${hostname}".`
    ) as unknown as NodeJS.ErrnoException,
    ""
  );
}

function createLoopbackSocketAgent(input: {
  protocol: "http:" | "https:";
  expectedHostname: "localhost" | "127.0.0.1" | "[::1]";
  expectedPort: number;
  timeoutMs: number;
  activeSockets: Set<net.Socket>;
  trustedCa?: string | Buffer | Array<string | Buffer>;
  lookupFn: typeof pinnedLoopbackLookup;
}): http.Agent {
  const targetHost = input.expectedHostname.replace(/^\[|\]$/g, "");
  const servername = input.expectedHostname === "localhost" ? "localhost" : undefined;

  const connectAndVerify = (
    callback: (err: Error | null, socket: stream.Duplex) => void
  ): void => {
    let settled = false;
    const finishSocket = (err: Error | null, sock?: net.Socket): void => {
      if (settled) return;
      settled = true;
      callback(err, sock as stream.Duplex);
    };

    const guardedLookup: net.LookupFunction = (hostname, opts, cb) => {
      input.lookupFn(hostname, opts as number | { all?: boolean } | undefined, (err, address, family) => {
        if (err) {
          cb(err, "", 4);
          return;
        }
        if (Array.isArray(address)) {
          if (
            address.length === 0 ||
            address.some((entry) => !isApprovedLoopbackPeerIp(entry.address))
          ) {
            cb(
              new PolicyViolationError(
                "POLICY_VIOLATION",
                "Resolved address is outside the approved loopback IP range."
              ) as unknown as NodeJS.ErrnoException,
              []
            );
            return;
          }
          cb(null, address);
          return;
        }
        if (!isApprovedLoopbackPeerIp(address)) {
          cb(
            new PolicyViolationError(
              "POLICY_VIOLATION",
              `Resolved IP "${address}" is outside the approved loopback IP range.`
            ) as unknown as NodeJS.ErrnoException,
            ""
          );
          return;
        }
        cb(null, address, family);
      });
    };

    const tcpSocket = net.connect({
      host: targetHost,
      port: input.expectedPort,
      autoSelectFamily: true,
      noDelay: true,
      lookup: guardedLookup,
    });
    input.activeSockets.add(tcpSocket);

    const onTcpError = (err: Error): void => {
      tcpSocket.destroy();
      finishSocket(err);
    };
    tcpSocket.once("error", onTcpError);

    tcpSocket.once("connect", () => {
      tcpSocket.removeListener("error", onTcpError);

      // Verify actual connected peer IP BEFORE transmitting TLS ClientHello or HTTP bytes
      if (!isApprovedLoopbackPeerIp(tcpSocket.remoteAddress)) {
        const peer = tcpSocket.remoteAddress ?? "unknown";
        tcpSocket.destroy();
        finishSocket(
          new PolicyViolationError(
            "POLICY_VIOLATION",
            `Connected peer address "${peer}" is not an approved loopback address.`
          )
        );
        return;
      }

      if (input.protocol === "http:") {
        finishSocket(null, tcpSocket);
        return;
      }

      // Upgrade verified loopback TCP socket to TLS with strict certificate + hostname/IP identity verification
      const tlsSocket = tls.connect({
        socket: tcpSocket,
        host: targetHost,
        servername,
        rejectUnauthorized: LOOPBACK_TRANSPORT_REQUIREMENTS.rejectUnauthorized,
        ca: input.trustedCa,
        checkServerIdentity: (_host, cert) =>
          tls.checkServerIdentity(targetHost, cert),
      });
      input.activeSockets.add(tlsSocket);

      const onTlsError = (err: Error): void => {
        tlsSocket.destroy();
        tcpSocket.destroy();
        finishSocket(err);
      };
      tlsSocket.once("error", onTlsError);

      tlsSocket.once("secureConnect", () => {
        tlsSocket.removeListener("error", onTlsError);
        if (!tlsSocket.authorized) {
          const reason = String(tlsSocket.authorizationError || "Certificate verification failed");
          tlsSocket.destroy();
          tcpSocket.destroy();
          finishSocket(new PolicyViolationError("TLS_ERROR", `TLS verification failed: ${reason}`));
          return;
        }
        finishSocket(null, tlsSocket);
      });
    });
  };

  if (input.protocol === "https:") {
    class LoopbackHttpsAgent extends https.Agent {
      override createConnection(
        _options: https.RequestOptions,
        callback?: (err: Error | null, socket: stream.Duplex) => void
      ): stream.Duplex | null | undefined {
        if (callback) {
          connectAndVerify(callback);
        }
        return undefined;
      }
    }
    return new LoopbackHttpsAgent({
      keepAlive: false,
      maxSockets: 1,
      timeout: input.timeoutMs,
      rejectUnauthorized: true,
    });
  }

  class LoopbackHttpAgent extends http.Agent {
    override createConnection(
      _options: http.ClientRequestArgs,
      callback?: (err: Error | null, socket: stream.Duplex) => void
    ): stream.Duplex | null | undefined {
      if (callback) {
        connectAndVerify(callback);
      }
      return undefined;
    }
  }

  return new LoopbackHttpAgent({
    keepAlive: false,
    maxSockets: 1,
    timeout: input.timeoutMs,
  });
}

function normalizeResponseHeaders(
  rawHeaders: http.IncomingHttpHeaders
): Record<string, string> {
  const normalized: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawHeaders)) {
    if (v === undefined) continue;
    normalized[k] = Array.isArray(v) ? v.join(", ") : v;
  }
  return normalized;
}

function isBinaryContentType(contentType: string, buf: Buffer): boolean {
  const lower = contentType.toLowerCase();
  if (
    lower.startsWith("image/") ||
    lower.startsWith("audio/") ||
    lower.startsWith("video/") ||
    lower.includes("application/octet-stream") ||
    lower.includes("application/pdf") ||
    lower.includes("application/zip")
  ) {
    return true;
  }
  // NUL bytes indicate binary payload
  return buf.includes(0);
}

function formatResponsePayload(
  method: HttpMethod,
  status: number,
  headers: Record<string, string>,
  rawBuffer: Buffer
): {
  bodyText: string;
  formattedJson?: string;
  isJson: boolean;
  contentType: string;
} {
  const contentType = headers["content-type"] || "text/plain";

  if (method === "HEAD" || status === 204 || status === 304 || rawBuffer.length === 0) {
    return {
      bodyText: "",
      isJson: false,
      contentType,
    };
  }

  if (isBinaryContentType(contentType, rawBuffer)) {
    return {
      bodyText: `[Binary content (${contentType}; ${rawBuffer.length} bytes)]`,
      isJson: false,
      contentType,
    };
  }

  // Decode strictly as inert UTF-8 text (never executed or rendered as HTML)
  const bodyText = rawBuffer.toString("utf8");
  const lowerCt = contentType.toLowerCase();
  const looksJson =
    lowerCt.includes("application/json") ||
    lowerCt.includes("+json") ||
    bodyText.trimStart().startsWith("{") ||
    bodyText.trimStart().startsWith("[");

  if (looksJson) {
    try {
      const parsed = JSON.parse(bodyText);
      return {
        bodyText,
        formattedJson: JSON.stringify(parsed, null, 2),
        isJson: true,
        contentType,
      };
    } catch {
      return {
        bodyText,
        isJson: false,
        contentType,
      };
    }
  }

  return {
    bodyText,
    isJson: false,
    contentType,
  };
}

function classifyTransportError(
  err: unknown,
  secrets: readonly string[]
): { code: RequestExecutionErrorCode; message: string } {
  if (err instanceof PolicyViolationError) {
    return {
      code: err.code,
      message: sanitizeErrorMessage(err.message, secrets),
    };
  }

  const nodeErr = err as NodeJS.ErrnoException & { code?: string };
  const rawCode = nodeErr?.code || "";
  const rawMsg =
    err instanceof Error ? err.message : "Unexpected HTTP transport error.";

  if (rawCode === "ECONNREFUSED") {
    return {
      code: "CONNECTION_REFUSED",
      message: "Connection refused by local target server.",
    };
  }
  if (rawCode === "ECONNRESET" || rawCode === "EPIPE") {
    return {
      code: "CONNECTION_RESET",
      message: "Connection was reset by local server.",
    };
  }
  if (rawCode === "ETIMEDOUT") {
    return {
      code: "TIMEOUT",
      message: "Local HTTP request timed out.",
    };
  }
  if (rawCode === "ENOTFOUND" || rawCode === "EAI_AGAIN") {
    return {
      code: "DNS_ERROR",
      message: sanitizeErrorMessage(`Address resolution error: ${rawMsg}`, secrets),
    };
  }
  if (
    rawCode.startsWith("ERR_TLS_") ||
    rawCode === "DEPTH_ZERO_SELF_SIGNED_CERT" ||
    rawCode === "SELF_SIGNED_CERT_IN_CHAIN" ||
    rawCode === "UNABLE_TO_VERIFY_LEAF_SIGNATURE" ||
    rawCode === "CERT_HAS_EXPIRED" ||
    rawMsg.toLowerCase().includes("certificate")
  ) {
    return {
      code: "TLS_ERROR",
      message: sanitizeErrorMessage(`TLS certificate verification failed: ${rawMsg}`, secrets),
    };
  }
  if (rawCode === "HPE_HEADER_OVERFLOW") {
    return {
      code: "RESPONSE_ERROR",
      message: "Response headers exceeded maximum allowed size.",
    };
  }

  return {
    code: "NETWORK_ERROR",
    message: sanitizeErrorMessage(rawMsg, secrets),
  };
}

/**
 * Extension-host HTTP execution engine restricted to verified loopback destinations.
 *
 * Note: GET, HEAD, and OPTIONS are conventionally safe HTTP methods, though
 * non-conformant local development servers may still perform side effects.
 * State-changing methods (POST, PUT, PATCH, DELETE) always require native user
 * confirmation before every execution with no session-wide bypass.
 */
export class LoopbackHttpExecutor {
  private activeRequestsCount = 0;
  private readonly maxConcurrentRequests: number;
  private readonly maxResponseBodyBytes: number;

  constructor(
    private readonly deps: {
      securityContext: ExecutionSecurityContext;
      authResolver: AuthResolver;
      historyService?: RequestHistoryService;
      maxConcurrentRequests?: number;
      maxResponseBodyBytes?: number;
    }
  ) {
    this.maxConcurrentRequests =
      deps.maxConcurrentRequests ?? MAX_CONCURRENT_REQUESTS;
    this.maxResponseBodyBytes =
      deps.maxResponseBodyBytes ?? MAX_RESPONSE_BODY_BYTES;
  }

  public getActiveCount(): number {
    return this.activeRequestsCount;
  }

  private async tryRecordHistory(
    workspaceId: string,
    payload: Parameters<RequestHistoryService["recordEntry"]>[1],
    recordInHistory = true
  ): Promise<void> {
    if (!recordInHistory || !this.deps.historyService) {
      return;
    }
    try {
      await this.deps.historyService.recordEntry(workspaceId, payload);
    } catch {
      // History failures must never discard successful HTTP responses
    }
  }

  public async execute(options: ExecuteRequestOptions): Promise<ExecuteRequestResult> {
    const { requestId, config, workspaceId, signal } = options;

    if (!requestId || !SAFE_REQUEST_ID_PATTERN.test(requestId)) {
      return {
        ok: false,
        error: {
          requestId: requestId || "invalid",
          code: "INVALID_REQUEST",
          message: "Invalid request identifier.",
          cancelled: false,
        },
      };
    }

    // 1. Enforce VS Code Workspace Trust before processing or prompting
    if (!this.deps.securityContext.isWorkspaceTrusted()) {
      return {
        ok: false,
        error: {
          requestId,
          code: "UNTRUSTED_WORKSPACE",
          message: "Request execution is disabled in untrusted workspaces.",
          cancelled: false,
        },
      };
    }

    if (signal?.aborted) {
      return {
        ok: false,
        error: {
          requestId,
          code: "ABORTED",
          message: "Request was cancelled before execution.",
          cancelled: true,
        },
      };
    }

    // 2. Validate & compose loopback request
    const builtResult = buildLoopbackHttpRequest(config);
    if (!builtResult.ok) {
      await this.tryRecordHistory(
        workspaceId,
        {
          id: requestId,
          method: config.method,
          sanitizedTemplateUrl: `${config.baseUrl}${config.path}`,
          endpointId: config.endpointId,
          status: null,
          statusText: builtResult.code,
          latencyMs: null,
          sizeBytes: null,
          error: builtResult.message,
          hadAuth: config.auth.type !== "none",
          headersRedacted: config.headers.filter((h) => h.enabled).length,
          queryParamsRedacted: config.queryParams.filter((q) => q.enabled).length,
        },
        options.recordInHistory
      );
      return {
        ok: false,
        error: {
          requestId,
          code: builtResult.code,
          message: builtResult.message,
          cancelled: false,
        },
      };
    }

    const built = builtResult.request;

    const historyUrl =
      options.trustedTemplateUrl ?? built.sanitizedTemplateUrl;
    const hasTrustedTemplate = Boolean(
      options.trustedTemplateUrl || built.endpointId
    );

    // 3. Require explicit per-request confirmation for state-changing HTTP methods
    if (STATE_CHANGING_METHODS.has(built.method)) {
      let confirmed = false;
      try {
        confirmed = await this.deps.securityContext.confirmStateChangingRequest({
          method: built.method,
          sanitizedTarget: built.sanitizedTemplateUrl,
          endpointId: built.endpointId,
        });
      } catch {
        confirmed = false;
      }

      if (!confirmed) {
        await this.tryRecordHistory(
          workspaceId,
          {
            id: requestId,
            method: built.method,
            sanitizedTemplateUrl: historyUrl,
            hasTrustedTemplate,
            endpointId: built.endpointId,
            status: null,
            statusText: "USER_CANCELLED",
            latencyMs: null,
            sizeBytes: null,
            error: "User declined state-changing request confirmation.",
            hadAuth: built.auth.type !== "none",
            headersRedacted: built.redactedSummaryBase.headersCount,
            queryParamsRedacted: built.redactedSummaryBase.queryParamsCount,
          },
          options.recordInHistory
        );
        return {
          ok: false,
          error: {
            requestId,
            code: "USER_CANCELLED",
            message: `${built.method} request confirmation was declined.`,
            cancelled: true,
          },
        };
      }
    }

    if (signal?.aborted) {
      return {
        ok: false,
        error: {
          requestId,
          code: "ABORTED",
          message: "Request was cancelled.",
          cancelled: true,
        },
      };
    }

    // 4. Resolve stored secrets strictly in extension host bound to target origin/port
    const authRes = await this.deps.authResolver.resolve({
      auth: built.auth,
      customHeaders: built.enabledHeaders,
      customQueryParams: built.enabledQueryParams,
      targetOrigin: built.url.origin,
    });
    if (!authRes.ok) {
      await this.tryRecordHistory(
        workspaceId,
        {
          id: requestId,
          method: built.method,
          sanitizedTemplateUrl: built.sanitizedTemplateUrl,
          endpointId: built.endpointId,
          status: null,
          statusText: authRes.code,
          latencyMs: null,
          sizeBytes: null,
          error: authRes.message,
          hadAuth: built.auth.type !== "none",
          headersRedacted: built.redactedSummaryBase.headersCount,
          queryParamsRedacted: built.redactedSummaryBase.queryParamsCount,
        },
        options.recordInHistory
      );
      return {
        ok: false,
        error: {
          requestId,
          code: authRes.code,
          message: authRes.message,
          cancelled: false,
        },
      };
    }

    const resolvedAuth = authRes.auth;
    const dispatchUrl = new URL(built.normalizedUrl);
    const dispatchHeaders: Record<string, string> = {
      ...built.headersRecord,
      "Accept-Encoding": "identity",
    };

    if (resolvedAuth.header) {
      dispatchHeaders[resolvedAuth.header.name] = resolvedAuth.header.value;
    }
    if (resolvedAuth.queryParam) {
      dispatchUrl.searchParams.append(
        resolvedAuth.queryParam.name,
        resolvedAuth.queryParam.value
      );
    }
    if (built.bodyBuffer) {
      dispatchHeaders["Content-Length"] = String(built.bodyBuffer.length);
    }

    // 5. Revalidate workspace trust, cancellation, AND final destination URL
    //    immediately before acquiring a concurrency slot and opening sockets
    //    (after all asynchronous confirmation and SecretStorage waits).
    if (!this.deps.securityContext.isWorkspaceTrusted()) {
      return {
        ok: false,
        error: {
          requestId,
          code: "UNTRUSTED_WORKSPACE",
          message:
            "Workspace trust check failed immediately before network dispatch.",
          cancelled: false,
        },
      };
    }

    if (signal?.aborted) {
      return {
        ok: false,
        error: {
          requestId,
          code: "ABORTED",
          message: "Request was cancelled before network dispatch.",
          cancelled: true,
        },
      };
    }

    const finalPolicyCheck = validateLoopbackUrl(dispatchUrl.toString(), {
      allowQueryAndHash: true,
    });
    if (
      !finalPolicyCheck.valid ||
      !finalPolicyCheck.url ||
      !finalPolicyCheck.hostname ||
      !finalPolicyCheck.port
    ) {
      return {
        ok: false,
        error: {
          requestId,
          code: "POLICY_VIOLATION",
          message: sanitizeErrorMessage(
            finalPolicyCheck.error || "Dispatch URL failed loopback revalidation.",
            resolvedAuth.sensitiveValues
          ),
          cancelled: false,
        },
      };
    }

    if (this.activeRequestsCount >= this.maxConcurrentRequests) {
      const msg = `Maximum concurrency limit (${this.maxConcurrentRequests} active requests) reached.`;
      await this.tryRecordHistory(
        workspaceId,
        {
          id: requestId,
          method: built.method,
          sanitizedTemplateUrl: built.sanitizedTemplateUrl,
          endpointId: built.endpointId,
          status: null,
          statusText: "CONCURRENCY_LIMIT",
          latencyMs: null,
          sizeBytes: null,
          error: msg,
          hadAuth: resolvedAuth.hadAuth,
          headersRedacted:
            built.redactedSummaryBase.headersCount + (resolvedAuth.header ? 1 : 0),
          queryParamsRedacted:
            built.redactedSummaryBase.queryParamsCount +
            (resolvedAuth.queryParam ? 1 : 0),
          sensitiveValues: resolvedAuth.sensitiveValues,
        },
        options.recordInHistory
      );
      return {
        ok: false,
        error: {
          requestId,
          code: "CONCURRENCY_LIMIT",
          message: msg,
          cancelled: false,
        },
      };
    }

    // Acquire concurrency slot cleanly
    this.activeRequestsCount += 1;
    let slotReleased = false;
    const releaseSlot = (): void => {
      if (!slotReleased) {
        slotReleased = true;
        this.activeRequestsCount = Math.max(0, this.activeRequestsCount - 1);
      }
    };

    const startTime = Date.now();

    try {
      const result = await this.dispatchNativeHttp({
        requestId,
        method: built.method,
        url: finalPolicyCheck.url,
        hostname: finalPolicyCheck.hostname,
        port: finalPolicyCheck.port,
        headers: dispatchHeaders,
        bodyBuffer: built.bodyBuffer,
        timeoutMs: built.timeoutMs,
        signal,
        trustedCa: options.trustedCa,
        lookupFn: options.customLookupOverride ?? pinnedLoopbackLookup,
        sensitiveValues: resolvedAuth.sensitiveValues,
      });

      const latencyMs = Date.now() - startTime;
      if (result.ok) {
        await this.tryRecordHistory(
          workspaceId,
          {
            id: requestId,
            method: built.method,
            sanitizedTemplateUrl: historyUrl,
            hasTrustedTemplate,
            endpointId: built.endpointId,
            status: result.response.status,
            statusText: result.response.statusText,
            latencyMs: result.response.latencyMs,
            sizeBytes: result.response.sizeBytes,
            hadAuth: resolvedAuth.hadAuth,
            headersRedacted:
              built.redactedSummaryBase.headersCount + (resolvedAuth.header ? 1 : 0),
            queryParamsRedacted:
              built.redactedSummaryBase.queryParamsCount +
              (resolvedAuth.queryParam ? 1 : 0),
            sensitiveValues: resolvedAuth.sensitiveValues,
          },
          options.recordInHistory
        );
      } else {
        await this.tryRecordHistory(
          workspaceId,
          {
            id: requestId,
            method: built.method,
            sanitizedTemplateUrl: historyUrl,
            hasTrustedTemplate,
            endpointId: built.endpointId,
            status: null,
            statusText: result.error.code,
            latencyMs,
            sizeBytes: null,
            error: result.error.message,
            hadAuth: resolvedAuth.hadAuth,
            headersRedacted:
              built.redactedSummaryBase.headersCount + (resolvedAuth.header ? 1 : 0),
            queryParamsRedacted:
              built.redactedSummaryBase.queryParamsCount +
              (resolvedAuth.queryParam ? 1 : 0),
            sensitiveValues: resolvedAuth.sensitiveValues,
          },
          options.recordInHistory
        );
      }

      return result;
    } finally {
      releaseSlot();
    }
  }

  private dispatchNativeHttp(params: {
    requestId: string;
    method: HttpMethod;
    url: URL;
    hostname: "localhost" | "127.0.0.1" | "[::1]";
    port: number;
    headers: Record<string, string>;
    bodyBuffer?: Buffer;
    timeoutMs: number;
    signal?: AbortSignal;
    trustedCa?: string | Buffer | Array<string | Buffer>;
    lookupFn: typeof pinnedLoopbackLookup;
    sensitiveValues: readonly string[];
  }): Promise<ExecuteRequestResult> {
    return new Promise<ExecuteRequestResult>((resolve) => {
      const startNs = process.hrtime.bigint();
      const protocol = params.url.protocol as "http:" | "https:";
      const activeSockets = new Set<net.Socket>();
      const agent = createLoopbackSocketAgent({
        protocol,
        expectedHostname: params.hostname,
        expectedPort: params.port,
        timeoutMs: params.timeoutMs,
        activeSockets,
        trustedCa: params.trustedCa,
        lookupFn: params.lookupFn,
      });

      let settled = false;
      let timer: NodeJS.Timeout | undefined;
      let req: http.ClientRequest | undefined;
      let incomingRes: http.IncomingMessage | undefined;

      const destroyTransport = (): void => {
        if (incomingRes && !incomingRes.destroyed) {
          incomingRes.destroy();
        }
        if (req && !req.destroyed) {
          req.destroy();
        }
        for (const sock of activeSockets) {
          if (!sock.destroyed) {
            sock.destroy();
          }
        }
        activeSockets.clear();
        agent.destroy();
      };

      const onAbort = (): void => {
        finishError("ABORTED", "Request was cancelled by user or caller.", true);
      };

      const cleanup = (): void => {
        if (timer) {
          clearTimeout(timer);
          timer = undefined;
        }
        if (params.signal) {
          params.signal.removeEventListener("abort", onAbort);
        }
      };

      const elapsedMs = (): number =>
        Math.max(1, Math.round(Number(process.hrtime.bigint() - startNs) / 1_000_000));

      const finishError = (
        code: RequestExecutionErrorCode,
        message: string,
        cancelled: boolean
      ): void => {
        if (settled) return;
        settled = true;
        cleanup();
        destroyTransport();
        resolve({
          ok: false,
          error: {
            requestId: params.requestId,
            code,
            message: sanitizeErrorMessage(message, params.sensitiveValues),
            cancelled,
            latencyMs: elapsedMs(),
          },
        });
      };

      const finishSuccess = (response: HttpResponse): void => {
        if (settled) return;
        settled = true;
        cleanup();
        agent.destroy();
        activeSockets.clear();
        resolve({ ok: true, response });
      };

      if (params.signal) {
        if (params.signal.aborted) {
          finishError("ABORTED", "Request was cancelled before socket creation.", true);
          return;
        }
        params.signal.addEventListener("abort", onAbort, { once: true });
      }

      // Full lifecycle deadline covering DNS pinning, TCP/TLS handshake, headers & body stream
      timer = setTimeout(() => {
        finishError(
          "TIMEOUT",
          `Local HTTP request exceeded timeout of ${params.timeoutMs} ms.`,
          false
        );
      }, params.timeoutMs);

      const transportModule = protocol === "https:" ? https : http;
      const requestPath = `${params.url.pathname}${params.url.search}`;
      const unbracketedHost = params.hostname.replace(/^\[|\]$/g, "");

      const requestOptions: https.RequestOptions = {
        method: params.method,
        hostname: unbracketedHost,
        port: params.port,
        path: requestPath,
        headers: {
          ...params.headers,
          Host: params.url.host,
        },
        agent,
        maxHeaderSize: MAX_RESPONSE_HEADER_BYTES,
        rejectUnauthorized: true,
      };

      req = transportModule.request(requestOptions, (res) => {
        incomingRes = res;

        // Enforce identity encoding so compressed responses cannot bypass size limits
        const rawEncoding = res.headers["content-encoding"];
        if (rawEncoding) {
          const encodings = (Array.isArray(rawEncoding) ? rawEncoding.join(",") : rawEncoding)
            .split(",")
            .map((e) => e.trim().toLowerCase())
            .filter(Boolean);
          if (encodings.some((e) => e !== "identity")) {
            finishError(
              "UNSUPPORTED_ENCODING",
              `Unsupported response Content-Encoding "${encodings.join(", ")}".`,
              false
            );
            return;
          }
        }

        const chunks: Buffer[] = [];
        let totalBytes = 0;

        res.on("data", (chunk: Buffer | string) => {
          if (settled) return;
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          totalBytes += buf.length;

          if (totalBytes > this.maxResponseBodyBytes) {
            finishError(
              "RESPONSE_TOO_LARGE",
              `Response body exceeded maximum ${Math.round(
                this.maxResponseBodyBytes / (1024 * 1024)
              )} MiB size limit.`,
              false
            );
            return;
          }
          chunks.push(buf);
        });

        res.on("aborted", () => {
          finishError(
            "CONNECTION_RESET",
            "Response stream was aborted before completion.",
            false
          );
        });

        res.on("error", (err) => {
          const classified = classifyTransportError(err, params.sensitiveValues);
          finishError(classified.code, classified.message, false);
        });

        res.on("end", () => {
          if (settled) return;
          const status = res.statusCode ?? 0;
          const statusText = sanitizeErrorMessage(
            res.statusMessage || "",
            params.sensitiveValues
          );
          const headers = normalizeResponseHeaders(res.headers);
          const rawBuffer = Buffer.concat(chunks, totalBytes);
          const formatted = formatResponsePayload(
            params.method,
            status,
            headers,
            rawBuffer
          );

          const isRedirect = status >= 300 && status < 400;
          const rawLocation = headers["location"];

          finishSuccess({
            requestId: params.requestId,
            status,
            statusText,
            latencyMs: elapsedMs(),
            sizeBytes: rawBuffer.length,
            truncated: false,
            headers,
            contentType: formatted.contentType,
            bodyText: formatted.bodyText,
            formattedJson: formatted.formattedJson,
            isJson: formatted.isJson,
            redirected: isRedirect || undefined,
            redirectLocation:
              isRedirect && rawLocation
                ? sanitizeErrorMessage(rawLocation, params.sensitiveValues)
                : undefined,
          });
        });
      });

      req.on("error", (err) => {
        const classified = classifyTransportError(err, params.sensitiveValues);
        finishError(classified.code, classified.message, false);
      });

      if (params.bodyBuffer && params.bodyBuffer.length > 0) {
        req.write(params.bodyBuffer);
      }
      req.end();
    });
  }
}
