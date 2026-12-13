import * as dns from "node:dns/promises";
import * as http from "node:http";
import * as https from "node:https";
import {
  classifyIpAddress,
  DEFAULT_REQUEST_TIMEOUT_MS,
  DESTRUCTIVE_HTTP_METHODS,
  evaluateHttpMethodPolicy,
  extractSecretsFromUrl,
  isSensitiveHeaderName,
  MAX_REDIRECT_HOPS,
  MAX_REQUEST_TIMEOUT_MS,
  MAX_RESPONSE_SIZE_BYTES,
  OutboundExecutionAuthorization,
  parseIpv4ToUint32,
  sanitizeErrorMessage,
  validateRedirectUrlSyntax,
  validateTargetUrl,
} from "./security";

export interface DnsResolvedRecord {
  address: string;
  family: 4 | 6;
}

export type DnsLookupFn = (hostname: string) => Promise<DnsResolvedRecord[]>;

export type RedirectPolicy = "manual" | "reject" | "validate-and-follow";

export type OutboundRequestFactory = (
  protocol: "http:" | "https:",
  options: http.RequestOptions & https.RequestOptions,
  callback: (res: http.IncomingMessage) => void
) => http.ClientRequest;

export interface SafeOutboundHttpOptions {
  url: string;
  method: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  maxResponseBytes?: number;
  redirectPolicy?: RedirectPolicy;
  authorization?: OutboundExecutionAuthorization;
  secretsToScrub?: string[];
  /** Injectable lookup for unit testing DNS resolution & rebinding deterministically */
  lookupFn?: DnsLookupFn;
  /** Injectable transport factory for controlled local mock stream unit tests */
  requestFactory?: OutboundRequestFactory;
}

export interface SafeOutboundHttpResponse {
  status: number;
  headers: Record<string, string>;
  bodyText: string;
  bodyTruncated: boolean;
  bytesRead: number;
  resolvedIp: string;
  finalUrl: string;
  redirected: boolean;
}

async function defaultDnsLookup(hostname: string): Promise<DnsResolvedRecord[]> {
  const results = await dns.lookup(hostname, { all: true, verbatim: true });
  return results.map((r) => ({
    address: r.address,
    family: r.family === 6 ? 6 : 4,
  }));
}

/**
 * Resolves a hostname once via DNS and verifies EVERY returned address is public.
 * Prevents DNS-based SSRF and multi-record internal IP smuggling.
 */
export async function resolveAndValidateHostname(
  hostname: string,
  lookupFn: DnsLookupFn = defaultDnsLookup
): Promise<{
  primary: DnsResolvedRecord;
  all: DnsResolvedRecord[];
}> {
  const cleanHost = hostname.replace(/^\[|\]$/g, "").trim();

  // Direct IP literal — classify directly without OS DNS call
  if (parseIpv4ToUint32(cleanHost) !== null || cleanHost.includes(":")) {
    const check = classifyIpAddress(cleanHost);
    if (check.blocked || check.family === 0) {
      throw new Error(
        check.reason || `Target address "${hostname}" is blocked by SSRF policy.`
      );
    }
    const record: DnsResolvedRecord = { address: cleanHost, family: check.family };
    return { primary: record, all: [record] };
  }

  const records = await lookupFn(cleanHost);
  if (!records || records.length === 0) {
    throw new Error(`DNS lookup returned no addresses for "${cleanHost}".`);
  }

  for (const record of records) {
    const ipCheck = classifyIpAddress(record.address);
    if (ipCheck.blocked) {
      throw new Error(
        `DNS resolution for "${cleanHost}" yielded forbidden address ${record.address}: ${ipCheck.reason}`
      );
    }
  }

  return { primary: records[0], all: records };
}

/**
 * Performs a single IP-pinned HTTP(S) hop with streaming byte caps and strict timeout.
 * Pins TCP socket connection to `resolvedIp` (blocking DNS rebinding) and preserves
 * original `Host` header and TLS SNI (`servername`).
 */
function performSinglePinnedHop(params: {
  url: URL;
  method: string;
  headers: Record<string, string>;
  body?: string;
  resolvedIp: string;
  family: 4 | 6;
  timeoutMs: number;
  maxResponseBytes: number;
  requestFactory?: OutboundRequestFactory;
}): Promise<{
  status: number;
  headers: Record<string, string>;
  bodyText: string;
  bodyTruncated: boolean;
  bytesRead: number;
}> {
  return new Promise((resolve, reject) => {
    const {
      url,
      method,
      headers,
      body,
      resolvedIp,
      family,
      timeoutMs,
      maxResponseBytes,
      requestFactory,
    } = params;

    const protocol = url.protocol === "https:" ? "https:" : "http:";
    const defaultPort = protocol === "https:" ? 443 : 80;
    const port = url.port ? Number(url.port) : defaultPort;

    const outgoingHeaders: Record<string, string> = {
      ...headers,
      Host: url.host,
    };

    const bodyBuf =
      body !== undefined && method !== "GET" && method !== "HEAD"
        ? Buffer.from(body, "utf8")
        : undefined;
    if (bodyBuf && !outgoingHeaders["Content-Length"] && !outgoingHeaders["content-length"]) {
      outgoingHeaders["Content-Length"] = String(bodyBuf.byteLength);
    }

    const requestOptions: http.RequestOptions & https.RequestOptions = {
      protocol,
      host: resolvedIp,
      port,
      method,
      path: `${url.pathname}${url.search}`,
      headers: outgoingHeaders,
      agent: false,
      timeout: timeoutMs,
      // Pin lookup inside Node net/tls so socket never triggers a second DNS query
      lookup: (_h, _opts, cb) => {
        cb(null, resolvedIp, family);
      },
      ...(protocol === "https:"
        ? {
            servername: url.hostname,
            rejectUnauthorized: true,
          }
        : {}),
    };

    let settled = false;
    let activeRes: http.IncomingMessage | undefined;

    const finishReject = (err: unknown) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    const finishResolve = (val: {
      status: number;
      headers: Record<string, string>;
      bodyText: string;
      bodyTruncated: boolean;
      bytesRead: number;
    }) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(val);
    };

    const transport: OutboundRequestFactory =
      requestFactory ??
      ((proto, opts, cb) =>
        proto === "https:" ? https.request(opts, cb) : http.request(opts, cb));

    const req = transport(protocol, requestOptions, (res) => {
      activeRes = res;
      const chunks: Buffer[] = [];
      let bytesRead = 0;

      const normalizedHeaders: Record<string, string> = {};
      for (const [k, v] of Object.entries(res.headers)) {
        if (typeof v === "string") {
          normalizedHeaders[k.toLowerCase()] = v;
        } else if (Array.isArray(v)) {
          normalizedHeaders[k.toLowerCase()] = v.join(", ");
        }
      }

      // Check declared Content-Length early before buffering oversized body
      const declaredLen = Number(normalizedHeaders["content-length"]);
      if (Number.isFinite(declaredLen) && declaredLen > maxResponseBytes) {
        res.destroy();
        req.destroy();
        finishReject(
          new Error(
            `Response exceeded maximum allowed size of ${maxResponseBytes} bytes (Content-Length: ${declaredLen}).`
          )
        );
        return;
      }

      res.on("data", (chunk: Buffer | string) => {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        bytesRead += buf.byteLength;
        if (bytesRead > maxResponseBytes) {
          res.destroy();
          req.destroy();
          finishReject(
            new Error(
              `Response stream aborted: exceeded maximum allowed size of ${maxResponseBytes} bytes.`
            )
          );
          return;
        }
        chunks.push(buf);
      });

      res.on("end", () => {
        finishResolve({
          status: res.statusCode ?? 0,
          headers: normalizedHeaders,
          bodyText: Buffer.concat(chunks).toString("utf8"),
          bodyTruncated: false,
          bytesRead,
        });
      });

      res.on("error", (err) => finishReject(err));
    });

    const timer = setTimeout(() => {
      activeRes?.destroy();
      req.destroy(new Error(`Request timed out after ${timeoutMs}ms.`));
      finishReject(new Error(`Request timed out after ${timeoutMs}ms.`));
    }, timeoutMs);

    req.on("timeout", () => {
      activeRes?.destroy();
      req.destroy(new Error(`Request timed out after ${timeoutMs}ms.`));
      finishReject(new Error(`Request timed out after ${timeoutMs}ms.`));
    });

    req.on("error", (err) => finishReject(err));

    if (bodyBuf) {
      req.write(bodyBuf);
    }
    req.end();
  });
}

/**
 * Executes an outbound HTTP/HTTPS request with full Reqly SSRF protection:
 * 1. Server-side destructive & state-changing method enforcement.
 * 2. Strict URL syntax, protocol, credentials & metadata checks.
 * 3. DNS resolution verification + IP-pinned TCP/TLS connect (anti-DNS-rebinding).
 * 4. Redirect blocking or per-hop SSRF validation.
 * 5. Timeout & streaming response-size caps with safe socket teardown & secret scrubbing.
 */
export async function executeSafeOutboundHttp(
  options: SafeOutboundHttpOptions
): Promise<SafeOutboundHttpResponse> {
  if (typeof window !== "undefined") {
    throw new Error("Outbound HTTP execution is restricted to the Node.js server.");
  }

  const methodCheck = evaluateHttpMethodPolicy(options.method, options.authorization);
  if (!methodCheck.allowed) {
    throw new Error(methodCheck.reason || "HTTP method blocked by security policy.");
  }

  const timeoutMs = Math.min(
    MAX_REQUEST_TIMEOUT_MS,
    Math.max(50, options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS)
  );
  const deadlineMs = Date.now() + timeoutMs;
  const maxResponseBytes = Math.max(
    1,
    options.maxResponseBytes ?? MAX_RESPONSE_SIZE_BYTES
  );
  const redirectPolicy: RedirectPolicy = options.redirectPolicy ?? "manual";

  let currentHeaders: Record<string, string> = { ...(options.headers ?? {}) };
  const initialSensitiveHeaderValues = Object.entries(currentHeaders)
    .filter(([k, v]) => isSensitiveHeaderName(k) && typeof v === "string" && v.length > 0)
    .map(([, v]) => v);
  const hasSensitiveRequestHeaders = Object.keys(currentHeaders).some((k) =>
    isSensitiveHeaderName(k)
  );
  const effectiveSecretsToScrub = Array.from(
    new Set([
      ...(options.secretsToScrub ?? []),
      ...initialSensitiveHeaderValues,
      ...extractSecretsFromUrl(options.url),
    ])
  );

  let currentUrlStr = options.url;
  let initialOrigin: string | null = null;
  let redirectCount = 0;

  try {
    while (true) {
      const remainingTimeoutMs = deadlineMs - Date.now();
      if (remainingTimeoutMs <= 0) {
        throw new Error(`Request timed out after ${timeoutMs}ms.`);
      }

      const hopMethodCheck = evaluateHttpMethodPolicy(methodCheck.method, options.authorization);
      if (!hopMethodCheck.allowed) {
        throw new Error(hopMethodCheck.reason || "HTTP method blocked by security policy.");
      }

      const urlCheck = validateTargetUrl(currentUrlStr);
      if (!urlCheck.valid || !urlCheck.url) {
        throw new Error(urlCheck.error || "Target URL failed SSRF validation.");
      }
      if (initialOrigin === null) {
        initialOrigin = urlCheck.url.origin;
      }

      const dnsResult = await resolveAndValidateHostname(
        urlCheck.url.hostname,
        options.lookupFn
      );

      const hopResult = await performSinglePinnedHop({
        url: urlCheck.url,
        method: hopMethodCheck.method,
        headers: currentHeaders,
        body: options.body,
        resolvedIp: dnsResult.primary.address,
        family: dnsResult.primary.family,
        timeoutMs: remainingTimeoutMs,
        maxResponseBytes,
        requestFactory: options.requestFactory,
      });

      const isRedirect = hopResult.status >= 300 && hopResult.status < 400;
      if (!isRedirect) {
        return {
          ...hopResult,
          resolvedIp: dnsResult.primary.address,
          finalUrl: urlCheck.url.toString(),
          redirected: redirectCount > 0,
        };
      }

      const location = hopResult.headers["location"];

      if (redirectPolicy === "reject") {
        throw new Error(
          `Outbound redirect (HTTP ${hopResult.status}) was blocked by redirect policy.`
        );
      }

      if (redirectPolicy === "manual") {
        // Never connect to redirect destination automatically
        return {
          ...hopResult,
          resolvedIp: dnsResult.primary.address,
          finalUrl: urlCheck.url.toString(),
          redirected: false,
        };
      }

      // redirectPolicy === "validate-and-follow"
      if (DESTRUCTIVE_HTTP_METHODS.has(hopMethodCheck.method)) {
        throw new Error(
          `Redirect blocked for destructive HTTP method ${hopMethodCheck.method} to prevent unauthorized replay.`
        );
      }

      if (!location) {
        throw new Error(`HTTP ${hopResult.status} redirect missing Location header.`);
      }

      redirectCount += 1;
      if (redirectCount > MAX_REDIRECT_HOPS) {
        throw new Error(`Redirect loop blocked after ${MAX_REDIRECT_HOPS} hops.`);
      }

      const nextCheck = validateRedirectUrlSyntax(urlCheck.url.toString(), location);
      if (!nextCheck.valid) {
        throw new Error(`Unsafe redirect destination blocked: ${nextCheck.error}`);
      }

      const isCrossOrigin =
        nextCheck.url.origin !== urlCheck.url.origin ||
        nextCheck.url.origin !== initialOrigin;
      const hadUrlSecrets = extractSecretsFromUrl(currentUrlStr).length > 0;

      if (isCrossOrigin) {
        if (hasSensitiveRequestHeaders || hadUrlSecrets) {
          throw new Error(
            "Cross-origin redirect rejected for authenticated request to prevent credential leakage."
          );
        }
        // Defense in depth: strip any sensitive headers before crossing origins
        const strippedHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(currentHeaders)) {
          if (!isSensitiveHeaderName(k)) {
            strippedHeaders[k] = v;
          }
        }
        currentHeaders = strippedHeaders;
      }

      currentUrlStr = nextCheck.url.toString();
    }
  } catch (err: unknown) {
    throw new Error(sanitizeErrorMessage(err, effectiveSecretsToScrub));
  }
}
