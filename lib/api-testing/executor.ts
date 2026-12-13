import { EnrichedTestCase } from "@/lib/services/test-case";
import { TestResultStatus } from "@prisma/client";
import {
  DEFAULT_REQUEST_TIMEOUT_MS,
  MAX_RESPONSE_SIZE_BYTES,
  OutboundExecutionAuthorization,
  evaluateHttpMethodPolicy,
  extractSecretsFromUrl,
  isSensitiveHeaderName,
  isSensitiveQueryParamName,
  sanitizeErrorMessage,
  sanitizeUrlForDisplay,
} from "./security";
import {
  DnsLookupFn,
  OutboundRequestFactory,
  RedirectPolicy,
  executeSafeOutboundHttp,
} from "./outbound-http";
import { buildHttpRequest } from "./request-builder";
import { validateResponse } from "./response-validator";

export interface SingleTestExecutionResult {
  testCaseId: string;
  testCaseName: string;
  method: string;
  endpoint: string;
  targetUrl: string;
  expectedStatus: number;
  actualStatus: number | null;
  responseTime: number | null;
  status: TestResultStatus;
  error: string | null;
}

export interface TestSuiteExecutionSummary {
  totalTests: number;
  passed: number;
  failed: number;
  warnings: number;
  errors: number;
  durationMs: number;
  results: SingleTestExecutionResult[];
}

export interface TestExecutionOptions {
  timeoutMs?: number;
  maxResponseBytes?: number;
  redirectPolicy?: RedirectPolicy;
  authorization?: OutboundExecutionAuthorization;
  secretsToScrub?: string[];
  lookupFn?: DnsLookupFn;
  requestFactory?: OutboundRequestFactory;
}

/**
 * Executes a single test case against the target server with security protections:
 * - Server-side destructive-method enforcement (DELETE/PUT/PATCH blocked by default)
 * - SSRF validation + single DNS lookup + IP pinning (anti-DNS-rebinding)
 * - Redirect blocking / safe hop validation
 * - Request timeout & streaming 1 MB response-size abort limit
 * - Credential scrubbing from target URLs and error messages
 */
export async function executeSingleTestCase(
  baseUrl: string,
  testCase: EnrichedTestCase & { secretsToScrub?: string[] },
  timeoutOrOptions: number | TestExecutionOptions = DEFAULT_REQUEST_TIMEOUT_MS
): Promise<SingleTestExecutionResult> {
  const options: TestExecutionOptions =
    typeof timeoutOrOptions === "number"
      ? { timeoutMs: timeoutOrOptions }
      : timeoutOrOptions;

  const timeoutMs = options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  const derivedHeaderSecrets = Object.entries(testCase.headers ?? {})
    .filter(([k, v]) => isSensitiveHeaderName(k) && typeof v === "string" && v !== "[REDACTED]")
    .map(([, v]) => v);
  const derivedQuerySecrets = Object.entries(testCase.queryParams ?? {})
    .filter(([k, v]) => isSensitiveQueryParamName(k) && typeof v === "string" && v !== "[REDACTED]")
    .map(([, v]) => v);
  const secretsToScrub = Array.from(
    new Set([
      ...(options.secretsToScrub ?? []),
      ...(testCase.secretsToScrub ?? []),
      ...derivedHeaderSecrets,
      ...derivedQuerySecrets,
      ...extractSecretsFromUrl(baseUrl),
    ])
  );

  // 1. Server-side destructive / state-changing method policy enforcement
  const methodCheck = evaluateHttpMethodPolicy(
    testCase.method,
    options.authorization
  );
  if (!methodCheck.allowed) {
    return {
      testCaseId: testCase.id,
      testCaseName: testCase.name,
      method: testCase.method,
      endpoint: testCase.endpoint,
      targetUrl: sanitizeUrlForDisplay(baseUrl),
      expectedStatus: testCase.expectedStatus,
      actualStatus: null,
      responseTime: null,
      status: "ERROR",
      error:
        methodCheck.reason ||
        `HTTP method ${testCase.method} blocked by security policy.`,
    };
  }

  // 2. Build and validate HTTP request syntax & URL SSRF rules
  const buildResult = buildHttpRequest({
    baseUrl,
    method: testCase.method,
    endpoint: testCase.endpoint,
    headers: testCase.headers,
    requestBody: testCase.requestBody,
    queryParams: testCase.queryParams,
  });

  if (!buildResult.success || !buildResult.request) {
    return {
      testCaseId: testCase.id,
      testCaseName: testCase.name,
      method: testCase.method,
      endpoint: testCase.endpoint,
      targetUrl: sanitizeUrlForDisplay(baseUrl),
      expectedStatus: testCase.expectedStatus,
      actualStatus: null,
      responseTime: null,
      status: "ERROR",
      error: sanitizeErrorMessage(
        buildResult.error || "Failed to construct valid HTTP request.",
        secretsToScrub
      ),
    };
  }

  const { url, method, headers, body } = buildResult.request;
  const safeDisplayUrl = sanitizeUrlForDisplay(url);
  const allSecretsToScrub = Array.from(
    new Set([...secretsToScrub, ...extractSecretsFromUrl(url)])
  );
  const startTime = performance.now();

  try {
    const response = await executeSafeOutboundHttp({
      url,
      method,
      headers,
      body: method !== "GET" && method !== "HEAD" ? body : undefined,
      timeoutMs,
      maxResponseBytes: options.maxResponseBytes ?? MAX_RESPONSE_SIZE_BYTES,
      redirectPolicy: options.redirectPolicy ?? "manual",
      authorization: options.authorization,
      secretsToScrub: allSecretsToScrub,
      lookupFn: options.lookupFn,
      requestFactory: options.requestFactory,
    });

    const elapsedMs = Math.round(performance.now() - startTime);

    const validation = validateResponse({
      expectedStatus: testCase.expectedStatus,
      actualStatus: response.status,
      responseTimeMs: elapsedMs,
    });

    return {
      testCaseId: testCase.id,
      testCaseName: testCase.name,
      method: testCase.method,
      endpoint: testCase.endpoint,
      targetUrl: safeDisplayUrl,
      expectedStatus: testCase.expectedStatus,
      actualStatus: response.status,
      responseTime: elapsedMs,
      status: validation.status,
      error: validation.error
        ? sanitizeErrorMessage(validation.error, allSecretsToScrub)
        : null,
    };
  } catch (err: unknown) {
    const elapsedMs = Math.round(performance.now() - startTime);
    const cleanError = sanitizeErrorMessage(err, allSecretsToScrub);

    return {
      testCaseId: testCase.id,
      testCaseName: testCase.name,
      method: testCase.method,
      endpoint: testCase.endpoint,
      targetUrl: safeDisplayUrl,
      expectedStatus: testCase.expectedStatus,
      actualStatus: null,
      responseTime: elapsedMs,
      status: "ERROR",
      error: cleanError,
    };
  }
}

/**
 * Executes a collection of test cases with bounded concurrency
 * to avoid overloading target servers.
 */
export async function executeTestSuite(
  baseUrl: string,
  testCases: Array<EnrichedTestCase & { secretsToScrub?: string[] }>,
  options: {
    concurrency?: number;
    timeoutMs?: number;
    maxResponseBytes?: number;
    redirectPolicy?: RedirectPolicy;
    authorization?: OutboundExecutionAuthorization;
    lookupFn?: DnsLookupFn;
    requestFactory?: OutboundRequestFactory;
    onProgress?: (completed: number, total: number) => void;
  } = {}
): Promise<TestSuiteExecutionSummary> {
  const concurrency = Math.max(1, options.concurrency || 6);
  const total = testCases.length;

  const results: SingleTestExecutionResult[] = [];
  let passed = 0;
  let failed = 0;
  let warnings = 0;
  let errors = 0;

  const suiteStartTime = performance.now();

  for (let i = 0; i < total; i += concurrency) {
    const slice = testCases.slice(i, i + concurrency);
    const sliceResults = await Promise.all(
      slice.map((tc) =>
        executeSingleTestCase(baseUrl, tc, {
          timeoutMs: options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS,
          maxResponseBytes: options.maxResponseBytes ?? MAX_RESPONSE_SIZE_BYTES,
          redirectPolicy: options.redirectPolicy ?? "manual",
          authorization: options.authorization,
          lookupFn: options.lookupFn,
          requestFactory: options.requestFactory,
        })
      )
    );

    for (const r of sliceResults) {
      results.push(r);
      if (r.status === "PASSED") passed++;
      else if (r.status === "FAILED") failed++;
      else if (r.status === "WARNING") warnings++;
      else errors++;
    }

    if (options.onProgress) {
      options.onProgress(results.length, total);
    }
  }

  const durationMs = Math.round(performance.now() - suiteStartTime);

  return {
    totalTests: total,
    passed,
    failed,
    warnings,
    errors,
    durationMs,
    results,
  };
}
