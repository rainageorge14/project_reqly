import { randomUUID } from "node:crypto";
import {
  AuthenticationConfiguration,
  DiscoveredEndpoint,
  KeyValueEntry,
  OpenApiSecuritySchemeRef,
  RequestConfiguration,
} from "../types/api";
import {
  GeneratedTestCase,
  SyntheticAuthDescriptor,
  TestCaseExecutionResult,
  TestEligibilityResult,
  TestExecutionOptions,
  TestExecutionStatus,
  TestRunDiagnostic,
  TestRunProgress,
  TestRunSummary,
  TestSkipCode,
} from "../types/testing";
import { evaluateResponseAssertions } from "./assertion-engine";
import { AuthResolver } from "./auth-resolver";
import { ExecutionSecurityContext, LoopbackHttpExecutor } from "./http-executor";
import { validateLoopbackBaseUrl } from "./loopback-policy";
import { DEFAULT_REQUEST_TIMEOUT_MS, MAX_REQUEST_TIMEOUT_MS, MIN_REQUEST_TIMEOUT_MS } from "./request-builder";

export const MAX_AUTOMATED_READONLY_CONCURRENCY = 2;
export const MAX_EXECUTABLE_CASES_PER_RUN = 200;
export const DEFAULT_AGGREGATE_RUN_TIMEOUT_MS = 60_000;

const SYNTHETIC_INVALID_BEARER = "reqly-synthetic-invalid-token-000";
const SYNTHETIC_INVALID_BASIC = "cmVxbHktaW52YWxpZDppbnZhbGlk"; // reqly-invalid:invalid
const SYNTHETIC_INVALID_API_KEY = "reqly-synthetic-invalid-key-000";

const AUTH_ISOLATION_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "x-api-key",
]);

function mapMissingInputKindToSkipCode(kind: string): TestSkipCode {
  switch (kind) {
    case "path-parameter":
      return "MISSING_REQUIRED_PATH_PARAM";
    case "query-parameter":
      return "MISSING_REQUIRED_QUERY_PARAM";
    case "header-parameter":
      return "MISSING_REQUIRED_HEADER";
    case "request-body":
      return "MISSING_REQUIRED_BODY";
    case "auth-credential":
      return "MISSING_AUTH_CONFIG";
    default:
      return "INSUFFICIENT_CONTRACT_METADATA";
  }
}

function schemeMatchesAuth(
  scheme: OpenApiSecuritySchemeRef,
  auth: AuthenticationConfiguration
): boolean {
  if (auth.type === "none") return false;

  if (scheme.type === "http") {
    const schemeLower = scheme.scheme?.toLowerCase();
    if (schemeLower === "bearer") return auth.type === "bearer";
    if (schemeLower === "basic") return auth.type === "basic";
    return false;
  }

  if (scheme.type === "apiKey") {
    if (auth.type !== "apiKey") return false;
    if (scheme.in !== "header" && scheme.in !== "query") return false;
    if (scheme.in !== auth.location) return false;
    if (
      scheme.headerOrParamName &&
      scheme.headerOrParamName.toLowerCase() !== auth.headerName.trim().toLowerCase()
    ) {
      return false;
    }
    return true;
  }

  return false;
}

function isSupportedScheme(scheme: OpenApiSecuritySchemeRef): boolean {
  if (scheme.type === "http") {
    const s = scheme.scheme?.toLowerCase();
    return s === "bearer" || s === "basic";
  }
  if (scheme.type === "apiKey") {
    return scheme.in === "header" || scheme.in === "query";
  }
  return false;
}

async function resolveAuthEligibility(
  testCase: GeneratedTestCase,
  endpoint: DiscoveredEndpoint | undefined,
  options: TestExecutionOptions,
  targetOrigin: string,
  authResolver: AuthResolver
): Promise<{
  eligible: boolean;
  resolvedAuth: AuthenticationConfiguration;
  skipCode?: TestSkipCode;
  reason?: string;
}> {
  if (!testCase.request.useConfiguredAuth) {
    return { eligible: true, resolvedAuth: { type: "none" } };
  }

  const candidateAuth =
    options.endpointAuthOverrides?.[testCase.endpointId] ??
    options.configuredAuth;

  const alternatives = endpoint?.openapiContract?.securityAlternatives ?? [];
  if (alternatives.length > 0) {
    const anySingleSupported = alternatives.some(
      (group) => group.length === 1 && isSupportedScheme(group[0])
    );
    const allCombinedOnly = alternatives.every((group) => group.length > 1);

    if (allCombinedOnly) {
      return {
        eligible: false,
        resolvedAuth: { type: "none" },
        skipCode: "UNSUPPORTED_COMBINED_AUTH",
        reason:
          "Operation requires combined multi-scheme authentication, which is not supported by single-credential configuration.",
      };
    }

    if (!anySingleSupported) {
      return {
        eligible: false,
        resolvedAuth: { type: "none" },
        skipCode: "UNSUPPORTED_AUTH_SCHEME",
        reason:
          "Operation requires unsupported authentication schemes (such as OAuth2, OpenID Connect, or cookie API keys).",
      };
    }

    if (!candidateAuth || candidateAuth.type === "none") {
      return {
        eligible: false,
        resolvedAuth: { type: "none" },
        skipCode: "MISSING_AUTH_CONFIG",
        reason: "Required authentication credential is not configured.",
      };
    }

    const matchedAlt = alternatives.find(
      (group) => group.length === 1 && schemeMatchesAuth(group[0], candidateAuth)
    );
    if (!matchedAlt) {
      return {
        eligible: false,
        resolvedAuth: { type: "none" },
        skipCode: "MISSING_AUTH_CONFIG",
        reason:
          "Configured authentication type/name does not satisfy any supported OpenAPI security alternative.",
      };
    }
  } else {
    if (!candidateAuth || candidateAuth.type === "none") {
      return {
        eligible: false,
        resolvedAuth: { type: "none" },
        skipCode: "MISSING_AUTH_CONFIG",
        reason: "Required authentication credential is not configured.",
      };
    }
  }

  const hasSecret = await authResolver.hasCredentialForAuth(
    candidateAuth,
    targetOrigin
  );
  if (!hasSecret.ok) {
    return {
      eligible: false,
      resolvedAuth: { type: "none" },
      skipCode: "MISSING_AUTH_CONFIG",
      reason: hasSecret.reason ?? "Credential missing from SecretStorage.",
    };
  }

  return { eligible: true, resolvedAuth: candidateAuth };
}

function buildSyntheticHeadersAndQueries(
  descriptor: SyntheticAuthDescriptor | undefined,
  baseHeaders: KeyValueEntry[],
  baseQueries: KeyValueEntry[]
): { headers: KeyValueEntry[]; queryParams: KeyValueEntry[] } {
  const headers = baseHeaders.map((h) => ({ ...h }));
  const queryParams = baseQueries.map((q) => ({ ...q }));
  if (!descriptor || descriptor.mode !== "synthetic-invalid") {
    return { headers, queryParams };
  }

  if (descriptor.schemeType === "bearer") {
    return {
      headers: [
        ...headers.filter((h) => h.key.toLowerCase() !== "authorization"),
        { key: "Authorization", value: `Bearer ${SYNTHETIC_INVALID_BEARER}`, enabled: true },
      ],
      queryParams,
    };
  }

  if (descriptor.schemeType === "basic") {
    return {
      headers: [
        ...headers.filter((h) => h.key.toLowerCase() !== "authorization"),
        { key: "Authorization", value: `Basic ${SYNTHETIC_INVALID_BASIC}`, enabled: true },
      ],
      queryParams,
    };
  }

  if (descriptor.schemeType === "api-key-header") {
    const targetName = descriptor.headerName || "X-API-Key";
    return {
      headers: [
        ...headers.filter((h) => h.key.toLowerCase() !== targetName.toLowerCase()),
        { key: targetName, value: SYNTHETIC_INVALID_API_KEY, enabled: true },
      ],
      queryParams,
    };
  }

  if (descriptor.schemeType === "api-key-query") {
    const paramName = descriptor.queryParamName || "api_key";
    return {
      headers,
      queryParams: [
        ...queryParams.filter((q) => q.key !== paramName),
        { key: paramName, value: SYNTHETIC_INVALID_API_KEY, enabled: true },
      ],
    };
  }

  return { headers, queryParams };
}

function stripAuthFromHeadersAndQueries(
  endpoint: DiscoveredEndpoint | undefined,
  headers: KeyValueEntry[],
  queryParams: KeyValueEntry[]
): { headers: KeyValueEntry[]; queryParams: KeyValueEntry[] } {
  const blockedHeaderNames = new Set(AUTH_ISOLATION_HEADERS);
  const blockedQueryNames = new Set<string>();

  for (const group of endpoint?.openapiContract?.securityAlternatives ?? []) {
    for (const scheme of group) {
      if (scheme.type === "apiKey" && scheme.headerOrParamName) {
        if (scheme.in === "header") {
          blockedHeaderNames.add(scheme.headerOrParamName.toLowerCase());
        } else if (scheme.in === "query") {
          blockedQueryNames.add(scheme.headerOrParamName);
        }
      }
    }
  }

  return {
    headers: headers.filter(
      (h) => !blockedHeaderNames.has(h.key.trim().toLowerCase())
    ),
    queryParams: queryParams.filter(
      (q) => !blockedQueryNames.has(q.key.trim())
    ),
  };
}

/**
 * Validates execution eligibility before dispatch without fabricating IDs or credentials.
 */
export async function checkTestExecutionEligibility(params: {
  testCase: GeneratedTestCase;
  endpoint: DiscoveredEndpoint | undefined;
  options: TestExecutionOptions;
  securityContext: ExecutionSecurityContext;
  authResolver: AuthResolver;
  endpointsById?: ReadonlyMap<string, DiscoveredEndpoint>;
}): Promise<
  TestEligibilityResult & { resolvedAuth?: AuthenticationConfiguration }
> {
  const { testCase, endpoint, options, securityContext, authResolver } = params;

  if (testCase.workspaceFolder !== options.workspaceFolder) {
    return {
      eligible: false,
      skipCode: "WRONG_WORKSPACE",
      reason: "Test case belongs to a different workspace folder.",
    };
  }

  if (!securityContext.isWorkspaceTrusted()) {
    return {
      eligible: false,
      skipCode: "UNTRUSTED_WORKSPACE",
      reason: "Automated test execution is disabled in untrusted workspaces.",
    };
  }

  const baseCheck = validateLoopbackBaseUrl(options.baseUrl);
  if (!baseCheck.valid || !baseCheck.url) {
    return {
      eligible: false,
      skipCode: "UNAPPROVED_ORIGIN",
      reason: baseCheck.error || "Target base URL is not an approved loopback origin.",
    };
  }

  if (params.endpointsById && !endpoint) {
    return {
      eligible: false,
      skipCode: "STALE_ENDPOINT",
      reason: "Endpoint reference is missing or stale in current workspace discovery state.",
    };
  }

  if (testCase.mutatingMethod && !options.allowMutatingMethods) {
    return {
      eligible: false,
      skipCode: "MUTATING_EXCLUDED_BY_DEFAULT",
      reason: `State-changing method ${testCase.method} is excluded unless explicitly enabled.`,
    };
  }

  // Non-auth missing inputs must always skip cleanly (intentional omissions on negative tests were already excluded)
  for (const missing of testCase.missingRequiredInputs) {
    if (missing.kind === "auth-credential") {
      continue;
    }
    return {
      eligible: false,
      skipCode: mapMissingInputKindToSkipCode(missing.kind),
      reason: missing.reason,
    };
  }

  const authCheck = await resolveAuthEligibility(
    testCase,
    endpoint,
    options,
    baseCheck.url.origin,
    authResolver
  );
  if (!authCheck.eligible) {
    return {
      eligible: false,
      skipCode: authCheck.skipCode,
      reason: authCheck.reason,
    };
  }

  if (
    testCase.request.omitAuth &&
    endpoint?.openapiContract?.securityAlternatives.some((group) =>
      group.some((s) => s.type === "mutualTLS")
    )
  ) {
    return {
      eligible: false,
      skipCode: "AUTH_ISOLATION_FAILED",
      reason:
        "Cannot reliably isolate missing/invalid authentication for mutualTLS transport security.",
    };
  }

  return {
    eligible: true,
    resolvedAuth: authCheck.resolvedAuth,
  };
}

function buildSkippedResult(
  testCase: GeneratedTestCase,
  skipCode: TestSkipCode,
  skipReason: string
): TestCaseExecutionResult {
  const now = new Date().toISOString();
  return {
    testCaseId: testCase.id,
    endpointId: testCase.endpointId,
    workspaceFolder: testCase.workspaceFolder,
    specId: testCase.specId,
    method: testCase.method,
    pathTemplate: testCase.path,
    category: testCase.category,
    variant: testCase.variant,
    confidence: testCase.confidence,
    status: "skipped",
    startedAt: now,
    completedAt: now,
    durationMs: 0,
    httpStatus: null,
    httpLatencyMs: null,
    responseSizeBytes: null,
    skipCode,
    skipReason,
    assertionSummary: {
      total: testCase.assertions.length,
      passed: 0,
      failed: 0,
      warning: 0,
      unverified: 0,
      notApplicable: testCase.assertions.length,
    },
    assertions: [],
    diagnostics: [],
  };
}

function buildCancelledResult(testCase: GeneratedTestCase): TestCaseExecutionResult {
  const now = new Date().toISOString();
  return {
    testCaseId: testCase.id,
    endpointId: testCase.endpointId,
    workspaceFolder: testCase.workspaceFolder,
    specId: testCase.specId,
    method: testCase.method,
    pathTemplate: testCase.path,
    category: testCase.category,
    variant: testCase.variant,
    confidence: testCase.confidence,
    status: "cancelled",
    startedAt: now,
    completedAt: now,
    durationMs: 0,
    httpStatus: null,
    httpLatencyMs: null,
    responseSizeBytes: null,
    assertionSummary: {
      total: testCase.assertions.length,
      passed: 0,
      failed: 0,
      warning: 0,
      unverified: 0,
      notApplicable: testCase.assertions.length,
    },
    assertions: [],
    diagnostics: [],
  };
}

/**
 * Orchestrates automated execution of generated API tests exclusively through the
 * shared `LoopbackHttpExecutor` (`recordInHistory: false`). Never bypasses Workspace
 * Trust, loopback pinning, TLS verification, or per-request mutating confirmations.
 */
export class AutomatedTestRunner {
  private activeRunId: string | null = null;

  constructor(
    private readonly deps: {
      httpExecutor: LoopbackHttpExecutor;
      securityContext: ExecutionSecurityContext;
      authResolver: AuthResolver;
    }
  ) {}

  public isRunning(): boolean {
    return this.activeRunId !== null;
  }

  public async runSuite(params: {
    tests: GeneratedTestCase[];
    endpoints?: DiscoveredEndpoint[];
    options: TestExecutionOptions;
  }): Promise<TestRunSummary> {
    const runId = `run_${randomUUID().replace(/-/g, "").slice(0, 20)}`;
    const startedAtMs = Date.now();
    const startedAt = new Date(startedAtMs).toISOString();

    const baseCheck = validateLoopbackBaseUrl(params.options.baseUrl);
    const targetOrigin =
      baseCheck.valid && baseCheck.url
        ? baseCheck.url.origin
        : "http://localhost:3000";

    if (this.activeRunId !== null) {
      const completedAt = new Date().toISOString();
      return {
        runId,
        scope: params.options.scope,
        workspaceId: params.options.workspaceId,
        workspaceFolder: params.options.workspaceFolder,
        targetOrigin,
        baseUrl: params.options.baseUrl,
        status: "failed",
        startedAt,
        completedAt,
        durationMs: 0,
        allowMutatingMethods: Boolean(params.options.allowMutatingMethods),
        totalSelected: params.tests.length,
        totalExecutableLimitReached: false,
        counts: {
          total: 0,
          passed: 0,
          failed: 0,
          skipped: 0,
          cancelled: 0,
          error: 0,
          inconclusive: 0,
        },
        diagnostics: [
          {
            code: "CONCURRENT_RUN_BLOCKED",
            severity: "error",
            message: `Automated test run "${this.activeRunId}" is already active.`,
          },
        ],
        results: [],
      };
    }

    this.activeRunId = runId;
    const aggregateTimeoutMs =
      params.options.aggregateTimeoutMs && params.options.aggregateTimeoutMs > 0
        ? Math.floor(params.options.aggregateTimeoutMs)
        : DEFAULT_AGGREGATE_RUN_TIMEOUT_MS;
    const maxExecutableCases =
      params.options.maxExecutableCases && params.options.maxExecutableCases > 0
        ? Math.min(Math.floor(params.options.maxExecutableCases), MAX_EXECUTABLE_CASES_PER_RUN)
        : MAX_EXECUTABLE_CASES_PER_RUN;
    const readOnlyConcurrency = Math.min(
      Math.max(1, Math.floor(params.options.concurrency ?? MAX_AUTOMATED_READONLY_CONCURRENCY)),
      MAX_AUTOMATED_READONLY_CONCURRENCY
    );
    const perRequestTimeoutMs = Math.min(
      Math.max(
        params.options.perRequestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS,
        MIN_REQUEST_TIMEOUT_MS
      ),
      MAX_REQUEST_TIMEOUT_MS
    );

    const runAbortController = new AbortController();
    let timedOut = false;
    const externalAbortHandler = (): void => {
      runAbortController.abort();
    };
    if (params.options.signal) {
      if (params.options.signal.aborted) {
        runAbortController.abort();
      } else {
        params.options.signal.addEventListener("abort", externalAbortHandler, {
          once: true,
        });
      }
    }

    const aggregateTimer = setTimeout(() => {
      timedOut = true;
      runAbortController.abort();
    }, aggregateTimeoutMs);

    const diagnostics: TestRunDiagnostic[] = [];
    const endpointsById = params.endpoints
      ? new Map(params.endpoints.map((ep) => [ep.id, ep]))
      : undefined;

    // Deterministic ordering matching generator / selection order
    const orderedTests = [...params.tests].sort((a, b) => {
      const ka = `${a.workspaceFolder}\0${a.endpointId}\0${a.method}\0${a.path}\0${a.id}`;
      const kb = `${b.workspaceFolder}\0${b.endpointId}\0${b.method}\0${b.path}\0${b.id}`;
      return ka.localeCompare(kb);
    });

    const resultsByIndex: Array<TestCaseExecutionResult | undefined> = new Array(
      orderedTests.length
    );

    const executableIndices: number[] = [];
    const resolvedAuthByIndex = new Map<number, AuthenticationConfiguration>();
    let mutatingExcludedCount = 0;

    try {
      for (let i = 0; i < orderedTests.length; i++) {
        const tc = orderedTests[i];
        const endpoint = endpointsById?.get(tc.endpointId);
        const eligibility = await checkTestExecutionEligibility({
          testCase: tc,
          endpoint,
          options: params.options,
          securityContext: this.deps.securityContext,
          authResolver: this.deps.authResolver,
          endpointsById,
        });

        if (!eligibility.eligible) {
          if (eligibility.skipCode === "MUTATING_EXCLUDED_BY_DEFAULT") {
            mutatingExcludedCount += 1;
          }
          resultsByIndex[i] = buildSkippedResult(
            tc,
            eligibility.skipCode ?? "INSUFFICIENT_CONTRACT_METADATA",
            eligibility.reason ?? "Test case is not eligible for execution."
          );
          continue;
        }

        executableIndices.push(i);
        resolvedAuthByIndex.set(i, eligibility.resolvedAuth ?? { type: "none" });
      }

      if (mutatingExcludedCount > 0) {
        diagnostics.push({
          code: "MUTATING_METHODS_EXCLUDED",
          severity: "info",
          message: `Excluded ${mutatingExcludedCount} state-changing test case(s) by default.`,
        });
      }

      let totalExecutableLimitReached = false;
      let runQueueIndices = executableIndices;
      if (executableIndices.length > maxExecutableCases) {
        totalExecutableLimitReached = true;
        runQueueIndices = executableIndices.slice(0, maxExecutableCases);
        for (const extraIdx of executableIndices.slice(maxExecutableCases)) {
          resultsByIndex[extraIdx] = buildSkippedResult(
            orderedTests[extraIdx],
            "AGGREGATE_LIMIT_EXCEEDED",
            `Skipped because suite exceeded maximum ${maxExecutableCases} executable cases per run.`
          );
        }
        diagnostics.push({
          code: "EXECUTABLE_LIMIT_REACHED",
          severity: "warning",
          message: `Executable tests (${executableIndices.length}) exceeded max limit (${maxExecutableCases}); remaining cases were skipped.`,
        });
      }

      const emitProgress = (
        status: TestRunProgress["status"],
        currentTest?: GeneratedTestCase
      ): void => {
        if (!params.options.onProgress) return;
        let completed = 0;
        let passed = 0;
        let failed = 0;
        let skipped = 0;
        let cancelled = 0;
        let error = 0;
        let inconclusive = 0;
        for (const r of resultsByIndex) {
          if (!r) continue;
          completed += 1;
          if (r.status === "passed") passed += 1;
          else if (r.status === "failed") failed += 1;
          else if (r.status === "skipped") skipped += 1;
          else if (r.status === "cancelled") cancelled += 1;
          else if (r.status === "error") error += 1;
          else if (r.status === "inconclusive") inconclusive += 1;
        }
        params.options.onProgress({
          runId,
          status,
          totalPlanned: orderedTests.length,
          completedCount: completed,
          passedCount: passed,
          failedCount: failed,
          skippedCount: skipped,
          cancelledCount: cancelled,
          errorCount: error,
          inconclusiveCount: inconclusive,
          currentEndpointId: currentTest?.endpointId,
          currentTestCaseId: currentTest?.id,
        });
      };

      emitProgress("running");

      const executeSingleIndex = async (idx: number): Promise<void> => {
        const tc = orderedTests[idx];
        const endpoint = endpointsById?.get(tc.endpointId);

        if (runAbortController.signal.aborted) {
          resultsByIndex[idx] = buildCancelledResult(tc);
          emitProgress("running", tc);
          return;
        }

        if (!this.deps.securityContext.isWorkspaceTrusted()) {
          resultsByIndex[idx] = buildSkippedResult(
            tc,
            "UNTRUSTED_WORKSPACE",
            "Workspace trust was revoked before test execution."
          );
          emitProgress("running", tc);
          return;
        }

        const itemStartIso = new Date().toISOString();
        const itemStartMs = Date.now();
        let authToUse: AuthenticationConfiguration =
          resolvedAuthByIndex.get(idx) ?? { type: "none" };
        let reqHeaders = [
          ...(params.options.customHeaders ?? []),
          ...tc.request.headers,
        ];
        let reqQueries = [...tc.request.queryParams];

        if (tc.request.omitAuth) {
          authToUse = { type: "none" };
          const stripped = stripAuthFromHeadersAndQueries(
            endpoint,
            reqHeaders,
            reqQueries
          );
          reqHeaders = stripped.headers;
          reqQueries = stripped.queryParams;

          if (tc.request.syntheticAuth?.mode === "synthetic-invalid") {
            const injected = buildSyntheticHeadersAndQueries(
              tc.request.syntheticAuth,
              reqHeaders,
              reqQueries
            );
            reqHeaders = injected.headers;
            reqQueries = injected.queryParams;
          }
        }

        const requestConfig: RequestConfiguration = {
          endpointId: tc.endpointId,
          method: tc.request.method,
          baseUrl: params.options.baseUrl,
          path: tc.request.pathTemplate,
          pathParams: { ...tc.request.pathParams },
          queryParams: reqQueries,
          headers: reqHeaders,
          body: tc.request.bodyText,
          bodyContentType: tc.request.bodyType,
          auth: authToUse,
          timeoutMs: perRequestTimeoutMs,
        };

        const normalizedTrustedCa:
          | string
          | Buffer
          | Array<string | Buffer>
          | undefined =
          params.options.trustedCa === undefined
            ? undefined
            : Array.isArray(params.options.trustedCa)
            ? params.options.trustedCa.map((item) =>
                typeof item === "string" || Buffer.isBuffer(item)
                  ? item
                  : Buffer.from(item)
              )
            : typeof params.options.trustedCa === "string" ||
              Buffer.isBuffer(params.options.trustedCa)
            ? params.options.trustedCa
            : Buffer.from(params.options.trustedCa);

        const execResult = await this.deps.httpExecutor.execute({
          requestId: `${runId}:${idx}`,
          config: requestConfig,
          workspaceId: params.options.workspaceId,
          signal: runAbortController.signal,
          trustedTemplateUrl: `${targetOrigin}${tc.path}`,
          trustedCa: normalizedTrustedCa,
          recordInHistory: false,
        });

        const completedAt = new Date().toISOString();
        const durationMs = Math.max(0, Date.now() - itemStartMs);

        if (!execResult.ok) {
          const cancelled = execResult.error.cancelled;
          if (execResult.error.code === "USER_CANCELLED") {
            diagnostics.push({
              code: "MUTATING_CONFIRMATION_DECLINED",
              severity: "info",
              endpointId: tc.endpointId,
              testCaseId: tc.id,
              message: `User declined native confirmation for ${tc.method} ${tc.path}.`,
            });
          }
          resultsByIndex[idx] = {
            testCaseId: tc.id,
            endpointId: tc.endpointId,
            workspaceFolder: tc.workspaceFolder,
            specId: tc.specId,
            method: tc.method,
            pathTemplate: tc.path,
            category: tc.category,
            variant: tc.variant,
            confidence: tc.confidence,
            status: cancelled ? "cancelled" : "error",
            startedAt: itemStartIso,
            completedAt,
            durationMs,
            httpStatus: null,
            httpLatencyMs: execResult.error.latencyMs ?? null,
            responseSizeBytes: null,
            transportErrorCode: execResult.error.code,
            assertionSummary: {
              total: tc.assertions.length,
              passed: 0,
              failed: 0,
              warning: 0,
              unverified: 0,
              notApplicable: tc.assertions.length,
            },
            assertions: [],
            diagnostics: [],
          };
          emitProgress("running", tc);
          return;
        }

        const extra = params.options.extraAssertionsByTestId?.[tc.id] ?? [];
        const report = evaluateResponseAssertions({
          method: tc.request.method,
          response: execResult.response,
          assertions: [...tc.assertions, ...extra],
          contract: endpoint?.openapiContract,
          openapiVersionHint: params.options.openapiVersionHint,
          maxLatencyMs: params.options.maxLatencyMs,
        });

        let passedA = 0;
        let failedA = 0;
        let warningA = 0;
        let unverifiedA = 0;
        let naA = 0;
        for (const a of report.assertions) {
          if (a.outcome === "passed") passedA += 1;
          else if (a.outcome === "failed") failedA += 1;
          else if (a.outcome === "warning") warningA += 1;
          else if (a.outcome === "unverified") unverifiedA += 1;
          else naA += 1;
        }

        let finalStatus: TestExecutionStatus;
        if (report.hasMandatoryFailure) {
          finalStatus = "failed";
        } else if (
          report.hasMandatoryUnverified ||
          report.hasWarnings ||
          report.assertions.length === 0 ||
          naA === report.assertions.length
        ) {
          finalStatus = "inconclusive";
        } else {
          finalStatus = "passed";
        }

        resultsByIndex[idx] = {
          testCaseId: tc.id,
          endpointId: tc.endpointId,
          workspaceFolder: tc.workspaceFolder,
          specId: tc.specId,
          method: tc.method,
          pathTemplate: tc.path,
          category: tc.category,
          variant: tc.variant,
          confidence: tc.confidence,
          status: finalStatus,
          startedAt: itemStartIso,
          completedAt,
          durationMs,
          httpStatus: execResult.response.status,
          httpLatencyMs: execResult.response.latencyMs,
          responseSizeBytes: execResult.response.sizeBytes,
          assertionSummary: {
            total: report.assertions.length,
            passed: passedA,
            failed: failedA,
            warning: warningA,
            unverified: unverifiedA,
            notApplicable: naA,
          },
          assertions: report.assertions,
          diagnostics: report.diagnostics,
        };
        emitProgress("running", tc);
      };

      const readOnlyQueue = runQueueIndices.filter(
        (idx) => !orderedTests[idx].mutatingMethod
      );
      const mutatingQueue = runQueueIndices.filter(
        (idx) => orderedTests[idx].mutatingMethod
      );

      // Run read-only tests with bounded concurrency <= 2
      let roCursor = 0;
      const runReadOnlyWorker = async (): Promise<void> => {
        while (true) {
          if (runAbortController.signal.aborted) {
            return;
          }
          const pos = roCursor;
          roCursor += 1;
          if (pos >= readOnlyQueue.length) {
            return;
          }
          await executeSingleIndex(readOnlyQueue[pos]);
        }
      };

      const workerCount = Math.min(readOnlyConcurrency, Math.max(1, readOnlyQueue.length));
      if (readOnlyQueue.length > 0) {
        await Promise.all(
          Array.from({ length: workerCount }, () => runReadOnlyWorker())
        );
      }

      // Serialize mutating tests strictly one at a time so confirmation dialogs never overlap
      for (const mutIdx of mutatingQueue) {
        if (runAbortController.signal.aborted) {
          resultsByIndex[mutIdx] = buildCancelledResult(orderedTests[mutIdx]);
          emitProgress("running", orderedTests[mutIdx]);
          continue;
        }
        await executeSingleIndex(mutIdx);
      }

      // Mark any unexecuted slots after abort as cancelled without dispatching
      for (let i = 0; i < orderedTests.length; i++) {
        if (!resultsByIndex[i]) {
          resultsByIndex[i] = buildCancelledResult(orderedTests[i]);
        }
      }

      if (timedOut) {
        diagnostics.push({
          code: "AGGREGATE_TIMEOUT_REACHED",
          severity: "warning",
          message: `Automated run exceeded aggregate timeout of ${aggregateTimeoutMs}ms and remaining queued tests were cancelled.`,
        });
      } else if (runAbortController.signal.aborted) {
        diagnostics.push({
          code: "RUN_CANCELLED",
          severity: "info",
          message: "Automated test run was cancelled.",
        });
      }

      const finalResults = resultsByIndex.filter(
        (r): r is TestCaseExecutionResult => Boolean(r)
      );
      const counts = {
        total: finalResults.length,
        passed: 0,
        failed: 0,
        skipped: 0,
        cancelled: 0,
        error: 0,
        inconclusive: 0,
      };
      for (const r of finalResults) {
        counts[r.status] += 1;
      }

      const finalStatus: TestRunSummary["status"] = runAbortController.signal.aborted
        ? "cancelled"
        : totalExecutableLimitReached
        ? "limit-reached"
        : "completed";

      emitProgress(finalStatus);

      return {
        runId,
        scope: params.options.scope,
        workspaceId: params.options.workspaceId,
        workspaceFolder: params.options.workspaceFolder,
        targetOrigin,
        baseUrl: params.options.baseUrl,
        status: finalStatus,
        startedAt,
        completedAt: new Date().toISOString(),
        durationMs: Math.max(0, Date.now() - startedAtMs),
        allowMutatingMethods: Boolean(params.options.allowMutatingMethods),
        totalSelected: orderedTests.length,
        totalExecutableLimitReached,
        counts,
        diagnostics,
        results: finalResults,
      };
    } finally {
      clearTimeout(aggregateTimer);
      if (params.options.signal) {
        params.options.signal.removeEventListener("abort", externalAbortHandler);
      }
      this.activeRunId = null;
    }
  }
}
