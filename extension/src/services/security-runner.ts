import { randomUUID } from "node:crypto";
import { buildEndpointSecurityFingerprint } from "./security-storage";
import {
  AuthenticationConfiguration,
  DiscoveredEndpoint,
  HttpResponse,
  KeyValueEntry,
  OpenApiSecuritySchemeRef,
  RequestConfiguration,
  RequestExecutionErrorCode,
} from "../types/api";
import {
  PlannedSecurityCheck,
  SecurityCheckExecutionResult,
  SecurityCheckPlan,
  SecurityFinding,
  SecurityScanCounts,
  SecurityScanDiagnostic,
  SecurityScanOptions,
  SecurityScanProgress,
  SecurityScanSummary,
} from "../types/security";
import { GeneratedTestCase, SyntheticAuthDescriptor } from "../types/testing";
import { AuthResolver } from "./auth-resolver";
import { ExecutionSecurityContext, LoopbackHttpExecutor } from "./http-executor";
import { validateLoopbackBaseUrl } from "./loopback-policy";
import {
  DEFAULT_REQUEST_TIMEOUT_MS,
  MAX_REQUEST_TIMEOUT_MS,
  MIN_REQUEST_TIMEOUT_MS,
} from "./request-builder";
import {
  SYNTHETIC_CORS_UNTRUSTED_ORIGIN,
  buildStaticCheckResult,
  deduplicateFindings,
  evaluateAuthProbeResponse,
  evaluateErrorDisclosureResponse,
  evaluateInputValidationProbeResponse,
  evaluateSecurityHeadersResponse,
  evaluateTlsTransportObservation,
  planSecurityChecks,
} from "./security-checks";

export const MAX_SECURITY_HTTP_REQUESTS = 100;
export const MAX_SECURITY_READONLY_CONCURRENCY = 2;
export const DEFAULT_AGGREGATE_SCAN_TIMEOUT_MS = 60_000;

const SYNTHETIC_INVALID_BEARER = "reqly-sec-invalid-bearer-000";
const SYNTHETIC_INVALID_BASIC = "cmVxbHktc2VjLWludmFsaWQ6aW52YWxpZA==";
const SYNTHETIC_INVALID_API_KEY = "reqly-sec-invalid-key-000";

const STRIPPED_AUTH_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "x-api-key",
]);

function normalizeBufferCa(
  trustedCa: SecurityScanOptions["trustedCa"]
): string | Buffer | Array<string | Buffer> | undefined {
  if (trustedCa === undefined) return undefined;
  if (Array.isArray(trustedCa)) {
    return trustedCa.map((item) =>
      typeof item === "string" || Buffer.isBuffer(item) ? item : Buffer.from(item)
    );
  }
  return typeof trustedCa === "string" || Buffer.isBuffer(trustedCa)
    ? trustedCa
    : Buffer.from(trustedCa);
}

function buildSyntheticAuthHeadersQueries(
  descriptor: SyntheticAuthDescriptor | undefined,
  baseHeaders: KeyValueEntry[],
  baseQueries: KeyValueEntry[]
): { headers: KeyValueEntry[]; queryParams: KeyValueEntry[] } {
  const headers = baseHeaders.map((h) => ({ ...h }));
  const queryParams = baseQueries.map((q) => ({ ...q }));

  if (!descriptor || descriptor.mode !== "synthetic-invalid") {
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

  return {
    headers: [
      ...headers.filter((h) => h.key.toLowerCase() !== "authorization"),
      { key: "Authorization", value: `Bearer ${SYNTHETIC_INVALID_BEARER}`, enabled: true },
    ],
    queryParams,
  };
}

function stripAuthSources(
  endpoint: DiscoveredEndpoint | undefined,
  headers: KeyValueEntry[],
  queryParams: KeyValueEntry[]
): { headers: KeyValueEntry[]; queryParams: KeyValueEntry[] } {
  const blockedHeaders = new Set(STRIPPED_AUTH_HEADERS);
  const blockedQuery = new Set<string>();

  for (const group of endpoint?.openapiContract?.securityAlternatives ?? []) {
    for (const scheme of group) {
      if (scheme.type === "apiKey" && scheme.headerOrParamName) {
        if (scheme.in === "header") {
          blockedHeaders.add(scheme.headerOrParamName.toLowerCase());
        } else if (scheme.in === "query") {
          blockedQuery.add(scheme.headerOrParamName);
        }
      }
    }
  }

  return {
    headers: headers.filter((h) => !blockedHeaders.has(h.key.trim().toLowerCase())),
    queryParams: queryParams.filter((q) => !blockedQuery.has(q.key.trim())),
  };
}

function schemeMatchesConfiguredAuth(
  scheme: OpenApiSecuritySchemeRef,
  auth: AuthenticationConfiguration
): boolean {
  if (auth.type === "none") return false;
  if (scheme.type === "http") {
    const lower = scheme.scheme?.toLowerCase();
    if (lower === "bearer") return auth.type === "bearer";
    if (lower === "basic") return auth.type === "basic";
    return false;
  }
  if (scheme.type === "apiKey") {
    if (auth.type !== "apiKey") return false;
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

function buildCancelledCheckResult(check: PlannedSecurityCheck): SecurityCheckExecutionResult {
  return {
    planId: check.planId,
    checkId: check.checkId,
    category: check.category,
    endpointId: check.endpointId,
    method: check.method,
    pathTemplate: check.pathTemplate,
    outcome: "cancelled",
    executedNetworkRequest: false,
    conclusive: false,
    evidenceCodes: ["SCAN_CANCELLED"],
    observations: [],
    findingIds: [],
    httpStatus: null,
    durationMs: 0,
    note: "Security check was cancelled before dispatch.",
  };
}

function buildBudgetExhaustedResult(check: PlannedSecurityCheck): SecurityCheckExecutionResult {
  return {
    planId: check.planId,
    checkId: check.checkId,
    category: check.category,
    endpointId: check.endpointId,
    method: check.method,
    pathTemplate: check.pathTemplate,
    outcome: "skipped",
    executedNetworkRequest: false,
    conclusive: false,
    evidenceCodes: ["BUDGET_LIMIT_REACHED"],
    observations: [{ code: "BUDGET_LIMIT_REACHED", count: 1 }],
    findingIds: [],
    httpStatus: null,
    durationMs: 0,
    note: "Skipped because scan HTTP request budget was reached.",
  };
}

function buildTransportErrorResult(
  check: PlannedSecurityCheck,
  code: RequestExecutionErrorCode,
  durationMs: number,
  executedNetworkRequest: boolean
): SecurityCheckExecutionResult {
  return {
    planId: check.planId,
    checkId: check.checkId,
    category: check.category,
    endpointId: check.endpointId,
    method: check.method,
    pathTemplate: check.pathTemplate,
    outcome: "error",
    executedNetworkRequest,
    conclusive: false,
    evidenceCodes: ["TRANSPORT_ERROR"],
    observations: [{ code: "TRANSPORT_ERROR", count: 1 }],
    findingIds: [],
    httpStatus: null,
    transportErrorCode: code,
    durationMs,
    note: `Transport failed (${code}) rather than proving a security vulnerability.`,
  };
}

function reconcileCounts(
  plan: SecurityCheckPlan,
  resultsByIndex: Array<SecurityCheckExecutionResult | undefined>,
  uniqueFindingsCount: number
): SecurityScanCounts {
  const plannedChecks = plan.checks;
  let passed = 0;
  let checksWithFindings = 0;
  let inconclusive = 0;
  let untested = 0;
  let skipped = 0;
  let notApplicable = 0;
  let cancelled = 0;
  let errors = 0;
  let executed = 0;
  let conclusive = 0;

  for (const r of resultsByIndex) {
    if (!r) continue;
    if (
      r.executedNetworkRequest ||
      r.outcome === "passed" ||
      r.outcome === "finding" ||
      r.outcome === "inconclusive" ||
      r.outcome === "error"
    ) {
      executed += 1;
    }
    if (
      r.conclusive &&
      r.outcome !== "not-applicable" &&
      r.outcome !== "skipped" &&
      r.outcome !== "untested" &&
      r.outcome !== "cancelled" &&
      r.outcome !== "error" &&
      r.confidence !== "suspected"
    ) {
      conclusive += 1;
    }

    if (r.outcome === "passed") passed += 1;
    else if (r.outcome === "finding") checksWithFindings += 1;
    else if (r.outcome === "inconclusive") inconclusive += 1;
    else if (r.outcome === "untested") untested += 1;
    else if (r.outcome === "skipped") skipped += 1;
    else if (r.outcome === "not-applicable") notApplicable += 1;
    else if (r.outcome === "cancelled") cancelled += 1;
    else if (r.outcome === "error") errors += 1;
  }

  return {
    candidateChecks: plan.candidateChecks,
    planned: plannedChecks.length,
    omittedDueToLimits: plan.omittedDueToLimits,
    omittedTotalByCategory: plan.omittedTotalByCategory,
    omittedApplicableByCategory: plan.omittedApplicableByCategory,
    applicable:
      Math.max(0, plannedChecks.length - notApplicable) +
      plan.omittedApplicableChecks,
    executed,
    conclusive,
    passed,
    findings: checksWithFindings,
    checksWithFindings,
    uniqueFindings: uniqueFindingsCount,
    inconclusive,
    untested,
    skipped,
    notApplicable,
    cancelled,
    errors,
  };
}

/**
 * Orchestrates deterministic security checks strictly through the single shared
 * `LoopbackHttpExecutor` (`recordInHistory: false`) so all Workspace Trust,
 * loopback pinning, TLS verification, origin credential scoping, and mutating
 * request confirmations remain intact.
 */
export class SecurityScanRunner {
  private activeScanId: string | null = null;

  constructor(
    private readonly deps: {
      httpExecutor: LoopbackHttpExecutor;
      securityContext: ExecutionSecurityContext;
      authResolver: AuthResolver;
    }
  ) {}

  public isRunning(): boolean {
    return this.activeScanId !== null;
  }

  public async runScan(params: {
    endpoints: DiscoveredEndpoint[];
    options: SecurityScanOptions;
  }): Promise<SecurityScanSummary> {
    const scanId = `scan_${randomUUID().replace(/-/g, "").slice(0, 20)}`;
    const startedAtMs = Date.now();
    const startedAt = new Date(startedAtMs).toISOString();

    const baseCheck = validateLoopbackBaseUrl(params.options.baseUrl);
    const targetOrigin =
      baseCheck.valid && baseCheck.url ? baseCheck.url.origin : "http://localhost:3000";
    const httpRequestBudget = Math.min(
      Math.max(1, Math.floor(params.options.maxHttpRequests ?? MAX_SECURITY_HTTP_REQUESTS)),
      MAX_SECURITY_HTTP_REQUESTS
    );

    if (this.activeScanId !== null) {
      return {
        scanId,
        scope: params.options.scope,
        workspaceId: params.options.workspaceId,
        workspaceFolder: params.options.workspaceFolder,
        targetOrigin,
        baseUrl: params.options.baseUrl,
        status: "failed",
        startedAt,
        completedAt: new Date().toISOString(),
        durationMs: 0,
        allowMutatingMethods: Boolean(params.options.allowMutatingMethods),
        planTruncated: false,
        budgetTruncated: false,
        httpRequestsUsed: 0,
        httpRequestBudget,
        counts: {
          candidateChecks: 0,
          planned: 0,
          omittedDueToLimits: 0,
          applicable: 0,
          executed: 0,
          conclusive: 0,
          passed: 0,
          findings: 0,
          checksWithFindings: 0,
          uniqueFindings: 0,
          inconclusive: 0,
          untested: 0,
          skipped: 0,
          notApplicable: 0,
          cancelled: 0,
          errors: 0,
        },
        results: [],
        findings: [],
        diagnostics: [
          {
            code: "CONCURRENT_SCAN_BLOCKED",
            severity: "error",
            message: `Security scan "${this.activeScanId}" is already active.`,
          },
        ],
      };
    }

    this.activeScanId = scanId;

    const aggregateTimeoutMs =
      params.options.aggregateTimeoutMs && params.options.aggregateTimeoutMs > 0
        ? Math.floor(params.options.aggregateTimeoutMs)
        : DEFAULT_AGGREGATE_SCAN_TIMEOUT_MS;
    const perRequestTimeoutMs = Math.min(
      Math.max(
        params.options.perRequestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS,
        MIN_REQUEST_TIMEOUT_MS
      ),
      MAX_REQUEST_TIMEOUT_MS
    );
    const readOnlyConcurrency = Math.min(
      Math.max(
        1,
        Math.floor(params.options.readOnlyConcurrency ?? MAX_SECURITY_READONLY_CONCURRENCY)
      ),
      MAX_SECURITY_READONLY_CONCURRENCY
    );
    const normalizedCa = normalizeBufferCa(params.options.trustedCa);

    const scanAbortController = new AbortController();
    let timedOut = false;
    const externalAbortHandler = (): void => {
      scanAbortController.abort();
    };
    if (params.options.signal) {
      if (params.options.signal.aborted) {
        scanAbortController.abort();
      } else {
        params.options.signal.addEventListener("abort", externalAbortHandler, {
          once: true,
        });
      }
    }

    const aggregateTimer = setTimeout(() => {
      timedOut = true;
      scanAbortController.abort();
    }, aggregateTimeoutMs);

    try {
      const plan = planSecurityChecks(params.endpoints, params.options);
      const diagnostics: SecurityScanDiagnostic[] = [...plan.diagnostics];
      const plannedChecks = plan.checks;
      const resultsByIndex: Array<SecurityCheckExecutionResult | undefined> = new Array(
        plannedChecks.length
      );
      const collectedFindings: SecurityFinding[] = [];

      // Fail closed immediately on untrusted workspace or unapproved loopback URL
      if (!this.deps.securityContext.isWorkspaceTrusted()) {
        diagnostics.push({
          code: "WORKSPACE_UNTRUSTED",
          severity: "error",
          message: "Security scans are disabled in untrusted workspaces.",
        });
        for (let i = 0; i < plannedChecks.length; i++) {
          const check = plannedChecks[i];
          resultsByIndex[i] =
            check.applicability === "applicable"
              ? {
                  ...buildStaticCheckResult(check),
                  outcome: "skipped",
                  note: "Skipped because workspace is untrusted.",
                }
              : buildStaticCheckResult(check);
        }
        const counts = reconcileCounts(plan, resultsByIndex, 0);
        return {
          scanId,
          scope: params.options.scope,
          workspaceId: params.options.workspaceId,
          workspaceFolder: params.options.workspaceFolder,
          targetOrigin,
          baseUrl: params.options.baseUrl,
          status: "failed",
          startedAt,
          completedAt: new Date().toISOString(),
          durationMs: Math.max(0, Date.now() - startedAtMs),
          allowMutatingMethods: Boolean(params.options.allowMutatingMethods),
          planTruncated: plan.planTruncated,
          budgetTruncated: false,
          scopeUnknown: params.endpoints.length === 0 || plan.planTruncated,
          httpRequestsUsed: 0,
          httpRequestBudget,
          counts,
          results: resultsByIndex as SecurityCheckExecutionResult[],
          findings: [],
          diagnostics,
        };
      }

      if (!baseCheck.valid || !baseCheck.url) {
        diagnostics.push({
          code: "UNAPPROVED_ORIGIN",
          severity: "error",
          message: baseCheck.error || "Target base URL is not an approved loopback origin.",
        });
        for (let i = 0; i < plannedChecks.length; i++) {
          const check = plannedChecks[i];
          resultsByIndex[i] =
            check.applicability === "applicable"
              ? {
                  ...buildStaticCheckResult(check),
                  outcome: "skipped",
                  note: "Skipped because target origin violates loopback policy.",
                }
              : buildStaticCheckResult(check);
        }
        const counts = reconcileCounts(plan, resultsByIndex, 0);
        return {
          scanId,
          scope: params.options.scope,
          workspaceId: params.options.workspaceId,
          workspaceFolder: params.options.workspaceFolder,
          targetOrigin,
          baseUrl: params.options.baseUrl,
          status: "failed",
          startedAt,
          completedAt: new Date().toISOString(),
          durationMs: Math.max(0, Date.now() - startedAtMs),
          allowMutatingMethods: Boolean(params.options.allowMutatingMethods),
          planTruncated: plan.planTruncated,
          budgetTruncated: false,
          scopeUnknown: true,
          httpRequestsUsed: 0,
          httpRequestBudget,
          counts,
          results: resultsByIndex as SecurityCheckExecutionResult[],
          findings: [],
          diagnostics,
        };
      }

      let httpRequestsUsed = 0;
      let budgetTruncated = false;
      let requestSequence = 0;

      const tryReserveHttpBudget = (): boolean => {
        if (httpRequestsUsed >= httpRequestBudget) {
          budgetTruncated = true;
          return false;
        }
        httpRequestsUsed += 1;
        return true;
      };

      const emitProgress = (
        status: SecurityScanProgress["status"],
        current?: PlannedSecurityCheck
      ): void => {
        if (!params.options.onProgress) return;
        const counts = reconcileCounts(
          plan,
          resultsByIndex,
          deduplicateFindings(collectedFindings).length
        );
        params.options.onProgress({
          scanId,
          status,
          ...counts,
          httpRequestsUsed,
          httpRequestBudget,
          currentEndpointId: current?.endpointId,
          currentCheckId: current?.checkId,
        });
      };

      // Resolve static planned checks upfront without opening sockets
      const endpointIndexGroups = new Map<
        string,
        { mutating: boolean; indices: number[] }
      >();

      for (let i = 0; i < plannedChecks.length; i++) {
        const check = plannedChecks[i];
        if (check.applicability !== "applicable") {
          resultsByIndex[i] = buildStaticCheckResult(check);
          continue;
        }
        const existing = endpointIndexGroups.get(check.endpointId);
        if (existing) {
          existing.indices.push(i);
          if (check.mutatingMethod) existing.mutating = true;
        } else {
          endpointIndexGroups.set(check.endpointId, {
            mutating: check.mutatingMethod,
            indices: [i],
          });
        }
      }

      emitProgress("running");

      const resolveConfiguredAuthIfValid = async (
        endpoint: DiscoveredEndpoint | undefined
      ): Promise<AuthenticationConfiguration> => {
        if (!endpoint) return { type: "none" };
        const candidate =
          params.options.endpointAuthOverrides?.[endpoint.id] ??
          params.options.configuredAuth;
        if (!candidate || candidate.type === "none") return { type: "none" };

        const alts = endpoint.openapiContract?.securityAlternatives ?? [];
        if (alts.length > 0) {
          const matched = alts.some(
            (g) => g.length === 1 && schemeMatchesConfiguredAuth(g[0], candidate)
          );
          if (!matched) return { type: "none" };
        }
        const hasCred = await this.deps.authResolver.hasCredentialForAuth(
          candidate,
          targetOrigin
        );
        return hasCred.ok ? candidate : { type: "none" };
      };

      const dispatchProbe = async (args: {
        check: PlannedSecurityCheck;
        tc?: GeneratedTestCase;
        auth: AuthenticationConfiguration;
        extraHeaders?: KeyValueEntry[];
        stripAuth?: boolean;
        syntheticInvalidAuth?: boolean;
      }) => {
        const { check, tc, auth } = args;
        const endpoint = check.endpointRef;

        const basePathTemplate = tc?.request.pathTemplate ?? check.pathTemplate;
        const basePathParams = tc ? { ...tc.request.pathParams } : {};
        let queryParams = tc ? [...tc.request.queryParams] : [];
        let headers = [
          ...(tc?.request.headers ?? []),
          ...(args.extraHeaders ?? []),
        ];

        if (args.stripAuth) {
          const stripped = stripAuthSources(endpoint, headers, queryParams);
          headers = stripped.headers;
          queryParams = stripped.queryParams;
        }

        if (args.syntheticInvalidAuth) {
          const synth = buildSyntheticAuthHeadersQueries(
            tc?.request.syntheticAuth,
            headers,
            queryParams
          );
          headers = synth.headers;
          queryParams = synth.queryParams;
        }

        const config: RequestConfiguration = {
          endpointId: check.endpointId,
          method: check.method,
          baseUrl: params.options.baseUrl,
          path: basePathTemplate,
          pathParams: basePathParams,
          queryParams,
          headers,
          body: tc?.request.bodyText ?? "",
          bodyContentType: tc?.request.bodyType ?? "none",
          auth,
          timeoutMs: perRequestTimeoutMs,
        };

        requestSequence += 1;
        return this.deps.httpExecutor.execute({
          requestId: `${scanId}:${requestSequence}`,
          config,
          workspaceId: params.options.workspaceId,
          signal: scanAbortController.signal,
          trustedTemplateUrl: `${targetOrigin}${check.pathTemplate}`,
          trustedCa: normalizedCa,
          recordInHistory: false,
        });
      };

      const runEndpointGroup = async (indices: number[]): Promise<void> => {
        // Ephemeral per-endpoint response cache kept strictly in memory during evaluation and cleared immediately after
        const capturedResponses: HttpResponse[] = [];
        let capturedTlsError: RequestExecutionErrorCode | undefined;
        let capturedCorsProbeResponse: HttpResponse | undefined;

        try {
          for (const idx of indices) {
            const check = plannedChecks[idx];
            if (scanAbortController.signal.aborted) {
              resultsByIndex[idx] = buildCancelledCheckResult(check);
              emitProgress("running", check);
              continue;
            }

            if (!this.deps.securityContext.isWorkspaceTrusted()) {
              resultsByIndex[idx] = {
                ...buildStaticCheckResult(check),
                outcome: "skipped",
                note: "Workspace trust was revoked during security scan.",
              };
              emitProgress("running", check);
              continue;
            }

            const itemStartMs = Date.now();
            const endpoint = check.endpointRef;

            if (
              check.checkId === "auth.missing-credentials" ||
              check.checkId === "auth.invalid-credentials"
            ) {
              if (!tryReserveHttpBudget()) {
                resultsByIndex[idx] = buildBudgetExhaustedResult(check);
                emitProgress("running", check);
                continue;
              }
              const res = await dispatchProbe({
                check,
                tc: check.probeTestCase,
                auth: { type: "none" },
                stripAuth: true,
                syntheticInvalidAuth: check.checkId === "auth.invalid-credentials",
              });
              const elapsed = Math.max(0, Date.now() - itemStartMs);

              if (!res.ok) {
                if (res.error.code === "TLS_ERROR") {
                  capturedTlsError = "TLS_ERROR";
                }
                if (res.error.cancelled) {
                  if (res.error.code === "USER_CANCELLED") {
                    diagnostics.push({
                      code: "MUTATING_CONFIRMATION_DECLINED",
                      severity: "info",
                      endpointId: check.endpointId,
                      checkId: check.checkId,
                      message: `User declined confirmation for ${check.method} ${check.pathTemplate}.`,
                    });
                  }
                  resultsByIndex[idx] = buildCancelledCheckResult(check);
                } else {
                  resultsByIndex[idx] = buildTransportErrorResult(
                    check,
                    res.error.code,
                    elapsed,
                    true
                  );
                }
                emitProgress("running", check);
                continue;
              }

              capturedResponses.push(res.response);
              const evaluated = evaluateAuthProbeResponse({
                check,
                response: res.response,
                durationMs: elapsed,
              });
              resultsByIndex[idx] = evaluated.result;
              if (evaluated.finding) collectedFindings.push(evaluated.finding);
              emitProgress("running", check);
              continue;
            }

            if (check.checkId === "validation.negative-contract") {
              if (!tryReserveHttpBudget()) {
                resultsByIndex[idx] = buildBudgetExhaustedResult(check);
                emitProgress("running", check);
                continue;
              }
              const authForValidation = check.probeTestCase?.request.useConfiguredAuth
                ? await resolveConfiguredAuthIfValid(endpoint)
                : ({ type: "none" } as AuthenticationConfiguration);

              if (scanAbortController.signal.aborted) {
                resultsByIndex[idx] = buildCancelledCheckResult(check);
                emitProgress("running", check);
                continue;
              }

              const res = await dispatchProbe({
                check,
                tc: check.probeTestCase,
                auth: authForValidation,
                stripAuth: !check.probeTestCase?.request.useConfiguredAuth,
              });
              const elapsed = Math.max(0, Date.now() - itemStartMs);

              if (!res.ok) {
                if (res.error.code === "TLS_ERROR") {
                  capturedTlsError = "TLS_ERROR";
                }
                if (res.error.cancelled) {
                  if (res.error.code === "USER_CANCELLED") {
                    diagnostics.push({
                      code: "MUTATING_CONFIRMATION_DECLINED",
                      severity: "info",
                      endpointId: check.endpointId,
                      checkId: check.checkId,
                      message: `User declined confirmation for ${check.method} ${check.pathTemplate}.`,
                    });
                  }
                  resultsByIndex[idx] = buildCancelledCheckResult(check);
                } else {
                  resultsByIndex[idx] = buildTransportErrorResult(
                    check,
                    res.error.code,
                    elapsed,
                    true
                  );
                }
                emitProgress("running", check);
                continue;
              }

              capturedResponses.push(res.response);
              const evaluated = evaluateInputValidationProbeResponse({
                check,
                response: res.response,
                durationMs: elapsed,
              });
              resultsByIndex[idx] = evaluated.result;
              if (evaluated.finding) collectedFindings.push(evaluated.finding);
              emitProgress("running", check);
              continue;
            }

            if (check.checkId === "error.sensitive-disclosure") {
              let executedReq = false;
              if (capturedResponses.length === 0 && !capturedTlsError) {
                if (!tryReserveHttpBudget()) {
                  resultsByIndex[idx] = buildBudgetExhaustedResult(check);
                  emitProgress("running", check);
                  continue;
                }
                executedReq = true;
                const authForBaseline = check.probeTestCase?.request.useConfiguredAuth
                  ? await resolveConfiguredAuthIfValid(endpoint)
                  : ({ type: "none" } as AuthenticationConfiguration);

                if (scanAbortController.signal.aborted) {
                  resultsByIndex[idx] = buildCancelledCheckResult(check);
                  emitProgress("running", check);
                  continue;
                }

                const res = await dispatchProbe({
                  check,
                  tc: check.probeTestCase,
                  auth: authForBaseline,
                });
                if (!res.ok) {
                  if (res.error.code === "TLS_ERROR") capturedTlsError = "TLS_ERROR";
                  resultsByIndex[idx] = res.error.cancelled
                    ? buildCancelledCheckResult(check)
                    : buildTransportErrorResult(
                        check,
                        res.error.code,
                        Math.max(0, Date.now() - itemStartMs),
                        true
                      );
                  emitProgress("running", check);
                  continue;
                }
                capturedResponses.push(res.response);
              }

              const evaluated = evaluateErrorDisclosureResponse({
                check,
                responses: capturedResponses,
                executedNetworkRequest: executedReq,
                durationMs: Math.max(0, Date.now() - itemStartMs),
              });
              resultsByIndex[idx] = evaluated.result;
              collectedFindings.push(...evaluated.findings);
              emitProgress("running", check);
              continue;
            }

            if (check.checkId === "headers.transport-and-cors") {
              let responseForHeaders = capturedCorsProbeResponse;
              let executedReq = false;

              if (!responseForHeaders) {
                const canSendDedicatedReadOnlyCorsProbe =
                  !check.mutatingMethod && tryReserveHttpBudget();

                if (canSendDedicatedReadOnlyCorsProbe) {
                  executedReq = true;
                  const authForHeaders = check.probeTestCase?.request.useConfiguredAuth
                    ? await resolveConfiguredAuthIfValid(endpoint)
                    : ({ type: "none" } as AuthenticationConfiguration);

                  if (scanAbortController.signal.aborted) {
                    resultsByIndex[idx] = buildCancelledCheckResult(check);
                    emitProgress("running", check);
                    continue;
                  }

                  const res = await dispatchProbe({
                    check,
                    tc: check.probeTestCase,
                    auth: authForHeaders,
                    extraHeaders: [
                      {
                        key: "Origin",
                        value: SYNTHETIC_CORS_UNTRUSTED_ORIGIN,
                        enabled: true,
                      },
                    ],
                  });
                  if (res.ok) {
                    capturedCorsProbeResponse = res.response;
                    capturedResponses.push(res.response);
                    responseForHeaders = res.response;
                  } else {
                    if (res.error.code === "TLS_ERROR") capturedTlsError = "TLS_ERROR";
                    if (res.error.cancelled) {
                      resultsByIndex[idx] = buildCancelledCheckResult(check);
                      emitProgress("running", check);
                      continue;
                    }
                    if (capturedResponses.length === 0) {
                      resultsByIndex[idx] = buildTransportErrorResult(
                        check,
                        res.error.code,
                        Math.max(0, Date.now() - itemStartMs),
                        true
                      );
                      emitProgress("running", check);
                      continue;
                    }
                    responseForHeaders = capturedResponses[0];
                  }
                } else if (capturedResponses.length > 0) {
                  responseForHeaders = capturedResponses[0];
                } else {
                  resultsByIndex[idx] = buildBudgetExhaustedResult(check);
                  emitProgress("running", check);
                  continue;
                }
              }

              const isSensitiveAuth = Boolean(
                params.options.sensitiveEndpoints?.[check.endpointId] &&
                  endpoint?.openapiContract?.securityRequired
              );
              const evaluated = evaluateSecurityHeadersResponse({
                check,
                response: responseForHeaders,
                targetOrigin,
                isSensitiveAuthenticated: isSensitiveAuth,
                executedNetworkRequest: executedReq,
                durationMs: Math.max(0, Date.now() - itemStartMs),
              });
              resultsByIndex[idx] = evaluated.result;
              collectedFindings.push(...evaluated.findings);
              emitProgress("running", check);
              continue;
            }

            if (check.checkId === "tls.transport-hygiene") {
              let executedReq = false;
              if (capturedResponses.length === 0 && !capturedTlsError) {
                if (!tryReserveHttpBudget()) {
                  resultsByIndex[idx] = buildBudgetExhaustedResult(check);
                  emitProgress("running", check);
                  continue;
                }
                executedReq = true;
                const res = await dispatchProbe({
                  check,
                  tc: check.probeTestCase,
                  auth: { type: "none" },
                });
                if (!res.ok) {
                  if (res.error.cancelled) {
                    resultsByIndex[idx] = buildCancelledCheckResult(check);
                    emitProgress("running", check);
                    continue;
                  }
                  if (res.error.code === "TLS_ERROR") {
                    capturedTlsError = "TLS_ERROR";
                  } else {
                    resultsByIndex[idx] = buildTransportErrorResult(
                      check,
                      res.error.code,
                      Math.max(0, Date.now() - itemStartMs),
                      true
                    );
                    emitProgress("running", check);
                    continue;
                  }
                } else {
                  capturedResponses.push(res.response);
                }
              }

              const lastSuccess = capturedResponses[capturedResponses.length - 1];
              const evaluated = evaluateTlsTransportObservation({
                check,
                targetOrigin,
                transportErrorCode: capturedTlsError,
                transportSuccess: Boolean(lastSuccess),
                httpStatus: lastSuccess ? lastSuccess.status : null,
                executedNetworkRequest: executedReq,
                durationMs: Math.max(0, Date.now() - itemStartMs),
              });
              resultsByIndex[idx] = evaluated.result;
              if (evaluated.finding) collectedFindings.push(evaluated.finding);
              emitProgress("running", check);
            }
          }
        } finally {
          // Immediately release any raw response payloads from temporary endpoint memory
          capturedResponses.length = 0;
          capturedCorsProbeResponse = undefined;
        }
      };

      const groups = Array.from(endpointIndexGroups.values());
      const readOnlyGroups = groups.filter((g) => !g.mutating);
      const mutatingGroups = groups.filter((g) => g.mutating);

      let roCursor = 0;
      const runReadOnlyWorker = async (): Promise<void> => {
        while (true) {
          if (scanAbortController.signal.aborted) return;
          const pos = roCursor;
          roCursor += 1;
          if (pos >= readOnlyGroups.length) return;
          await runEndpointGroup(readOnlyGroups[pos].indices);
        }
      };

      if (readOnlyGroups.length > 0) {
        const workers = Math.min(readOnlyConcurrency, readOnlyGroups.length);
        await Promise.all(
          Array.from({ length: workers }, () => runReadOnlyWorker())
        );
      }

      // Serialize state-changing endpoint checks strictly one at a time
      for (const mutGroup of mutatingGroups) {
        if (scanAbortController.signal.aborted) {
          for (const idx of mutGroup.indices) {
            resultsByIndex[idx] = buildCancelledCheckResult(plannedChecks[idx]);
          }
          continue;
        }
        await runEndpointGroup(mutGroup.indices);
      }

      // Fill any remaining checks cancelled mid-queue
      for (let i = 0; i < plannedChecks.length; i++) {
        if (!resultsByIndex[i]) {
          resultsByIndex[i] = buildCancelledCheckResult(plannedChecks[i]);
        }
      }

      if (budgetTruncated) {
        diagnostics.push({
          code: "SCAN_LIMIT_HTTP_BUDGET",
          severity: "warning",
          message: `HTTP request budget (${httpRequestBudget}) reached; remaining probes were skipped.`,
        });
      }
      if (timedOut) {
        diagnostics.push({
          code: "AGGREGATE_TIMEOUT_REACHED",
          severity: "warning",
          message: `Security scan exceeded aggregate timeout (${aggregateTimeoutMs}ms) and remaining work was cancelled.`,
        });
      } else if (scanAbortController.signal.aborted) {
        diagnostics.push({
          code: "SCAN_CANCELLED",
          severity: "info",
          message: "Security scan was cancelled.",
        });
      }

      const finalResults = resultsByIndex.filter(
        (r): r is SecurityCheckExecutionResult => Boolean(r)
      );
      const deduplicatedFindings = deduplicateFindings(collectedFindings);
      const counts = reconcileCounts(
        plan,
        resultsByIndex,
        deduplicatedFindings.length
      );
      const scopedEndpoints = params.endpoints.filter(
        (e) => e.workspaceFolder === params.options.workspaceFolder
      );
      const scopeUnknown =
        scopedEndpoints.length === 0 ||
        plan.planTruncated ||
        budgetTruncated ||
        scopedEndpoints.every((e) => !e.openapiContract && e.confidence === "inferred");

      const endpointFingerprints: Record<string, string> = {};
      for (const ep of scopedEndpoints) {
        endpointFingerprints[ep.id] = buildEndpointSecurityFingerprint(
          ep,
          params.options.endpointAuthPolicies?.[ep.id]
        );
      }

      const finalStatus: SecurityScanSummary["status"] = scanAbortController.signal.aborted
        ? "cancelled"
        : plan.planTruncated || budgetTruncated
        ? "limit-reached"
        : "completed";

      emitProgress(finalStatus);

      return {
        scanId,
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
        planTruncated: plan.planTruncated,
        budgetTruncated,
        scopeUnknown,
        endpointFingerprints,
        httpRequestsUsed,
        httpRequestBudget,
        counts,
        results: finalResults,
        findings: deduplicatedFindings,
        diagnostics,
      };
    } finally {
      clearTimeout(aggregateTimer);
      if (params.options.signal) {
        params.options.signal.removeEventListener("abort", externalAbortHandler);
      }
      this.activeScanId = null;
    }
  }
}
