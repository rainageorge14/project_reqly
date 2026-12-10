import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import { parseOpenApiSpecificationContent } from "../src/services/openapi-discovery";
import {
  buildDeterministicFindingId,
  deduplicateFindings,
  evaluateAuthProbeResponse,
  evaluateErrorDisclosureResponse,
  evaluateInputValidationProbeResponse,
  evaluateSecurityHeadersResponse,
  evaluateTlsTransportObservation,
  planSecurityChecks,
} from "../src/services/security-checks";
import { DiscoveredEndpoint, HttpResponse } from "../src/types/api";
import { PlannedSecurityCheck, SecurityScanOptions } from "../src/types/security";

function parseEndpoints(specObj: unknown): DiscoveredEndpoint[] {
  const res = parseOpenApiSpecificationContent({
    content: JSON.stringify(specObj),
    sourceFile: "openapi.json",
    workspaceFolder: "/workspace/api",
    appRoot: "/workspace/api",
  });
  assert.equal(res.success, true);
  return res.output.endpoints;
}

function makeHttpResponse(overrides: Partial<HttpResponse> = {}): HttpResponse {
  return {
    requestId: "req_sec_1",
    status: 200,
    statusText: "OK",
    latencyMs: 10,
    sizeBytes: 128,
    truncated: false,
    headers: { "content-type": "application/json" },
    contentType: "application/json",
    bodyText: JSON.stringify({ ok: true }),
    isJson: true,
    ...overrides,
  };
}

function baseOptions(overrides: Partial<SecurityScanOptions> = {}): SecurityScanOptions {
  return {
    scope: "workspace",
    baseUrl: "http://localhost:3000",
    workspaceId: "ws-sec",
    workspaceFolder: "/workspace/api",
    ...overrides,
  };
}

describe("Security Checks Planner & Evaluators (Phase 3D)", () => {
  it("plans checks without network I/O, respects public overrides, anonymous alternatives, combined auth, and excludes mutating methods by default", () => {
    const endpoints = parseEndpoints({
      openapi: "3.0.3",
      info: { title: "Security API", version: "1.0.0" },
      components: {
        securitySchemes: {
          bearerAuth: { type: "http", scheme: "bearer" },
          apiKeyAuth: { type: "apiKey", in: "header", name: "X-API-Key" },
        },
      },
      security: [{ bearerAuth: [] }],
      paths: {
        "/api/private": {
          get: {
            parameters: [
              { name: "q", in: "query", required: true, schema: { type: "integer", minimum: 1 } },
            ],
            responses: { "200": { description: "OK" }, "400": { description: "Bad" } },
          },
        },
        "/api/public-override": {
          get: {
            security: [],
            responses: { "200": { description: "Public" } },
          },
        },
        "/api/optional-anon": {
          get: {
            security: [{ bearerAuth: [] }, {}],
            responses: { "200": { description: "Optional" } },
          },
        },
        "/api/combined": {
          get: {
            security: [{ bearerAuth: [], apiKeyAuth: [] }],
            responses: { "200": { description: "Combined" } },
          },
        },
        "/api/mutating": {
          post: {
            requestBody: {
              required: true,
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["name"],
                    properties: { name: { type: "string", example: "n" } },
                  },
                },
              },
            },
            responses: { "201": { description: "Created" } },
          },
        },
      },
    });

    const plan = planSecurityChecks(endpoints, baseOptions());
    assert.equal(plan.planTruncated, false);

    const byEpAndCheck = new Map(
      plan.checks.map((c) => [`${c.pathTemplate}::${c.checkId}`, c])
    );

    assert.equal(
      byEpAndCheck.get("/api/private::auth.missing-credentials")?.applicability,
      "applicable"
    );
    assert.equal(
      byEpAndCheck.get("/api/private::validation.negative-contract")?.applicability,
      "applicable"
    );
    assert.equal(
      byEpAndCheck.get("/api/public-override::auth.missing-credentials")?.applicability,
      "not-applicable"
    );
    assert.equal(
      byEpAndCheck.get("/api/optional-anon::auth.missing-credentials")?.applicability,
      "not-applicable"
    );
    assert.equal(
      byEpAndCheck.get("/api/combined::auth.missing-credentials")?.applicability,
      "skipped"
    );
    assert.equal(
      byEpAndCheck.get("/api/combined::auth.missing-credentials")?.evidenceCodeIfStatic,
      "COMBINED_AUTH_UNSUPPORTED"
    );
    assert.equal(
      byEpAndCheck.get("/api/mutating::auth.missing-credentials")?.applicability,
      "skipped"
    );
    assert.equal(
      byEpAndCheck.get("/api/mutating::auth.missing-credentials")?.evidenceCodeIfStatic,
      "MUTATING_EXCLUDED"
    );
    // Plain local http -> TLS not-applicable
    assert.equal(
      byEpAndCheck.get("/api/private::tls.transport-hygiene")?.applicability,
      "not-applicable"
    );

    // Ensure no exploit/SQLi payloads exist in planned negative validation probe
    const inputProbe = byEpAndCheck.get("/api/private::validation.negative-contract")?.probeTestCase;
    assert.ok(inputProbe);
    const queryVals = inputProbe.request.queryParams.map((q) => q.value).join(" ");
    assert.equal(queryVals.includes("';--"), false);
  });

  it("marks authorization boundary checks untested when dual-identity or ownership/policy configuration is missing", () => {
    const endpoints = parseEndpoints({
      openapi: "3.0.3",
      info: { title: "Authz API", version: "1.0.0" },
      components: { securitySchemes: { bearerAuth: { type: "http", scheme: "bearer" } } },
      paths: {
        "/api/orders/{orderId}": {
          get: {
            security: [{ bearerAuth: [] }],
            parameters: [{ name: "orderId", in: "path", required: true, schema: { type: "string", example: "ord_1" } }],
            responses: { "200": { description: "OK" } },
          },
        },
      },
    });

    const missingIdentityPlan = planSecurityChecks(
      endpoints,
      baseOptions({ categories: ["authorization"] })
    );
    assert.equal(missingIdentityPlan.checks[0].applicability, "untested");
    assert.equal(missingIdentityPlan.checks[0].evidenceCodeIfStatic, "DUAL_IDENTITY_CONFIG_MISSING");

    const missingPolicyPlan = planSecurityChecks(
      endpoints,
      baseOptions({
        categories: ["authorization"],
        dualIdentityConfig: {
          primaryAuth: { type: "bearer", secretKeyId: "id-a" },
          secondaryAuth: { type: "bearer", secretKeyId: "id-b" },
          distinctIdentitiesConfirmed: true,
          disposableFixtureConfirmed: true,
          // Missing ownershipMap / expectedAccessPolicy
        },
      })
    );
    assert.equal(missingPolicyPlan.checks[0].applicability, "untested");
    assert.equal(missingPolicyPlan.checks[0].evidenceCodeIfStatic, "AUTHZ_OWNERSHIP_POLICY_MISSING");
  });

  it("interprets authentication probes conservatively across 401/403, 2xx, login 2xx, 3xx redirects, 404, and 5xx", () => {
    const check: PlannedSecurityCheck = {
      planId: "secp_auth_1",
      checkId: "auth.missing-credentials",
      category: "authentication",
      endpointId: "ep_1",
      workspaceFolder: "/workspace/api",
      method: "GET",
      pathTemplate: "/api/secret",
      mutatingMethod: false,
      applicability: "applicable",
      applicabilityReason: "Required",
    };

    const res401 = evaluateAuthProbeResponse({
      check,
      response: makeHttpResponse({ status: 401 }),
      durationMs: 5,
    });
    assert.equal(res401.result.outcome, "passed");

    const res200 = evaluateAuthProbeResponse({
      check,
      response: makeHttpResponse({ status: 200, bodyText: JSON.stringify({ data: [1, 2, 3] }) }),
      durationMs: 5,
    });
    assert.equal(res200.result.outcome, "finding");
    assert.equal(res200.finding?.confidence, "suspected");
    assert.equal(res200.finding?.severity, "medium");

    const resLogin200 = evaluateAuthProbeResponse({
      check,
      response: makeHttpResponse({ status: 200, bodyText: '{"error":"Authentication required"}' }),
      durationMs: 5,
    });
    assert.equal(resLogin200.result.outcome, "inconclusive");
    assert.equal(resLogin200.finding, undefined);

    assert.equal(
      evaluateAuthProbeResponse({
        check,
        response: makeHttpResponse({ status: 302 }),
        durationMs: 5,
      }).result.outcome,
      "inconclusive"
    );
    assert.equal(
      evaluateAuthProbeResponse({
        check,
        response: makeHttpResponse({ status: 404 }),
        durationMs: 5,
      }).result.outcome,
      "inconclusive"
    );
    assert.equal(
      evaluateAuthProbeResponse({
        check,
        response: makeHttpResponse({ status: 500 }),
        durationMs: 5,
      }).result.outcome,
      "inconclusive"
    );
  });

  it("detects stack trace and DB error disclosure using allowlisted indicator codes without persisting raw snippets", () => {
    const check: PlannedSecurityCheck = {
      planId: "secp_err_1",
      checkId: "error.sensitive-disclosure",
      category: "error-disclosure",
      endpointId: "ep_err",
      workspaceFolder: "/workspace/api",
      method: "GET",
      pathTemplate: "/api/crash",
      mutatingMethod: false,
      applicability: "applicable",
      applicabilityReason: "Error disclosure check",
    };

    const rawSecretPath = "C:\\Users\\alice_secret_user\\repo\\src\\db.ts";
    const rawSql = "PrismaClientKnownRequestError: PostgreSQL query failed near SECRET_COL";
    const body = `Error at handler (${rawSecretPath}:42:10)\n${rawSql}`;

    const evaluated = evaluateErrorDisclosureResponse({
      check,
      responses: [makeHttpResponse({ status: 500, bodyText: body })],
      executedNetworkRequest: false,
      durationMs: 2,
    });

    assert.equal(evaluated.result.outcome, "finding");
    assert.equal(evaluated.findings.length, 1);
    const f = evaluated.findings[0];
    assert.equal(f.evidenceCode, "DATABASE_ERROR_INDICATOR");
    assert.ok(f.observations.some((o) => o.code === "STACK_TRACE_INDICATOR"));
    assert.ok(f.observations.some((o) => o.code === "INTERNAL_PATH_INDICATOR"));
    assert.ok(f.localDevContext.toLowerCase().includes("local development"));

    const serialized = JSON.stringify(f);
    assert.equal(serialized.includes("alice_secret_user"), false);
    assert.equal(serialized.includes("SECRET_COL"), false);
  });

  it("evaluates headers contextually without false-positive CORS/HSTS/nosniff penalties and deduplicates findings stably", () => {
    const check: PlannedSecurityCheck = {
      planId: "secp_hdr_1",
      checkId: "headers.transport-and-cors",
      category: "security-headers",
      endpointId: "ep_hdr",
      workspaceFolder: "/workspace/api",
      method: "GET",
      pathTemplate: "/api/data",
      mutatingMethod: false,
      applicability: "applicable",
      applicabilityReason: "Headers check",
    };

    // Public JSON with wildcard CORS & no HSTS & no nosniff over local HTTP -> PASSES cleanly
    const publicJsonOk = evaluateSecurityHeadersResponse({
      check,
      response: makeHttpResponse({
        status: 200,
        headers: {
          "content-type": "application/json",
          "access-control-allow-origin": "*",
        },
      }),
      targetOrigin: "http://localhost:3000",
      isSensitiveAuthenticated: false,
      executedNetworkRequest: true,
      durationMs: 4,
    });
    assert.equal(publicJsonOk.result.outcome, "passed");
    assert.equal(publicJsonOk.findings.length, 0);

    // Reflected untrusted origin with credentials: true -> conservative suspected medium finding
    const permissiveCors = evaluateSecurityHeadersResponse({
      check,
      response: makeHttpResponse({
        status: 200,
        headers: {
          "content-type": "application/json",
          "access-control-allow-origin": "https://untrusted-origin.example.invalid",
          "access-control-allow-credentials": "true",
        },
      }),
      targetOrigin: "http://localhost:3000",
      isSensitiveAuthenticated: false,
      executedNetworkRequest: true,
      durationMs: 4,
    });
    assert.equal(permissiveCors.result.outcome, "finding");
    assert.equal(permissiveCors.findings[0].evidenceCode, "PERMISSIVE_CORS_WITH_CREDENTIALS");
    assert.equal(permissiveCors.findings[0].confidence, "suspected");

    // Finding deduplication & stable IDs
    const id1 = buildDeterministicFindingId({
      workspaceFolder: "/workspace/api",
      endpointId: "ep_hdr",
      checkId: "headers.transport-and-cors",
      category: "security-headers",
      evidenceCode: "PERMISSIVE_CORS_WITH_CREDENTIALS",
    });
    const deduped = deduplicateFindings([permissiveCors.findings[0], permissiveCors.findings[0]]);
    assert.equal(deduped.length, 1);
    assert.equal(deduped[0].findingId, id1);

    // Validation & TLS conservative observations
    const val500 = evaluateInputValidationProbeResponse({
      check: { ...check, checkId: "validation.negative-contract", category: "input-validation" },
      response: makeHttpResponse({ status: 500 }),
      durationMs: 3,
    });
    assert.equal(val500.result.outcome, "finding");
    assert.equal(val500.finding?.evidenceCode, "INPUT_VALIDATION_5XX_CRASH");

    const tlsErr = evaluateTlsTransportObservation({
      check: { ...check, checkId: "tls.transport-hygiene", category: "tls-transport" },
      targetOrigin: "https://localhost:3443",
      transportErrorCode: "TLS_ERROR",
      transportSuccess: false,
      httpStatus: null,
      executedNetworkRequest: true,
      durationMs: 12,
    });
    assert.equal(tlsErr.result.outcome, "finding");
    assert.equal(tlsErr.finding?.evidenceCode, "TLS_VERIFICATION_FAILED");

    // Sensitive Cache-Control and browser document nosniff contextual rules
    const sensitiveHtmlWeak = evaluateSecurityHeadersResponse({
      check,
      response: makeHttpResponse({
        status: 200,
        headers: {
          "content-type": "text/html; charset=utf-8",
        },
        contentType: "text/html",
      }),
      targetOrigin: "http://localhost:3000",
      isSensitiveAuthenticated: true,
      executedNetworkRequest: true,
      durationMs: 3,
    });
    assert.equal(sensitiveHtmlWeak.result.outcome, "finding");
    assert.ok(
      sensitiveHtmlWeak.findings.some((f) => f.evidenceCode === "MISSING_X_CONTENT_TYPE_OPTIONS")
    );
    assert.ok(
      sensitiveHtmlWeak.findings.some((f) => f.evidenceCode === "SENSITIVE_CACHE_CONTROL_WEAK")
    );
  });

  it("marks authentication untested for inferred Next.js routes, tracks candidate/omitted counts on plan truncation, and keeps suspected error findings non-conclusive (Phase 3E)", () => {
    const inferredRoute: DiscoveredEndpoint = {
      id: "ep_GET_inferred_001",
      workspaceFolder: "/workspace/api",
      method: "GET",
      path: "/api/internal/report",
      primarySource: "nextjs-app-router",
      confidence: "inferred",
      runtimeVerified: false,
      sources: [
        {
          source: "nextjs-app-router",
          confidence: "inferred",
          workspaceFolder: "/workspace/api",
          sourceFile: "/workspace/api/app/api/internal/report/route.ts",
        },
      ],
      tags: [],
      parameters: [],
    };

    const inferredPlan = planSecurityChecks([inferredRoute], baseOptions());
    const authCheck = inferredPlan.checks.find((c) => c.checkId === "auth.missing-credentials");
    assert.equal(authCheck?.applicability, "untested");
    assert.equal(authCheck?.evidenceCodeIfStatic, "UNKNOWN_AUTH_REQUIREMENT");

    const truncatedPlan = planSecurityChecks(
      [inferredRoute],
      baseOptions({ maxPlannedChecks: 2 })
    );
    assert.equal(truncatedPlan.planTruncated, true);
    assert.equal(truncatedPlan.checks.length, 2);
    assert.ok(truncatedPlan.candidateChecks >= 7);
    assert.equal(
      truncatedPlan.omittedDueToLimits,
      truncatedPlan.candidateChecks - truncatedPlan.checks.length
    );

    // Suspected DB error finding must NOT mark conclusive: true
    const dbErr = evaluateErrorDisclosureResponse({
      check: {
        planId: "secp_err_db",
        checkId: "error.sensitive-disclosure",
        category: "error-disclosure",
        endpointId: "ep_err",
        workspaceFolder: "/workspace/api",
        method: "GET",
        pathTemplate: "/api/crash",
        mutatingMethod: false,
        applicability: "applicable",
        applicabilityReason: "Error disclosure check",
      },
      responses: [makeHttpResponse({ status: 500, bodyText: "PrismaClientKnownRequestError: fail" })],
      executedNetworkRequest: false,
      durationMs: 2,
    });
    assert.equal(dbErr.findings[0].confidence, "suspected");
    assert.equal(dbErr.result.conclusive, false);
  });
});
