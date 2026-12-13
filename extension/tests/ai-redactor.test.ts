import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import {
  buildSanitizedFailureDigest,
  enforceDefenseInDepthOnDigest,
  sanitizeEndpointForAi,
  sanitizeStructuralJsonPath,
  validateSanitizedFailureDigest,
} from "../src/services/ai-redactor";
import { buildGroundedFailurePrompt } from "../src/services/ai-prompt-builder";
import { DiscoveredEndpoint } from "../src/types/api";
import { SecurityFinding } from "../src/types/security";
import { TestCaseExecutionResult } from "../src/types/testing";

function makeBaseTestResult(
  overrides: Partial<TestCaseExecutionResult> = {}
): TestCaseExecutionResult {
  return {
    testCaseId: "tc_internal_run_001",
    endpointId: "ep_internal_uuid_123",
    workspaceFolder: "C:\\Users\\dev\\secret-workspace",
    specId: "spec_secret_id",
    method: "GET",
    pathTemplate: "/api/schema-mismatch",
    category: "valid-baseline",
    variant: "positive",
    confidence: "confirmed",
    status: "failed",
    startedAt: "2026-12-13T00:00:00Z",
    completedAt: "2026-12-13T00:00:01Z",
    durationMs: 25,
    httpStatus: 200,
    httpLatencyMs: 25,
    responseSizeBytes: 128,
    assertionSummary: {
      total: 2,
      passed: 1,
      failed: 1,
      warning: 0,
      unverified: 0,
      notApplicable: 0,
    },
    assertions: [
      {
        assertionId: "a1",
        type: "json-schema",
        provenance: "documented",
        strict: true,
        outcome: "failed",
        message: "Raw message should never leak",
        diagnostics: [
          {
            code: "SCHEMA_VIOLATION",
            severity: "error",
            message: "Expected boolean at $.verified but got secret_value_123",
            jsonPath: "$.verified",
          },
        ],
      },
    ],
    diagnostics: [],
    ...overrides,
  };
}

describe("AI Privacy Redactor — Diagnostic Projections (Phase 4C)", () => {
  it("projects failed documented status and schema mismatch assertions without leaking raw property names or messages", () => {
    const res = buildSanitizedFailureDigest({
      kind: "failed-test",
      testResult: makeBaseTestResult({
        assertions: [
          {
            assertionId: "a_status",
            type: "status-in",
            provenance: "documented",
            strict: true,
            outcome: "failed",
            message: "Expected 201 received 200 with secret_token=abc",
            diagnostics: [
              {
                code: "STATUS_MISMATCH",
                severity: "error",
                message: "HTTP 200 != 201",
              },
            ],
          },
          {
            assertionId: "a_schema",
            type: "json-schema",
            provenance: "documented",
            strict: true,
            outcome: "failed",
            message: "Type mismatch at $.sensitiveUserAccount.ssn",
            diagnostics: [
              {
                code: "SCHEMA_VIOLATION",
                severity: "error",
                message: "Wrong type",
                jsonPath: "$.sensitiveUserAccount.ssn",
              },
              {
                code: "REQUIRED_FIELD_MISSING",
                severity: "error",
                message: "Missing required field",
                jsonPath: "$.items[0].internalSecretCode",
              },
            ],
          },
        ],
      }),
    });

    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.digest.targetKind, "failed-test");
      assert.equal(res.digest.endpointLabel, "/segment_1/segment_2");
      assert.equal(res.digest.observedHttpStatus, 200);
      const serialized = JSON.stringify(res.digest);
      assert.equal(serialized.includes("sensitiveUserAccount"), false);
      assert.equal(serialized.includes("internalSecretCode"), false);
      assert.equal(serialized.includes("secret_token"), false);
      assert.equal(serialized.includes("tc_internal_run_001"), false);
      assert.equal(serialized.includes("ep_internal_uuid_123"), false);
      assert.equal(serialized.includes("secret-workspace"), false);
      assert.deepEqual(res.digest.testMetadata?.assertions[1].structuralPaths, [
        "$.field_1.field_2",
        "$.field_1[0].field_2",
      ]);
    }
  });

  it("projects partial schema validation, heuristic observations, transport timeouts, and auth rejections accurately", () => {
    const partialHeuristic = buildSanitizedFailureDigest({
      kind: "failed-test",
      testResult: makeBaseTestResult({
        status: "inconclusive",
        httpStatus: 401,
        assertions: [
          {
            assertionId: "a_heur",
            type: "status-non-5xx",
            provenance: "heuristic",
            strict: false,
            outcome: "warning",
            message: "Heuristic warning",
            diagnostics: [{ code: "HEURISTIC_MISMATCH", severity: "warning", message: "Warn" }],
          },
          {
            assertionId: "a_partial",
            type: "json-schema",
            provenance: "documented",
            strict: true,
            outcome: "unverified",
            partialValidation: true,
            message: "Partial schema",
            diagnostics: [
              { code: "UNSUPPORTED_SCHEMA_KEYWORD", severity: "warning", message: "oneOf" },
            ],
          },
        ],
      }),
    });

    assert.equal(partialHeuristic.ok, true);
    if (partialHeuristic.ok) {
      assert.equal(partialHeuristic.digest.observedHttpStatus, 401);
      assert.equal(partialHeuristic.digest.statusClass, "4xx");
      assert.equal(partialHeuristic.digest.testMetadata?.assertions[0].provenance, "heuristic");
      assert.equal(partialHeuristic.digest.testMetadata?.assertions[1].partialValidation, true);
      assert.ok(
        partialHeuristic.digest.limitations.some((l) => l.includes("Heuristic expectations"))
      );
    }

    const timeoutRes = buildSanitizedFailureDigest({
      kind: "failed-test",
      testResult: makeBaseTestResult({
        status: "error",
        httpStatus: null,
        httpLatencyMs: 30_000,
        transportErrorCode: "TIMEOUT",
        assertions: [],
      }),
    });
    assert.equal(timeoutRes.ok, true);
    if (timeoutRes.ok) {
      assert.equal(timeoutRes.digest.transportErrorCode, "TIMEOUT");
      assert.equal(timeoutRes.digest.observedHttpStatus, null);
      assert.equal(timeoutRes.digest.statusClass, "none");
    }
  });

  it("projects security findings conservatively while keeping informational findings distinct from confirmed vulnerabilities", () => {
    const infoFinding: SecurityFinding = {
      findingId: "find_internal_001",
      endpointId: "ep_001",
      endpointPath: "/api/debug-error",
      method: "GET",
      checkId: "error.sensitive-disclosure",
      category: "error-disclosure",
      outcome: "finding",
      severity: "informational",
      confidence: "confirmed",
      evidenceCode: "STACK_TRACE_INDICATOR",
      observations: [{ code: "STACK_TRACE_INDICATOR", count: 1, detail: "SimulatedError at C:\\secret\\app.ts:42" }],
      httpStatus: 500,
      explanation: "Custom verbose explanation C:\\secret\\path",
      recommendation: "Recommendation",
      localDevContext: "Local dev debug context",
      timestamp: "2026-12-13T00:00:00Z",
    };

    const resInfo = buildSanitizedFailureDigest({
      kind: "security-finding",
      finding: infoFinding,
    });
    assert.equal(resInfo.ok, true);
    if (resInfo.ok) {
      assert.equal(resInfo.digest.securityMetadata?.isInformationalObservation, true);
      assert.equal(resInfo.digest.securityMetadata?.confidenceStatus, "informational-observation");
      assert.equal(JSON.stringify(resInfo.digest).includes("C:\\secret"), false);
      assert.equal(JSON.stringify(resInfo.digest).includes("find_internal_001"), false);
    }

    const confirmedFinding: SecurityFinding = {
      ...infoFinding,
      checkId: "auth.missing-credentials",
      category: "authentication",
      severity: "high",
      confidence: "confirmed",
      evidenceCode: "UNAUTHENTICATED_2XX_OBSERVED",
      httpStatus: 200,
      endpointPath: "/api/profile",
    };
    const resConfirmed = buildSanitizedFailureDigest({
      kind: "security-finding",
      finding: confirmedFinding,
    });
    assert.equal(resConfirmed.ok, true);
    if (resConfirmed.ok) {
      assert.equal(resConfirmed.digest.securityMetadata?.isInformationalObservation, false);
      assert.equal(resConfirmed.digest.securityMetadata?.confidenceStatus, "confirmed-observation");
    }
  });

  it("projects manual HTTP errors cleanly and rejects missing evidence or skipped/cancelled/passed/unsupported inputs", () => {
    const manualRes = buildSanitizedFailureDigest({
      kind: "manual-response",
      snapshot: {
        snapshotId: "snap_1",
        capturedAt: "2026-12-13T00:00:00Z",
        method: "POST",
        pathTemplate: "/api/orders/98765",
        status: 502,
        latencyMs: 140,
        sizeBytes: 256,
        contentType: "application/vnd.custom+json; charset=utf-8",
        truncated: false,
      },
    });
    assert.equal(manualRes.ok, true);
    if (manualRes.ok) {
      assert.equal(manualRes.digest.mediaType, "application/json");
      assert.equal(manualRes.digest.endpointLabel, "/segment_1/segment_2/{param_1}");
      assert.equal(manualRes.digest.statusClass, "5xx");
    }

    assert.equal(
      buildSanitizedFailureDigest({
        kind: "manual-response",
        snapshot: {
          snapshotId: "snap_empty",
          capturedAt: "2026-12-13T00:00:00Z",
          method: "GET",
          pathTemplate: "/api/health",
          status: 0,
          latencyMs: 0,
          sizeBytes: 0,
          truncated: false,
        },
      }).ok,
      false
    );

    for (const nonFailure of ["passed", "skipped", "cancelled"] as const) {
      assert.equal(
        buildSanitizedFailureDigest({
          kind: "failed-test",
          testResult: makeBaseTestResult({ status: nonFailure }),
        }).ok,
        false
      );
    }

    assert.equal(
      buildSanitizedFailureDigest({ kind: "unknown" } as never).ok,
      false
    );
  });

  it("normalizes unknown assertion, transport, and security codes instead of forwarding arbitrary strings", () => {
    const r = buildSanitizedFailureDigest({
      kind: "failed-test",
      testResult: makeBaseTestResult({
        transportErrorCode: "ARBITRARY_HOST_LEAK_CODE" as never,
        assertions: [
          {
            assertionId: "a1",
            type: "json-schema",
            provenance: "documented",
            strict: true,
            outcome: "failed",
            message: "msg",
            diagnostics: [
              {
                code: "CUSTOM_ARBITRARY_STRING" as never,
                severity: "error",
                message: "raw",
              },
            ],
          },
        ],
      }),
    });
    assert.equal(r.ok, true);
    if (r.ok) {
      assert.equal(r.digest.transportErrorCode, "UNKNOWN_TRANSPORT_ERROR");
      assert.deepEqual(r.digest.testMetadata?.assertions[0].diagnosticCodes, [
        "UNSUPPORTED_DIAGNOSTIC",
      ]);
    }
  });
});

describe("AI Privacy Redactor — Sensitive Exclusion Guarantees (Phase 4C)", () => {
  it("never exposes sentinel secrets, bodies, headers, cookies, JWTs, API keys, emails, DB URLs, or examples", () => {
    const sentinels = [
      "SENTINEL_RAW_REQ_BODY_999",
      "SENTINEL_RAW_RESP_BODY_888",
      "Bearer SENTINEL_BEARER_TOKEN_777",
      "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzZW50aW5lbCJ9.sig1234567890",
      "AIzaSentinelGeminiKey_ABCDEF123456789",
      "SENTINEL_PASSWORD_VALUE",
      "alice.sentinel@private.corp",
      "C:\\Users\\admin\\repos\\secret-app\\route.ts",
      "postgres://admin:pass@db.internal:5432/prod",
      "550e8400-e29b-41d4-a716-446655440000",
      "SENTINEL_COOKIE_SID=xyz",
      "openapi_example_secret_value",
      "openapi_default_secret_value",
    ];

    const dirtyEndpoint: DiscoveredEndpoint = {
      id: "ep_dirty",
      workspaceFolder: "C:\\Users\\admin\\repos\\secret-app",
      method: "POST",
      path: "/api/users/alice.sentinel@private.corp/orders/550e8400-e29b-41d4-a716-446655440000",
      primarySource: "openapi",
      confidence: "confirmed",
      runtimeVerified: false,
      sources: [
        {
          source: "openapi",
          confidence: "confirmed",
          workspaceFolder: "secret-ws",
          sourceFile: "C:\\Users\\admin\\repos\\secret-app\\openapi.json",
        },
      ],
      summary: "SENTINEL_RAW_REQ_BODY_999 openapi_example_secret_value",
      description: "postgres://admin:pass@db.internal:5432/prod",
      tags: [],
      parameters: [
        {
          name: "Authorization",
          location: "header",
          required: true,
          value: "Bearer SENTINEL_BEARER_TOKEN_777",
          enabled: true,
        },
      ],
      openapiContract: {
        parameters: [
          {
            name: "api_key",
            location: "query",
            required: true,
            example: "openapi_example_secret_value",
            defaultValue: "openapi_default_secret_value",
          },
        ],
        requestBody: {
          required: true,
          contentType: "application/json",
          supportedContentTypes: ["application/json"],
          example: { secretBody: "SENTINEL_RAW_REQ_BODY_999" },
        },
        responses: [{ statusCode: 200, example: { data: "SENTINEL_RAW_RESP_BODY_888" } }],
        securityAlternatives: [],
        securityRequired: false,
        securityExplicitlyPublic: true,
      },
    };

    const dirtyResult = {
      ...makeBaseTestResult({
        pathTemplate: dirtyEndpoint.path,
        assertions: [
          {
            assertionId: "a_dirty",
            type: "json-schema" as const,
            provenance: "documented" as const,
            strict: true,
            outcome: "failed" as const,
            message: `Failed on ${sentinels.join(" | ")}`,
            diagnostics: [
              {
                code: "SCHEMA_VIOLATION" as const,
                severity: "error" as const,
                message: sentinels.join(" "),
                jsonPath: "$.userCredentials.accessToken",
              },
            ],
          },
        ],
      }),
      // Simulate unexpected extra properties carrying sensitive raw payloads
      rawResponseBody: "SENTINEL_RAW_RESP_BODY_888",
      rawRequestBody: "SENTINEL_RAW_REQ_BODY_999",
      headers: { Authorization: "Bearer SENTINEL_BEARER_TOKEN_777", Cookie: "SENTINEL_COOKIE_SID=xyz" },
      errorMessage: "AIzaSentinelGeminiKey_ABCDEF123456789 SENTINEL_PASSWORD_VALUE",
    } as unknown as TestCaseExecutionResult;

    const digestRes = buildSanitizedFailureDigest({
      kind: "failed-test",
      testResult: dirtyResult,
      endpoint: dirtyEndpoint,
    });

    assert.equal(digestRes.ok, true);
    if (!digestRes.ok) return;

    const promptRes = buildGroundedFailurePrompt(digestRes.digest);
    assert.equal(promptRes.ok, true);
    if (!promptRes.ok) return;

    const combinedText = `${JSON.stringify(digestRes.digest)}\n${promptRes.promptPackage.systemInstruction}\n${promptRes.promptPackage.userPrompt}`;
    for (const sentinel of sentinels) {
      assert.equal(
        combinedText.includes(sentinel),
        false,
        `Sentinel secret leaked: ${sentinel}`
      );
    }
    assert.equal(combinedText.includes("userCredentials"), false);
    assert.equal(combinedText.includes("accessToken"), false);
    assert.equal(digestRes.digest.endpointLabel, "/segment_1/segment_2/{param_1}/segment_3/{param_2}");
  });

  it("blocks direct path/IP/key leaks via defense-in-depth validator and executes zero I/O or result mutation", () => {
    assert.equal(sanitizeEndpointForAi("https://internal.corp:8080/api/items").endpointLabel, "/[opaque-route]");
    assert.equal(sanitizeEndpointForAi("/api/reset/secretToken1234567890").endpointLabel, "/segment_1/segment_2/{param_1}");
    assert.equal(sanitizeStructuralJsonPath("$.passwordHash[0].apiKey").structuralPath, "$.field_1[0].field_2");

    // Forged digest with embedded IP/secret fails closed
    const forged = {
      schemaVersion: "1.0.0",
      targetKind: "manual-response" as const,
      method: "GET" as const,
      endpointLabel: "10.0.0.5",
      observedHttpStatus: 500,
      statusClass: "5xx" as const,
      mediaType: "none" as const,
      latencyMs: 10,
      responseSizeBytes: 0,
      omittedDueToLimits: false,
      intentionalInformationLosses: [],
      limitations: [],
    };
    assert.equal(enforceDefenseInDepthOnDigest(forged).valid, false);
    assert.equal(buildGroundedFailurePrompt(forged).ok, false);

    // Ensure Phase 4C modules import zero network, SecretStorage, or fs modules
    for (const file of ["ai-redactor.ts", "ai-prompt-builder.ts"]) {
      const src = fs.readFileSync(
        path.join(process.cwd(), "src", "services", file),
        "utf8"
      );
      assert.equal(/node:https?|secret-storage|SecretStorageService|\bfs\b/.test(src), false);
    }
  });

  it("Static sensitive endpoint names excluded from outgoing context", () => {
    const confidentialRoute = "/api/confidential-merger-project-apollo/customers/acme-payroll/{accountId}";
    const localTest = makeBaseTestResult({ pathTemplate: confidentialRoute });
    const digestRes = buildSanitizedFailureDigest({
      kind: "failed-test",
      testResult: localTest,
    });
    assert.equal(digestRes.ok, true);
    if (!digestRes.ok) return;

    assert.equal(
      digestRes.digest.endpointLabel,
      "/segment_1/segment_2/segment_3/segment_4/{param_1}"
    );
    const promptRes = buildGroundedFailurePrompt(digestRes.digest);
    assert.equal(promptRes.ok, true);
    if (!promptRes.ok) return;

    const outgoing = `${JSON.stringify(digestRes.digest)}\n${promptRes.promptPackage.userPrompt}`;
    for (const secretTerm of [
      "confidential",
      "merger",
      "apollo",
      "customers",
      "acme",
      "payroll",
      "accountId",
    ]) {
      assert.equal(outgoing.includes(secretTerm), false, `Static route term leaked: ${secretTerm}`);
    }
    // Original pathTemplate remains untouched locally for UI association
    assert.equal(localTest.pathTemplate, confidentialRoute);
    assert.ok(
      digestRes.digest.limitations.some((l) => l.includes("opaque endpoint labeling"))
    );
  });

  it("Unknown nested digest properties rejected", () => {
    const validRes = buildSanitizedFailureDigest({
      kind: "failed-test",
      testResult: makeBaseTestResult(),
      endpoint: {
        id: "ep_1",
        workspaceFolder: "ws",
        method: "GET",
        path: "/api/schema-mismatch",
        primarySource: "openapi",
        confidence: "confirmed",
        runtimeVerified: false,
        sources: [],
        tags: [],
        parameters: [],
        openapiContract: {
          parameters: [],
          responses: [
            {
              statusCode: 200,
              schema: { type: "object", required: ["id"], properties: { id: { type: "string" } } },
            },
          ],
          securityAlternatives: [],
          securityRequired: false,
          securityExplicitlyPublic: true,
        },
      },
    });
    assert.equal(validRes.ok, true);
    if (!validRes.ok) return;

    const base = validRes.digest;
    const unknownRoot = { ...base, unexpectedRootField: "harmless" };
    assert.equal(validateSanitizedFailureDigest(unknownRoot).valid, false);
    assert.equal(buildGroundedFailurePrompt(unknownRoot as never).ok, false);

    const unknownTestMeta = {
      ...base,
      testMetadata: { ...base.testMetadata!, hiddenDetail: "leak" },
    };
    assert.equal(validateSanitizedFailureDigest(unknownTestMeta).valid, false);

    const unknownAssertion = {
      ...base,
      testMetadata: {
        ...base.testMetadata!,
        assertions: [{ ...base.testMetadata!.assertions[0], rawMessage: "secret" }],
      },
    };
    assert.equal(validateSanitizedFailureDigest(unknownAssertion).valid, false);

    const unknownSchemaMeta = {
      ...base,
      testMetadata: {
        ...base.testMetadata!,
        schemaConstraints: {
          ...base.testMetadata!.schemaConstraints!,
          rawPropertyName: "ssn",
        },
      },
    };
    assert.equal(validateSanitizedFailureDigest(unknownSchemaMeta).valid, false);

    const secRes = buildSanitizedFailureDigest({
      kind: "security-finding",
      finding: {
        findingId: "f1",
        endpointId: "e1",
        endpointPath: "/api/profile",
        method: "GET",
        checkId: "auth.missing-credentials",
        category: "authentication",
        outcome: "finding",
        severity: "high",
        confidence: "confirmed",
        evidenceCode: "UNAUTHENTICATED_2XX_OBSERVED",
        observations: [{ code: "UNAUTHENTICATED_2XX_OBSERVED", count: 1 }],
        httpStatus: 200,
        explanation: "x",
        recommendation: "y",
        localDevContext: "Standard context",
        timestamp: "2026-12-13T00:00:00Z",
      },
    });
    assert.equal(secRes.ok, true);
    if (secRes.ok) {
      const unknownSecObs = {
        ...secRes.digest,
        securityMetadata: {
          ...secRes.digest.securityMetadata!,
          observationCodes: [{ code: "UNAUTHENTICATED_2XX_OBSERVED", count: 1, detail: "raw leak" }],
        },
      };
      assert.equal(validateSanitizedFailureDigest(unknownSecObs).valid, false);
    }
  });

  it("Invalid enum values rejected", () => {
    const baseRes = buildSanitizedFailureDigest({
      kind: "failed-test",
      testResult: makeBaseTestResult(),
    });
    assert.equal(baseRes.ok, true);
    if (!baseRes.ok) return;

    const base = baseRes.digest;
    const badVariants = [
      { ...base, targetKind: "unknown-target" },
      { ...base, method: "TRACE" },
      { ...base, statusClass: "5xx" }, // mismatches observedHttpStatus: 200
      { ...base, observedHttpStatus: 999 },
      { ...base, mediaType: "application/secret-vendor" },
      { ...base, testMetadata: { ...base.testMetadata!, status: "passed" } },
      {
        ...base,
        testMetadata: {
          ...base.testMetadata!,
          assertions: [{ ...base.testMetadata!.assertions[0], provenance: "invented" }],
        },
      },
    ];
    for (const candidate of badVariants) {
      assert.equal(validateSanitizedFailureDigest(candidate).valid, false);
      assert.equal(buildGroundedFailurePrompt(candidate as never).ok, false);
    }
  });

  it("Cyclic structures rejected safely", () => {
    const baseRes = buildSanitizedFailureDigest({
      kind: "failed-test",
      testResult: makeBaseTestResult(),
    });
    assert.equal(baseRes.ok, true);
    if (!baseRes.ok) return;

    const cyclicRoot = JSON.parse(JSON.stringify(baseRes.digest)) as Record<string, unknown>;
    cyclicRoot.self = cyclicRoot;
    assert.doesNotThrow(() => {
      assert.equal(validateSanitizedFailureDigest(cyclicRoot).valid, false);
      assert.equal(buildGroundedFailurePrompt(cyclicRoot as never).ok, false);
    });

    const cyclicMeta = JSON.parse(JSON.stringify(baseRes.digest));
    cyclicMeta.testMetadata.assertions.push(cyclicMeta.testMetadata.assertions);
    assert.doesNotThrow(() => {
      assert.equal(validateSanitizedFailureDigest(cyclicMeta).valid, false);
      assert.equal(buildGroundedFailurePrompt(cyclicMeta).ok, false);
    });
  });

  it("Arbitrary unrecognized diagnostic strings excluded", () => {
    const normalized = buildSanitizedFailureDigest({
      kind: "failed-test",
      testResult: makeBaseTestResult({
        transportErrorCode: "ARBITRARY_SECRET_ERR_STRING" as never,
        assertions: [
          {
            assertionId: "a_arb",
            type: "json-schema",
            provenance: "documented",
            strict: true,
            outcome: "failed",
            message: "UNTRUSTED_FREEFORM_DIAGNOSTIC_STRING",
            diagnostics: [
              {
                code: "CUSTOM_FREEFORM_DIAG_CODE" as never,
                severity: "error",
                message: "ARBITRARY_PROSE_SECRET",
              },
            ],
          },
        ],
      }),
    });
    assert.equal(normalized.ok, true);
    if (!normalized.ok) return;

    const rawSerialized = JSON.stringify(normalized.digest);
    assert.equal(rawSerialized.includes("ARBITRARY_SECRET_ERR_STRING"), false);
    assert.equal(rawSerialized.includes("UNTRUSTED_FREEFORM_DIAGNOSTIC_STRING"), false);
    assert.equal(rawSerialized.includes("CUSTOM_FREEFORM_DIAG_CODE"), false);
    assert.equal(rawSerialized.includes("ARBITRARY_PROSE_SECRET"), false);

    // Directly injected arbitrary diagnostic/limitation/path strings fail closed in validator
    assert.equal(
      validateSanitizedFailureDigest({
        ...normalized.digest,
        limitations: ["Arbitrary unallowlisted prompt text"],
      }).valid,
      false
    );
    assert.equal(
      validateSanitizedFailureDigest({
        ...normalized.digest,
        endpointLabel: "/api/unredacted-route-name",
      }).valid,
      false
    );
    assert.equal(
      validateSanitizedFailureDigest({
        ...normalized.digest,
        testMetadata: {
          ...normalized.digest.testMetadata!,
          assertions: [
            {
              ...normalized.digest.testMetadata!.assertions[0],
              structuralPaths: ["$.secretPropertyName"],
            },
          ],
        },
      }).valid,
      false
    );
  });
});
