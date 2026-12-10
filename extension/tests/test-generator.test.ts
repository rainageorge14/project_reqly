import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import { parseOpenApiSpecificationContent } from "../src/services/openapi-discovery";
import { generateDeterministicTests } from "../src/services/test-generator";
import { DiscoveredEndpoint } from "../src/types/api";
const SAFE_TEST_ID_REGEX = /^[a-zA-Z0-9._:@/-]{1,128}$/;

function parseSpecOrThrow(specObj: unknown, sourceFile = "openapi.json"): DiscoveredEndpoint[] {
  const result = parseOpenApiSpecificationContent({
    content: JSON.stringify(specObj),
    sourceFile,
    workspaceFolder: "/workspace/api",
    appRoot: "/workspace/api",
  });
  assert.equal(result.success, true, "Expected OpenAPI fixture to parse successfully");
  return result.output.endpoints;
}

describe("Deterministic API Test Generator (Phase 3B)", () => {
  it("extracts rich OpenAPI contract metadata and generates deterministic tests with stable SAFE_ID_PATTERN IDs", () => {
    const endpoints = parseSpecOrThrow({
      openapi: "3.0.3",
      info: { title: "Catalog API", version: "1.0.0" },
      paths: {
        "/api/items": {
          get: {
            operationId: "listItems",
            parameters: [
              {
                name: "limit",
                in: "query",
                required: true,
                schema: { type: "integer", minimum: 1, maximum: 50, default: 10 },
              },
              {
                name: "sort",
                in: "query",
                required: false,
                schema: { type: "string", enum: ["asc", "desc"] },
              },
            ],
            responses: {
              "200": {
                description: "OK",
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      required: ["items", "total"],
                      properties: {
                        items: { type: "array", items: { type: "string" } },
                        total: { type: "integer" },
                      },
                    },
                  },
                },
              },
              "201": {
                description: "Created view",
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      required: ["items"],
                      properties: {
                        items: { type: "array", items: { type: "string" } },
                      },
                    },
                  },
                },
              },
            },
          },
        },
      },
    });

    assert.equal(endpoints.length, 1);
    const ep = endpoints[0];
    assert.ok(ep.openapiContract);
    assert.equal(ep.openapiContract.parameters[0].defaultValue, 10);
    assert.deepEqual(ep.expectedStatuses, [200, 201]);

    const run1 = generateDeterministicTests(endpoints);
    const run2 = generateDeterministicTests([...endpoints].reverse());

    assert.equal(run1.tests.length, run2.tests.length);
    assert.deepEqual(
      run1.tests.map((t) => t.id),
      run2.tests.map((t) => t.id)
    );

    for (const tc of run1.tests) {
      assert.match(tc.id, SAFE_TEST_ID_REGEX);
      assert.equal(tc.runtimeVerified, false);
      assert.equal(tc.confidence, "confirmed");
      assert.equal(tc.mutatingMethod, false);
      assert.equal(tc.requiresExecutionAuthorization, false);
    }

    const baseline = run1.tests.find((t) => t.category === "valid-baseline");
    assert.ok(baseline);
    assert.equal(baseline.readyForExecution, true);
    assert.equal(baseline.requiresConfiguration, false);
    assert.deepEqual(baseline.request.queryParams, [
      { key: "limit", value: "10", enabled: true },
    ]);

    const statusAssertion = baseline.assertions.find((a) => a.type === "status-in");
    assert.ok(statusAssertion);
    assert.equal(statusAssertion.provenance, "documented");
    assert.equal(statusAssertion.strict, true);
    assert.deepEqual(statusAssertion.expectedStatuses, [200, 201]);

    const schemaAssertion = baseline.assertions.find((a) => a.type === "json-schema");
    assert.ok(schemaAssertion);
    assert.equal(schemaAssertion.provenance, "documented");
    assert.ok(schemaAssertion.expectedSchemaByStatus?.["200"]);
    assert.ok(schemaAssertion.expectedSchemaByStatus?.["201"]);
  });

  it("generates negative query, header, enum, type, boundary, and single-field JSON body cases with heuristic provenance", () => {
    const endpoints = parseSpecOrThrow({
      openapi: "3.0.3",
      info: { title: "Orders API", version: "1.0.0" },
      paths: {
        "/api/orders": {
          post: {
            parameters: [
              {
                name: "x-client-version",
                in: "header",
                required: true,
                schema: { type: "string", minLength: 3, maxLength: 10, example: "1.0.0" },
              },
              {
                name: "dryRun",
                in: "query",
                required: true,
                schema: { type: "boolean", default: false },
              },
            ],
            requestBody: {
              required: true,
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["sku", "quantity"],
                    properties: {
                      sku: { type: "string", minLength: 2, maxLength: 20, example: "BOOK-1" },
                      quantity: { type: "integer", minimum: 1, maximum: 100, example: 2 },
                      priority: { type: "string", enum: ["standard", "express"] },
                    },
                  },
                },
                "application/xml": {
                  schema: { type: "string" },
                },
              },
            },
            responses: {
              "201": { description: "Created" },
              "400": { description: "Validation failed" },
            },
          },
        },
      },
    });

    assert.deepEqual(
      endpoints[0].openapiContract?.requestBody?.supportedContentTypes,
      ["application/json", "application/xml"]
    );

    const res = generateDeterministicTests(endpoints);
    const categories = new Set(res.tests.map((t) => t.category));

    assert.ok(categories.has("valid-baseline"));
    assert.ok(categories.has("missing-required-query"));
    assert.ok(categories.has("missing-required-header"));
    assert.ok(categories.has("invalid-param-type"));
    assert.ok(categories.has("missing-body-field"));
    assert.ok(categories.has("invalid-body-field-type"));
    assert.ok(categories.has("invalid-enum-value"));
    assert.ok(categories.has("boundary-numeric-violation"));
    assert.ok(categories.has("boundary-string-violation"));

    const missingQuery = res.tests.find((t) => t.category === "missing-required-query");
    assert.ok(missingQuery);
    assert.equal(missingQuery.request.queryParams.some((q) => q.key === "dryRun"), false);
    assert.equal(missingQuery.mutatingMethod, true);
    assert.equal(missingQuery.requiresExecutionAuthorization, true);
    assert.equal(missingQuery.assertions[0].provenance, "heuristic");
    assert.equal(missingQuery.assertions[0].strict, false);

    const missingHeader = res.tests.find((t) => t.category === "missing-required-header");
    assert.ok(missingHeader);
    assert.equal(
      missingHeader.request.headers.some((h) => h.key.toLowerCase() === "x-client-version"),
      false
    );

    const missingBodyField = res.tests.find(
      (t) => t.category === "missing-body-field" && t.name.includes('"sku"')
    );
    assert.ok(missingBodyField);
    const parsedMissingBody = JSON.parse(missingBodyField.request.bodyText);
    assert.equal("sku" in parsedMissingBody, false);
    assert.equal("quantity" in parsedMissingBody, true);

    const numericViolation = res.tests.find(
      (t) => t.category === "boundary-numeric-violation" && t.name.includes("quantity")
    );
    assert.ok(numericViolation);
    const parsedNumBody = JSON.parse(numericViolation.request.bodyText);
    assert.equal(parsedNumBody.quantity, 0);
    assert.equal(parsedNumBody.sku, "BOOK-1");

    const stringViolation = res.tests.find(
      (t) => t.category === "boundary-string-violation" && t.name.includes("sku")
    );
    assert.ok(stringViolation);
    const parsedStrBody = JSON.parse(stringViolation.request.bodyText);
    assert.equal(parsedStrBody.sku, "a");
  });

  it("never invents dynamic path IDs or real emails and respects user-configured inputs", () => {
    const endpoints = parseSpecOrThrow({
      openapi: "3.0.3",
      info: { title: "Users API", version: "1.0.0" },
      paths: {
        "/api/users/{userId}": {
          get: {
            parameters: [
              {
                name: "userId",
                in: "path",
                required: true,
                schema: { type: "string" },
              },
              {
                name: "email",
                in: "query",
                required: true,
                schema: { type: "string", format: "email" },
              },
            ],
            responses: {
              "200": { description: "OK" },
            },
          },
        },
      },
    });

    const unconfigured = generateDeterministicTests(endpoints);
    const baselineUnconfigured = unconfigured.tests.find(
      (t) => t.category === "valid-baseline"
    );
    assert.ok(baselineUnconfigured);
    assert.equal(baselineUnconfigured.requiresConfiguration, true);
    assert.equal(baselineUnconfigured.readyForExecution, false);
    assert.equal(baselineUnconfigured.request.pathParams.userId, undefined);
    assert.ok(
      baselineUnconfigured.missingRequiredInputs.some(
        (m) => m.kind === "path-parameter" && m.name === "userId"
      )
    );
    assert.ok(
      baselineUnconfigured.missingRequiredInputs.some(
        (m) => m.kind === "query-parameter" && m.name === "email"
      )
    );

    const configured = generateDeterministicTests(endpoints, {
      configuredInputsByEndpoint: {
        [endpoints[0].id]: {
          userId: "usr_demo_001",
          email: "qa-test@example.invalid",
        },
      },
    });
    const baselineConfigured = configured.tests.find(
      (t) => t.category === "valid-baseline"
    );
    assert.ok(baselineConfigured);
    assert.equal(baselineConfigured.requiresConfiguration, false);
    assert.equal(baselineConfigured.readyForExecution, true);
    assert.equal(baselineConfigured.request.pathParams.userId, "usr_demo_001");
  });

  it("handles global security, operation security: [] override, optional {} security, OR/AND schemes, and synthetic invalid auth", () => {
    const endpoints = parseSpecOrThrow({
      openapi: "3.0.3",
      info: { title: "Security Semantics API", version: "1.0.0" },
      components: {
        securitySchemes: {
          bearerAuth: { type: "http", scheme: "bearer" },
          apiKeyHeader: { type: "apiKey", in: "header", name: "X-API-Key" },
        },
      },
      security: [{ bearerAuth: [] }],
      paths: {
        "/api/protected": {
          get: {
            responses: { "200": { description: "OK" } },
          },
        },
        "/api/public-override": {
          get: {
            security: [],
            responses: { "200": { description: "Public OK" } },
          },
        },
        "/api/optional-auth": {
          get: {
            security: [{ bearerAuth: [] }, {}],
            responses: { "200": { description: "OK" } },
          },
        },
        "/api/dual-required": {
          get: {
            security: [{ bearerAuth: [], apiKeyHeader: [] }],
            responses: { "200": { description: "OK" } },
          },
        },
      },
    });

    const protectedEp = endpoints.find((e) => e.path === "/api/protected");
    const publicOverrideEp = endpoints.find((e) => e.path === "/api/public-override");
    const optionalEp = endpoints.find((e) => e.path === "/api/optional-auth");
    const dualEp = endpoints.find((e) => e.path === "/api/dual-required");

    assert.equal(protectedEp?.openapiContract?.securityRequired, true);
    assert.equal(publicOverrideEp?.openapiContract?.securityRequired, false);
    assert.equal(publicOverrideEp?.openapiContract?.securityExplicitlyPublic, true);
    assert.equal(optionalEp?.openapiContract?.securityRequired, false);
    assert.equal(optionalEp?.openapiContract?.securityExplicitlyPublic, true);
    assert.equal(dualEp?.openapiContract?.securityRequired, true);
    assert.equal(dualEp?.openapiContract?.securityAlternatives[0].length, 2);

    const res = generateDeterministicTests(endpoints);
    const protectedTests = res.tests.filter((t) => t.endpointId === protectedEp?.id);
    const publicTests = res.tests.filter((t) => t.endpointId === publicOverrideEp?.id);

    const baselineProtected = protectedTests.find((t) => t.category === "valid-baseline");
    assert.equal(baselineProtected?.requiresConfiguration, true);
    assert.equal(baselineProtected?.readyForExecution, false);

    const missingAuth = protectedTests.find((t) => t.category === "missing-auth");
    const invalidAuth = protectedTests.find((t) => t.category === "invalid-auth");
    assert.ok(missingAuth);
    assert.equal(missingAuth.request.omitAuth, true);
    assert.equal(missingAuth.assertions[0].provenance, "heuristic");
    assert.ok(invalidAuth);
    assert.equal(invalidAuth.request.syntheticAuth?.mode, "synthetic-invalid");
    assert.equal(invalidAuth.request.syntheticAuth?.schemeType, "bearer");

    assert.equal(publicTests.some((t) => t.category === "missing-auth"), false);
    assert.equal(publicTests.some((t) => t.category === "invalid-auth"), false);
  });

  it("caps deep/circular/unsupported schemas gracefully without claiming strict full validation", () => {
    let deepSchema: Record<string, unknown> = { type: "string" };
    for (let i = 0; i < 20; i++) {
      deepSchema = { type: "object", properties: { [`level${i}`]: deepSchema } };
    }

    const endpoints = parseSpecOrThrow({
      openapi: "3.0.3",
      info: { title: "Complex Schema API", version: "1.0.0" },
      paths: {
        "/api/complex": {
          post: {
            requestBody: {
              required: true,
              content: {
                "application/json": {
                  schema: {
                    oneOf: [{ type: "string" }, { type: "integer" }],
                  },
                },
              },
            },
            responses: {
              "200": {
                description: "Deep response",
                content: {
                  "application/json": {
                    schema: deepSchema,
                  },
                },
              },
            },
          },
        },
      },
    });

    const ep = endpoints[0];
    assert.equal(ep.openapiContract?.contractTruncated, true);
    assert.ok(
      ep.openapiContract?.requestBody?.schema?.unsupportedKeywords?.includes("oneOf")
    );

    const res = generateDeterministicTests([ep]);
    const baseline = res.tests.find((t) => t.category === "valid-baseline");
    assert.ok(baseline);
    assert.equal(baseline.requiresConfiguration, true);
    assert.ok(
      baseline.unsupportedMetadata.some((u) => u.keywords?.includes("oneOf"))
    );

    const schemaAssertion = baseline.assertions.find((a) => a.type === "json-schema");
    assert.ok(schemaAssertion);
    assert.equal(schemaAssertion.partialValidation, true);
    assert.equal(schemaAssertion.strict, false);
  });

  it("generates only a limited inferred smoke template for Next.js endpoints without OpenAPI contracts", () => {
    const inferredEndpoint: DiscoveredEndpoint = {
      id: "ep_POST_abcdef0123456789abcdef01",
      workspaceFolder: "/workspace/app",
      method: "POST",
      path: "/api/projects/[projectId]",
      primarySource: "nextjs-app-router",
      confidence: "inferred",
      runtimeVerified: false,
      sources: [
        {
          source: "nextjs-app-router",
          confidence: "inferred",
          workspaceFolder: "/workspace/app",
          sourceFile: "/workspace/app/app/api/projects/[projectId]/route.ts",
        },
      ],
      tags: [],
      parameters: [
        {
          name: "projectId",
          location: "path",
          required: true,
          pathKind: "normal",
          enabled: true,
          value: "",
        },
      ],
    };

    const res = generateDeterministicTests([inferredEndpoint]);
    assert.equal(res.tests.length, 1);
    const tc = res.tests[0];
    assert.equal(tc.category, "smoke-inferred");
    assert.equal(tc.confidence, "inferred");
    assert.equal(tc.runtimeVerified, false);
    assert.equal(tc.mutatingMethod, true);
    assert.equal(tc.requiresExecutionAuthorization, true);
    assert.equal(tc.requiresConfiguration, true);
    assert.equal(tc.readyForExecution, false);
    assert.equal(tc.assertions.length, 1);
    assert.equal(tc.assertions[0].type, "status-non-5xx");
    assert.equal(tc.assertions[0].provenance, "heuristic");
    assert.equal(tc.assertions[0].strict, false);
    assert.ok(
      res.diagnostics.some(
        (d) => d.code === "INFERRED_ENDPOINT_LIMITED_GENERATION"
      )
    );
  });

  it("enforces safe string boundary caps and generation limits with explicit diagnostics", () => {
    const endpoints = parseSpecOrThrow({
      openapi: "3.0.3",
      info: { title: "Limits API", version: "1.0.0" },
      paths: {
        "/api/huge-bound": {
          get: {
            parameters: [
              {
                name: "note",
                in: "query",
                required: false,
                schema: { type: "string", maxLength: 500000 },
              },
              {
                name: "a",
                in: "query",
                required: true,
                schema: { type: "string" },
              },
              {
                name: "b",
                in: "query",
                required: true,
                schema: { type: "integer", minimum: 0 },
              },
              {
                name: "c",
                in: "query",
                required: true,
                schema: { type: "boolean" },
              },
            ],
            responses: { "200": { description: "OK" } },
          },
        },
      },
    });

    const res = generateDeterministicTests(endpoints, {
      limits: {
        maxCasesPerEndpoint: 3,
        maxBoundaryStringLength: 1024,
      },
    });

    assert.equal(res.tests.length, 3);
    assert.equal(res.summary.truncated, true);
    assert.equal(
      res.tests.some((t) => t.category === "boundary-string-violation"),
      false
    );
    assert.ok(
      res.diagnostics.some((d) => d.code === "GENERATION_LIMIT_REACHED")
    );
  });
});
