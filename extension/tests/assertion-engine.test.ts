import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import {
  evaluateResponseAssertions,
  mediaTypesCompatible,
  selectResponseContract,
  validateCompactSchemaSubset,
} from "../src/services/assertion-engine";
import { HttpResponse, OpenApiOperationContract } from "../src/types/api";
import { ResponseAssertion } from "../src/types/testing";

function makeResponse(overrides: Partial<HttpResponse> = {}): HttpResponse {
  return {
    requestId: "req_1",
    status: 200,
    statusText: "OK",
    latencyMs: 12,
    sizeBytes: 64,
    truncated: false,
    headers: { "content-type": "application/json; charset=utf-8" },
    contentType: "application/json; charset=utf-8",
    bodyText: JSON.stringify({ id: 1, name: "Item" }),
    isJson: true,
    ...overrides,
  };
}

describe("Response Assertion Engine (Phase 3C)", () => {
  it("evaluates exact/multiple documented statuses and normalizes compatible media types without conflating incompatible ones", () => {
    assert.equal(
      mediaTypesCompatible("application/json; charset=utf-8", "application/json"),
      true
    );
    assert.equal(
      mediaTypesCompatible("application/problem+json", "application/json"),
      true
    );
    assert.equal(
      mediaTypesCompatible("text/plain; charset=utf-8", "application/json"),
      false
    );
    assert.equal(
      mediaTypesCompatible("text/html", "application/json"),
      false
    );

    const assertions: ResponseAssertion[] = [
      {
        id: "status-doc",
        type: "status-in",
        provenance: "documented",
        strict: true,
        expectedStatuses: [200, 201],
        description: "200 or 201",
      },
      {
        id: "ct-doc",
        type: "content-type",
        provenance: "documented",
        strict: true,
        expectedContentType: "application/json",
        description: "JSON",
      },
    ];

    const okReport = evaluateResponseAssertions({
      method: "POST",
      response: makeResponse({ status: 201 }),
      assertions,
    });
    assert.equal(okReport.overallValid, true);
    assert.equal(okReport.hasMandatoryFailure, false);

    const failReport = evaluateResponseAssertions({
      method: "POST",
      response: makeResponse({ status: 404 }),
      assertions,
    });
    assert.equal(failReport.overallValid, false);
    assert.equal(failReport.hasMandatoryFailure, true);
    assert.equal(failReport.assertions[0].outcome, "failed");
  });

  it("selects response contract by exact status, range, and default precedence and never validates 201 against 200-only schema", () => {
    const contract: OpenApiOperationContract = {
      parameters: [],
      responses: [
        {
          statusCode: 200,
          contentType: "application/json",
          schema: {
            type: "object",
            required: ["only200Field"],
            properties: { only200Field: { type: "string" } },
          },
        },
        {
          statusCode: 201,
          contentType: "application/json",
          schema: {
            type: "object",
            required: ["createdId"],
            properties: { createdId: { type: "integer" } },
          },
        },
      ],
      securityAlternatives: [],
      securityRequired: false,
      securityExplicitlyPublic: true,
    };

    const selection201 = selectResponseContract(
      makeResponse({ status: 201, bodyText: JSON.stringify({ createdId: 42 }) }),
      contract
    );
    assert.equal(selection201.matchedBy, "exact-status");
    assert.equal(selection201.schema?.required?.[0], "createdId");

    // Schema declared exclusively for 200 inside expectedSchemaByStatus
    const report201With200OnlyAssertion = evaluateResponseAssertions({
      method: "POST",
      response: makeResponse({
        status: 201,
        bodyText: JSON.stringify({ createdId: 42 }),
      }),
      contract,
      assertions: [
        {
          id: "schema-by-status",
          type: "json-schema",
          provenance: "documented",
          strict: true,
          description: "200 only schema",
          expectedSchemaByStatus: {
            "200": contract.responses[0].schema!,
          },
        },
      ],
    });
    assert.equal(report201With200OnlyAssertion.assertions[0].outcome, "unverified");
    assert.equal(report201With200OnlyAssertion.hasMandatoryUnverified, true);
    assert.equal(report201With200OnlyAssertion.overallValid, false);

    // Status range & default fallback precedence
    const rangeSel = selectResponseContract(
      makeResponse({ status: 429 }),
      contract,
      [{ rangePrefix: "4XX", contentType: "application/json", schema: { type: "object" } }],
      { contentType: "text/plain" }
    );
    assert.equal(rangeSel.matchedBy, "status-range");

    const defaultSel = selectResponseContract(
      makeResponse({ status: 503, headers: { "content-type": "text/plain" } }),
      contract,
      [{ rangePrefix: "4XX", contentType: "application/json" }],
      { contentType: "text/plain", schema: { type: "string" } }
    );
    assert.equal(defaultSel.matchedBy, "default");
  });

  it("validates nested objects, arrays, integers vs numbers, enums, numeric/string boundaries, and OAS 3.0 vs 3.1 nullability", () => {
    const schemaValid = validateCompactSchemaSubset(
      {
        count: 5,
        ratio: 1.5,
        status: "active",
        note: null,
        items: [{ tag: "alpha" }],
      },
      {
        type: "object",
        required: ["count", "ratio", "status", "items"],
        properties: {
          count: { type: "integer", minimum: 1, maximum: 10 },
          ratio: { type: "number", exclusiveMinimum: 1, exclusiveMaximum: 2 },
          status: { type: "string", enum: ["active", "archived"] },
          note: { type: "string", nullable: true },
          items: {
            type: "array",
            minItems: 1,
            maxItems: 5,
            items: {
              type: "object",
              required: ["tag"],
              properties: {
                tag: { type: "string", minLength: 2, maxLength: 10 },
              },
            },
          },
        },
      },
      "3.0"
    );
    assert.equal(schemaValid.valid, true);
    assert.equal(schemaValid.partial, false);

    // OAS 3.1 strict non-null unless type is null; integer vs float; exclusive boundary violation
    const schemaViolations = validateCompactSchemaSubset(
      {
        count: 5.5,
        ratio: 1.0,
        status: "unknown",
        note: null,
        items: [{ tag: "a" }],
      },
      {
        type: "object",
        required: ["count", "ratio", "status", "items"],
        properties: {
          count: { type: "integer" },
          ratio: { type: "number", exclusiveMinimum: 1 },
          status: { type: "string", enum: ["active"] },
          note: { type: "string", nullable: true },
          items: {
            type: "array",
            items: {
              type: "object",
              properties: { tag: { type: "string", minLength: 2 } },
            },
          },
        },
      },
      "3.1"
    );
    assert.equal(schemaViolations.valid, false);
    assert.ok(schemaViolations.diagnostics.length >= 5);
  });

  it("flags unsupported, circular, truncated schemas and truncated bodies as unverified rather than passed", () => {
    const unsupportedRes = evaluateResponseAssertions({
      method: "GET",
      response: makeResponse({ bodyText: JSON.stringify({ id: "abc" }) }),
      assertions: [
        {
          id: "schema-oneof",
          type: "json-schema",
          provenance: "documented",
          strict: true,
          description: "Unsupported schema",
          expectedSchema: {
            type: "object",
            properties: { id: { type: "string" } },
            unsupportedKeywords: ["oneOf"],
          },
        },
      ],
    });
    assert.equal(unsupportedRes.assertions[0].outcome, "unverified");
    assert.equal(unsupportedRes.assertions[0].partialValidation, true);
    assert.equal(unsupportedRes.hasMandatoryUnverified, true);
    assert.equal(unsupportedRes.overallValid, false);

    const truncatedBodyRes = evaluateResponseAssertions({
      method: "GET",
      response: makeResponse({ truncated: true, bodyText: '{"id": 1' }),
      assertions: [
        {
          id: "schema-trunc",
          type: "json-schema",
          provenance: "documented",
          strict: true,
          description: "JSON schema",
          expectedSchema: { type: "object" },
        },
      ],
    });
    assert.equal(truncatedBodyRes.assertions[0].outcome, "unverified");
    assert.ok(
      truncatedBodyRes.diagnostics.some((d) => d.code === "BODY_TRUNCATED")
    );
  });

  it("handles empty bodies, malformed JSON, non-JSON payloads, HEAD, and 204 responses safely", () => {
    const headReport = evaluateResponseAssertions({
      method: "HEAD",
      response: makeResponse({ status: 200, bodyText: "", headers: {} }),
      assertions: [
        {
          id: "status",
          type: "status-in",
          provenance: "documented",
          strict: true,
          expectedStatuses: [200],
          description: "200",
        },
        {
          id: "schema",
          type: "json-schema",
          provenance: "documented",
          strict: true,
          expectedSchema: { type: "object" },
          description: "Schema",
        },
      ],
    });
    assert.equal(headReport.assertions[0].outcome, "passed");
    assert.equal(headReport.assertions[1].outcome, "not-applicable");
    assert.equal(headReport.overallValid, true);

    const noContentReport = evaluateResponseAssertions({
      method: "DELETE",
      response: makeResponse({ status: 204, bodyText: "", headers: {} }),
      assertions: [
        {
          id: "status",
          type: "status-in",
          provenance: "documented",
          strict: true,
          expectedStatuses: [204],
          description: "204",
        },
        {
          id: "req-fields",
          type: "required-fields",
          provenance: "documented",
          strict: true,
          requiredFields: ["id"],
          description: "Req fields",
        },
      ],
    });
    assert.equal(noContentReport.assertions[0].outcome, "passed");
    assert.equal(noContentReport.assertions[1].outcome, "not-applicable");

    const invalidJsonReport = evaluateResponseAssertions({
      method: "GET",
      response: makeResponse({ status: 200, bodyText: "{invalid-json" }),
      assertions: [
        {
          id: "schema",
          type: "json-schema",
          provenance: "documented",
          strict: true,
          expectedSchema: { type: "object" },
          description: "Schema",
        },
      ],
    });
    assert.equal(invalidJsonReport.assertions[0].outcome, "failed");
    assert.ok(invalidJsonReport.diagnostics.some((d) => d.code === "JSON_PARSE_FAILED"));

    const textPlainReport = evaluateResponseAssertions({
      method: "GET",
      response: makeResponse({
        status: 200,
        headers: { "content-type": "text/plain" },
        contentType: "text/plain",
        bodyText: '{"id":1}',
      }),
      assertions: [
        {
          id: "schema",
          type: "json-schema",
          provenance: "documented",
          strict: true,
          expectedSchema: { type: "object" },
          description: "JSON schema",
        },
      ],
    });
    assert.equal(textPlainReport.assertions[0].outcome, "failed");
    assert.ok(
      textPlainReport.diagnostics.some((d) => d.code === "NO_CONTRACT_FOR_MEDIA_TYPE")
    );
  });

  it("treats heuristic mismatches as warnings rather than contract failures and supports header + latency thresholds", () => {
    const heuristicMismatch = evaluateResponseAssertions({
      method: "GET",
      response: makeResponse({
        status: 200,
        latencyMs: 550,
        headers: {
          "content-type": "application/json",
          "x-request-id": "req_abc",
        },
      }),
      maxLatencyMs: 250,
      assertions: [
        {
          id: "heur",
          type: "status-in",
          provenance: "heuristic",
          strict: false,
          expectedStatuses: [401, 403],
          description: "Heuristic unauthenticated status",
        },
        {
          id: "hdr-present",
          type: "header-present",
          provenance: "user-configured",
          strict: true,
          expectedHeaderName: "X-Request-Id",
          description: "Trace header present",
        },
      ],
    });

    assert.equal(heuristicMismatch.assertions[0].outcome, "warning");
    assert.equal(heuristicMismatch.assertions[1].outcome, "passed");
    assert.equal(heuristicMismatch.assertions[2].type, "latency-max");
    assert.equal(heuristicMismatch.assertions[2].outcome, "failed");
    assert.equal(heuristicMismatch.hasWarnings, true);
    assert.equal(heuristicMismatch.hasMandatoryFailure, true);
  });

  it("guards against prototype-polluting keys and enforces bounded schema traversal limits", () => {
    const payload = JSON.parse('{"__proto__":{"polluted":true},"safe":123}');
    const res = validateCompactSchemaSubset(payload, {
      type: "object",
      required: ["constructor", "toString"],
      properties: {
        safe: { type: "integer" },
      },
    });
    assert.equal(res.valid, false);
    assert.equal(
      res.diagnostics.filter((d) => d.code === "REQUIRED_FIELD_MISSING").length,
      2
    );

    // Deep nesting exceeds MAX_SCHEMA_EVAL_DEPTH (16)
    let deepSchema: Record<string, unknown> = { type: "string" };
    let deepVal: unknown = "leaf";
    for (let i = 0; i < 20; i++) {
      deepSchema = { type: "object", properties: { child: deepSchema } };
      deepVal = { child: deepVal };
    }
    const deepRes = validateCompactSchemaSubset(deepVal, deepSchema);
    assert.equal(deepRes.partial, true);
    assert.ok(deepRes.diagnostics.some((d) => d.code === "SCHEMA_LIMIT_REACHED"));
  });
});
