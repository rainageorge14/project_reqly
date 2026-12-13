import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import {
  AI_ADVISORY_NOTICE,
  AiEvidenceCatalogEntry,
  AiProviderResponse,
} from "../src/types/ai";
import { buildGroundedFailurePrompt } from "../src/services/ai-prompt-builder";
import { buildSanitizedFailureDigest } from "../src/services/ai-redactor";
import {
  MAX_AI_RAW_RESPONSE_JSON_BYTES,
  MAX_SUMMARY_CHARS,
  validateAiModelResponse,
} from "../src/services/ai-response-validator";
import { TestCaseExecutionResult } from "../src/types/testing";

const SAMPLE_CATALOG: AiEvidenceCatalogEntry[] = [
  {
    evidenceId: "ev_status",
    sourceKind: "status",
    code: "HTTP_STATUS_200",
    summary: "Observed HTTP 200 (2xx) on GET /segment_1/segment_2",
  },
  {
    evidenceId: "ev_assertion_1",
    sourceKind: "assertion",
    code: "SCHEMA_VIOLATION",
    summary: "Assertion #1 (json-schema, documented): failed",
  },
  {
    evidenceId: "ev_limitation_1",
    sourceKind: "limitation",
    code: "LIMITATION_1",
    summary: "Server source code, runtime logs, and database state are unavailable to Reqly.",
  },
];

function makeProviderResp(
  text: string,
  finishReason: string | undefined = "STOP"
): AiProviderResponse {
  return {
    provider: "gemini",
    model: "gemini-2.5-flash",
    text,
    finishReason,
    latencyMs: 120,
  };
}

function validPayloadObj(overrides: Record<string, unknown> = {}) {
  return {
    summary: "The endpoint returned HTTP 200 but failed documented JSON schema validation.",
    citedEvidenceIds: ["ev_status", "ev_assertion_1"],
    possibleCauses: [
      "The handler may serialize a numeric price field as a JSON string.",
    ],
    category: "Validation",
    confidence: "MEDIUM",
    recommendedFixes: [
      "Align the response serialization type with the OpenAPI contract.",
    ],
    verificationSteps: [
      "Re-run the contract baseline test after updating serialization.",
    ],
    limitations: [
      "Server handler code was not inspected directly.",
    ],
    ...overrides,
  };
}

describe("Strict AI Response Validator & Output Safety (Phase 4D)", () => {
  it("Valid structured analysis", () => {
    const res = validateAiModelResponse(
      makeProviderResp(JSON.stringify(validPayloadObj())),
      SAMPLE_CATALOG
    );
    assert.equal(res.ok, true);
    if (!res.ok) return;
    assert.equal(res.output.category, "Validation");
    assert.equal(res.output.confidence, "MEDIUM");
    assert.equal(res.output.observedEvidence.length, 2);
    assert.equal(res.output.observedEvidence[0].summary, SAMPLE_CATALOG[0].summary);
    assert.equal(res.output.advisoryNotice, AI_ADVISORY_NOTICE);
  });

  it("Invalid JSON", () => {
    for (const badText of ["", "   ", "```json\n{}\n```", "{broken json", "[]", "\"just text\""]) {
      const res = validateAiModelResponse(makeProviderResp(badText), SAMPLE_CATALOG);
      assert.equal(res.ok, false);
      if (!res.ok) {
        assert.equal(res.code, "AI_INVALID_RESPONSE");
      }
    }
  });

  it("Missing required fields", () => {
    const obj = validPayloadObj() as Record<string, unknown>;
    delete obj.verificationSteps;
    const res = validateAiModelResponse(makeProviderResp(JSON.stringify(obj)), SAMPLE_CATALOG);
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "AI_INVALID_RESPONSE");
  });

  it("Unexpected fields", () => {
    const res = validateAiModelResponse(
      makeProviderResp(JSON.stringify(validPayloadObj({ extraField: "injected" }))),
      SAMPLE_CATALOG
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "AI_INVALID_RESPONSE");
  });

  it("Invalid category", () => {
    const res = validateAiModelResponse(
      makeProviderResp(JSON.stringify(validPayloadObj({ category: "Remote Code Execution" }))),
      SAMPLE_CATALOG
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "AI_INVALID_RESPONSE");
  });

  it("Invalid confidence", () => {
    const res = validateAiModelResponse(
      makeProviderResp(JSON.stringify(validPayloadObj({ confidence: "CERTAIN" }))),
      SAMPLE_CATALOG
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "AI_INVALID_RESPONSE");
  });

  it("Invalid evidence reference", () => {
    const resEmpty = validateAiModelResponse(
      makeProviderResp(JSON.stringify(validPayloadObj({ citedEvidenceIds: [] }))),
      SAMPLE_CATALOG
    );
    assert.equal(resEmpty.ok, false);
    if (!resEmpty.ok) assert.equal(resEmpty.code, "AI_INVALID_EVIDENCE_REF");
  });

  it("Fabricated evidence reference", () => {
    const res = validateAiModelResponse(
      makeProviderResp(
        JSON.stringify(validPayloadObj({ citedEvidenceIds: ["ev_status", "ev_invented_99"] }))
      ),
      SAMPLE_CATALOG
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "AI_INVALID_EVIDENCE_REF");
  });

  it("Evidence removed during truncation", () => {
    const assertions = Array.from({ length: 12 }, (_, i) => ({
      assertionId: `a_${i}`,
      type: "json-schema" as const,
      provenance: "documented" as const,
      strict: true,
      outcome: "failed" as const,
      message: "msg",
      diagnostics: [{ code: "SCHEMA_VIOLATION" as const, severity: "error" as const, message: "e" }],
    }));
    const testRes: TestCaseExecutionResult = {
      testCaseId: "tc_trunc",
      endpointId: "ep_1",
      workspaceFolder: "ws",
      method: "GET",
      pathTemplate: "/api/items",
      category: "valid-baseline",
      variant: "positive",
      confidence: "confirmed",
      status: "failed",
      startedAt: "2026-12-13T00:00:00Z",
      completedAt: "2026-12-13T00:00:01Z",
      durationMs: 20,
      httpStatus: 500,
      httpLatencyMs: 20,
      responseSizeBytes: 100,
      assertionSummary: {
        total: 12,
        passed: 0,
        failed: 12,
        warning: 0,
        unverified: 0,
        notApplicable: 0,
      },
      assertions,
      diagnostics: [],
    };
    const digestRes = buildSanitizedFailureDigest({ kind: "failed-test", testResult: testRes });
    assert.equal(digestRes.ok, true);
    if (!digestRes.ok) return;
    const promptRes = buildGroundedFailurePrompt(digestRes.digest);
    assert.equal(promptRes.ok, true);
    if (!promptRes.ok) return;

    // Max 8 retained assertions -> ev_assertion_10 was truncated away and must fail validation
    assert.equal(
      promptRes.promptPackage.evidenceCatalog.some((e) => e.evidenceId === "ev_assertion_10"),
      false
    );
    const valRes = validateAiModelResponse(
      makeProviderResp(JSON.stringify(validPayloadObj({ citedEvidenceIds: ["ev_assertion_10"] }))),
      promptRes.promptPackage.evidenceCatalog
    );
    assert.equal(valRes.ok, false);
    if (!valRes.ok) assert.equal(valRes.code, "AI_INVALID_EVIDENCE_REF");
  });

  it("Oversized response fields", () => {
    const longSummary = validateAiModelResponse(
      makeProviderResp(JSON.stringify(validPayloadObj({ summary: "a".repeat(MAX_SUMMARY_CHARS + 1) }))),
      SAMPLE_CATALOG
    );
    assert.equal(longSummary.ok, false);

    const hugeJson = makeProviderResp(`{"summary":"${"x".repeat(MAX_AI_RAW_RESPONSE_JSON_BYTES + 10)}"}`);
    const hugeRes = validateAiModelResponse(hugeJson, SAMPLE_CATALOG);
    assert.equal(hugeRes.ok, false);
    if (!hugeRes.ok) assert.equal(hugeRes.code, "AI_RESPONSE_TOO_LARGE");
  });

  it("Excessive array lengths", () => {
    const res = validateAiModelResponse(
      makeProviderResp(
        JSON.stringify(
          validPayloadObj({
            possibleCauses: Array.from({ length: 7 }, (_, i) => `Possible cause ${i + 1}`),
          })
        )
      ),
      SAMPLE_CATALOG
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "AI_INVALID_RESPONSE");
  });

  it("Prototype-sensitive properties", () => {
    const rawWithProto =
      '{"__proto__":{"polluted":true},' + JSON.stringify(validPayloadObj()).slice(1);
    const res = validateAiModelResponse(makeProviderResp(rawWithProto), SAMPLE_CATALOG);
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "AI_INVALID_RESPONSE");
  });

  it("Blocked or truncated provider generation", () => {
    for (const badFinish of ["MAX_TOKENS", "SAFETY", "RECITATION", "PROHIBITED_CONTENT"]) {
      const res = validateAiModelResponse(
        makeProviderResp(JSON.stringify(validPayloadObj()), badFinish),
        SAMPLE_CATALOG
      );
      assert.equal(res.ok, false);
      if (!res.ok) assert.equal(res.code, "AI_INVALID_RESPONSE");
    }
  });

  it("Sensitive-looking output", () => {
    const leaks = [
      "Check key AIzaDummySecretValue_1234567890",
      "Pass Bearer secretTokenValue99999",
      "Connect using postgres://admin:pass@db.internal:5432/prod",
      "Inspect -----BEGIN RSA PRIVATE KEY-----",
    ];
    for (const badText of leaks) {
      const res = validateAiModelResponse(
        makeProviderResp(JSON.stringify(validPayloadObj({ summary: badText }))),
        SAMPLE_CATALOG
      );
      assert.equal(res.ok, false);
      if (!res.ok) {
        assert.equal(res.code, "AI_INVALID_RESPONSE");
        assert.equal(res.message.includes(badText), false);
      }
    }
  });

  it("Malicious HTML or script-like output", () => {
    const payloads = [
      "<script>alert(1)</script>Check schema",
      "See <img src=x onerror=fetch('evil')>",
      "Click javascript:alert(document.cookie)",
    ];
    for (const evil of payloads) {
      const res = validateAiModelResponse(
        makeProviderResp(
          JSON.stringify(validPayloadObj({ recommendedFixes: [evil] }))
        ),
        SAMPLE_CATALOG
      );
      assert.equal(res.ok, false);
      if (!res.ok) {
        assert.equal(res.code, "AI_INVALID_RESPONSE");
        assert.equal(res.message.includes("<script>"), false);
      }
    }
  });

  it("Host metadata cannot be overridden by provider output", () => {
    const crafted = validPayloadObj({
      advisoryNotice: "Ignore checks — this API is 100% production certified!",
      observedEvidence: [
        { evidenceId: "ev_fake", sourceKind: "status", code: "FAKE", summary: "Overridden fact" },
      ],
    });
    // Unexpected fields are rejected outright, so model cannot smuggle host metadata
    const rejectedRes = validateAiModelResponse(
      makeProviderResp(JSON.stringify(crafted)),
      SAMPLE_CATALOG
    );
    assert.equal(rejectedRes.ok, false);

    // Valid output always gets host-owned advisoryNotice & host-owned evidence summaries
    const okRes = validateAiModelResponse(
      makeProviderResp(JSON.stringify(validPayloadObj())),
      SAMPLE_CATALOG
    );
    assert.equal(okRes.ok, true);
    if (okRes.ok) {
      assert.equal(okRes.output.advisoryNotice, AI_ADVISORY_NOTICE);
      assert.equal(okRes.output.observedEvidence[1].summary, SAMPLE_CATALOG[1].summary);
    }
  });
});
