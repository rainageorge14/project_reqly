import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import {
  AI_ADVISORY_NOTICE,
  AiAnalysisProgressEvent,
  AiDiagnosticInput,
  AiHostIssuedApproval,
  AiProvider,
  AiProviderError,
  AiProviderRequest,
  AiProviderResponse,
} from "../src/types/ai";
import { SecurityFinding } from "../src/types/security";
import { TestCaseExecutionResult } from "../src/types/testing";
import {
  AiConsentAuthority,
  AiFailureAnalyzer,
  MAX_AI_ANALYSIS_DEADLINE_MS,
  MAX_AI_GENERATION_ATTEMPTS,
} from "../src/services/ai-analyzer";
import { AiAnalysisCache } from "../src/services/ai-cache";
import { AiCredentialService } from "../src/services/ai-credentials";
import { SecretStore } from "../src/services/auth-resolver";

class InMemorySecretStore implements SecretStore {
  public readonly data = new Map<string, string>();
  async getSecret(k: string): Promise<string | undefined> {
    return this.data.get(k);
  }
  async setSecret(k: string, v: string): Promise<void> {
    this.data.set(k, v);
  }
  async deleteSecret(k: string): Promise<void> {
    this.data.delete(k);
  }
}

function makeTestResult(
  overrides: Partial<TestCaseExecutionResult> = {}
): TestCaseExecutionResult {
  return {
    testCaseId: "tc_failed_001",
    endpointId: "ep_001",
    workspaceFolder: "ws_1",
    method: "GET",
    pathTemplate: "/api/schema-mismatch",
    category: "valid-baseline",
    variant: "positive",
    confidence: "confirmed",
    status: "failed",
    startedAt: "2026-12-13T00:00:00Z",
    completedAt: "2026-12-13T00:00:01Z",
    durationMs: 18,
    httpStatus: 200,
    httpLatencyMs: 18,
    responseSizeBytes: 94,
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
        assertionId: "a_status",
        type: "status-in",
        provenance: "documented",
        strict: true,
        outcome: "passed",
        message: "HTTP 200 matched",
        diagnostics: [],
      },
      {
        assertionId: "a_schema",
        type: "json-schema",
        provenance: "documented",
        strict: true,
        outcome: "failed",
        message: "Expected number got string at $.items[0].price",
        diagnostics: [
          {
            code: "SCHEMA_VIOLATION",
            severity: "error",
            jsonPath: "$.items[0].price",
            message: "Expected number",
          },
        ],
      },
    ],
    diagnostics: [],
    ...overrides,
  };
}

function makeSecurityFinding(
  overrides: Partial<SecurityFinding> = {}
): SecurityFinding {
  return {
    findingId: "find_001",
    endpointId: "ep_sec_1",
    endpointPath: "/api/debug-error",
    method: "GET",
    checkId: "error.sensitive-disclosure",
    category: "error-disclosure",
    outcome: "finding",
    severity: "informational",
    confidence: "confirmed",
    evidenceCode: "STACK_TRACE_INDICATOR",
    observations: [{ code: "STACK_TRACE_INDICATOR", count: 1, detail: "Simulated stack trace" }],
    httpStatus: 500,
    explanation: "Stack trace indicator detected locally.",
    recommendation: "Sanitize 500 errors outside development.",
    localDevContext: "Local dev node error",
    timestamp: "2026-12-13T00:00:00Z",
    ...overrides,
  };
}

function makeValidModelJson(citedEvidenceIds: string[], overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    summary: "Advisory analysis grounded strictly in the observed diagnostic evidence.",
    citedEvidenceIds,
    possibleCauses: ["The API serialization layer may differ from the documented contract."],
    category: "Validation",
    confidence: "MEDIUM",
    recommendedFixes: ["Inspect serializer mapping for the affected response property."],
    verificationSteps: ["Re-run the contract baseline test after adjustment."],
    limitations: ["Backend implementation code was not inspected."],
    ...overrides,
  });
}

class MockAiProvider implements AiProvider {
  public readonly providerId = "gemini" as const;
  public calls: AiProviderRequest[] = [];
  public verifyCalls = 0;

  constructor(
    private handler: (
      req: AiProviderRequest,
      callIndex: number
    ) => Promise<{ ok: true; response: AiProviderResponse } | { ok: false; error: AiProviderError }>
  ) {}

  async listModels() {
    return { ok: true as const, models: [] };
  }

  async verifyModel(model: string) {
    this.verifyCalls += 1;
    return { provider: "gemini" as const, model, status: "verified" as const };
  }

  async generateContent(req: AiProviderRequest) {
    const idx = this.calls.length;
    this.calls.push(req);
    return this.handler(req, idx);
  }
}

async function setupHarness(options?: {
  trusted?: () => boolean;
  nowFn?: () => number;
  sleepFn?: (ms: number, sig?: AbortSignal) => Promise<void>;
  requireVerifiedModel?: boolean;
  deadlineMs?: number;
  withKey?: boolean;
  providerHandler?: MockAiProvider["handler"];
}) {
  const store = new InMemorySecretStore();
  const credService = new AiCredentialService(store);
  if (options?.withKey !== false) {
    await credService.saveApiKey("AIzaDummyTestKey_HARNESS_123456");
  }
  const cache = new AiAnalysisCache({ nowFn: options?.nowFn });
  const consentAuthority = new AiConsentAuthority();
  const logs: string[] = [];
  let trusted = true;
  const securityContext = {
    isWorkspaceTrusted: () => (options?.trusted ? options.trusted() : trusted),
  };

  const provider = new MockAiProvider(
    options?.providerHandler ??
      (async (req) => ({
        ok: true,
        response: {
          provider: "gemini",
          model: req.model,
          text: makeValidModelJson(["ev_status"]),
          finishReason: "STOP",
          latencyMs: 50,
          usageMetadata: { promptTokenCount: 100, candidatesTokenCount: 80, totalTokenCount: 180 },
        },
      }))
  );

  const analyzer = new AiFailureAnalyzer({
    provider,
    credentialService: credService,
    consentAuthority,
    cache,
    securityContext,
    logger: {
      info: (m) => logs.push(m),
      warn: (m) => logs.push(m),
      error: (m) => logs.push(m),
    },
    requireVerifiedModel: options?.requireVerifiedModel,
    deadlineMs: options?.deadlineMs,
    retryBaseMs: 10,
    retryMaxMs: 20,
    nowFn: options?.nowFn,
    sleepFn: options?.sleepFn ?? (async () => {}),
    randomFn: () => 0.5,
  });

  return {
    store,
    credService,
    cache,
    consentAuthority,
    provider,
    analyzer,
    logs,
    setTrusted: (v: boolean) => {
      trusted = v;
    },
  };
}

describe("Grounded AI Failure Analyzer — Consent & Privacy (Phase 4D)", () => {
  it("Preparation produces zero network requests", async () => {
    const h = await setupHarness();
    const prep = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(prep.ok, true);
    assert.equal(h.provider.calls.length, 0);
    assert.equal(h.provider.verifyCalls, 0);
  });

  it("Valid host-issued approval permits dispatch", async () => {
    const h = await setupHarness({
      providerHandler: async (req) => ({
        ok: true,
        response: {
          provider: "gemini",
          model: req.model,
          text: makeValidModelJson(["ev_status", "ev_assertion_2"]),
          finishReason: "STOP",
          latencyMs: 35,
        },
      }),
    });
    const prep = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(prep.ok, true);
    if (!prep.ok) return;

    const issued = h.consentAuthority.issueApproval(prep.prepared);
    assert.equal(issued.ok, true);
    if (!issued.ok) return;

    const exec = await h.analyzer.executeAnalysis({
      preparedId: prep.prepared.preparedId,
      approval: issued.approval,
    });
    assert.equal(exec.ok, true);
    assert.equal(h.provider.calls.length, 1);
  });

  it("Forged and missing approvals are rejected", async () => {
    const h = await setupHarness();
    const prep = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(prep.ok, true);
    if (!prep.ok) return;

    const missingRes = await h.analyzer.executeAnalysis({
      preparedId: prep.prepared.preparedId,
      approval: undefined,
    });
    assert.equal(missingRes.ok, false);
    if (!missingRes.ok) assert.equal(missingRes.error.code, "AI_CONSENT_INVALID");

    const forgedApproval: AiHostIssuedApproval = {
      approvalId: "forged-id",
      seal: "00".repeat(32),
      binding: {
        digestFingerprint: prep.prepared.promptPackage.digestFingerprint,
        promptSchemaVersion: prep.prepared.promptPackage.promptSchemaVersion,
        provider: "gemini",
        model: prep.prepared.model,
        credentialRevision: prep.prepared.credentialRevision,
        target: prep.prepared.target,
        workspaceScope: prep.prepared.workspaceScope,
        approvedAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      },
    };
    const forgedRes = await h.analyzer.executeAnalysis({
      preparedId: prep.prepared.preparedId,
      approval: forgedApproval,
    });
    assert.equal(forgedRes.ok, false);
    if (!forgedRes.ok) assert.equal(forgedRes.error.code, "AI_CONSENT_INVALID");
    assert.equal(h.provider.calls.length, 0);
  });

  it("Expired approval rejected", async () => {
    let now = 1_000_000;
    const h = await setupHarness({ nowFn: () => now });
    const prep = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(prep.ok, true);
    if (!prep.ok) return;

    const issued = h.consentAuthority.issueApproval(prep.prepared, {
      nowMs: now,
      ttlMs: 30_000,
    });
    assert.equal(issued.ok, true);
    if (!issued.ok) return;

    now += 35_000;
    const res = await h.analyzer.executeAnalysis({
      preparedId: prep.prepared.preparedId,
      approval: issued.approval,
    });
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.error.code, "AI_CONSENT_INVALID");
    assert.equal(h.provider.calls.length, 0);
  });

  it("Approval replay rejected", async () => {
    const h = await setupHarness();
    const prep = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(prep.ok, true);
    if (!prep.ok) return;

    const issued = h.consentAuthority.issueApproval(prep.prepared);
    assert.equal(issued.ok, true);
    if (!issued.ok) return;

    const first = await h.analyzer.executeAnalysis({
      preparedId: prep.prepared.preparedId,
      approval: issued.approval,
    });
    assert.equal(first.ok, true);

    const replay = await h.analyzer.executeAnalysis({
      preparedId: prep.prepared.preparedId,
      approval: issued.approval,
      forceRefresh: true,
    });
    assert.equal(replay.ok, false);
    if (!replay.ok) assert.equal(replay.error.code, "AI_CONSENT_INVALID");
    assert.equal(h.provider.calls.length, 1);
  });

  it("Changed credential revision, model, workspace scope, target, fingerprint, or prompt version rejected", async () => {
    const h = await setupHarness();
    const prep = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(prep.ok, true);
    if (!prep.ok) return;

    // Changed credential revision
    const issuedCred = h.consentAuthority.issueApproval(prep.prepared);
    assert.equal(issuedCred.ok, true);
    if (issuedCred.ok) {
      await h.credService.saveApiKey("AIzaDummyTestKey_ROTATED_999999");
      const r = await h.analyzer.executeAnalysis({
        preparedId: prep.prepared.preparedId,
        approval: issuedCred.approval,
      });
      assert.equal(r.ok, false);
      if (!r.ok) assert.equal(r.error.code, "AI_CONSENT_INVALID");
    }

    // Changed model
    const prep2 = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(prep2.ok, true);
    if (prep2.ok) {
      const issuedModel = h.consentAuthority.issueApproval(prep2.prepared);
      h.credService.setSelectedModel("gemini", "gemini-2.5-pro");
      assert.equal(issuedModel.ok, true);
      if (issuedModel.ok) {
        const r = await h.analyzer.executeAnalysis({
          preparedId: prep2.prepared.preparedId,
          approval: issuedModel.approval,
        });
        assert.equal(r.ok, false);
        if (!r.ok) assert.equal(r.error.code, "AI_CONSENT_INVALID");
      }
    }

    // Cross-prepared / changed workspace / changed target / changed fingerprint / changed prompt version
    const prepA = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult({ httpStatus: 500 }) },
      promptSchemaVersion: "1.1.0",
    });
    const prepBWorkspace = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-b",
      input: { kind: "failed-test", testResult: makeTestResult({ httpStatus: 500 }) },
      promptSchemaVersion: "1.1.0",
    });
    const prepCTarget = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult({ testCaseId: "tc_other" }) },
      promptSchemaVersion: "1.1.0",
    });
    const prepDFingerprint = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult({ httpStatus: 502 }) },
      promptSchemaVersion: "1.1.0",
    });
    const prepEPromptVer = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult({ httpStatus: 500 }) },
      promptSchemaVersion: "2.0.0",
    });

    assert.equal(
      prepA.ok && prepBWorkspace.ok && prepCTarget.ok && prepDFingerprint.ok && prepEPromptVer.ok,
      true
    );
    if (
      !prepA.ok ||
      !prepBWorkspace.ok ||
      !prepCTarget.ok ||
      !prepDFingerprint.ok ||
      !prepEPromptVer.ok
    ) {
      return;
    }

    const appA = h.consentAuthority.issueApproval(prepA.prepared);
    assert.equal(appA.ok, true);
    if (!appA.ok) return;

    for (const mismatchedPrep of [prepBWorkspace, prepCTarget, prepDFingerprint, prepEPromptVer]) {
      const r = await h.analyzer.executeAnalysis({
        preparedId: mismatchedPrep.prepared.preparedId,
        approval: appA.approval,
      });
      assert.equal(r.ok, false);
      if (!r.ok) assert.equal(r.error.code, "AI_CONSENT_INVALID");
    }
    assert.equal(h.provider.calls.length, 0);
  });

  it("Exact approved prompt is transmitted and mutable source objects cannot alter the approved payload", async () => {
    const h = await setupHarness();
    const mutableTestResult = makeTestResult();
    const prep = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: mutableTestResult },
    });
    assert.equal(prep.ok, true);
    if (!prep.ok) return;

    const expectedUserPrompt = prep.prepared.promptPackage.userPrompt;
    const expectedSystem = prep.prepared.promptPackage.systemInstruction;

    // Attempt mutating original source object AND returned prepared object after prepare
    mutableTestResult.httpStatus = 418;
    mutableTestResult.pathTemplate = "/api/hacked-mutated";
    assert.throws(() => {
      (prep.prepared.promptPackage as { userPrompt: string }).userPrompt = "MUTATED_PROMPT";
    });

    const issued = h.consentAuthority.issueApproval(prep.prepared);
    assert.equal(issued.ok, true);
    if (!issued.ok) return;

    const exec = await h.analyzer.executeAnalysis({
      preparedId: prep.prepared.preparedId,
      approval: issued.approval,
    });
    assert.equal(exec.ok, true);
    assert.equal(h.provider.calls.length, 1);
    assert.equal(h.provider.calls[0].prompt, expectedUserPrompt);
    assert.equal(h.provider.calls[0].systemInstruction, expectedSystem);
  });

  it("Workspace Trust revoked before dispatch and during retry", async () => {
    // 1. Revoked before dispatch
    const h1 = await setupHarness();
    const p1 = await h1.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(p1.ok, true);
    if (!p1.ok) return;
    const a1 = h1.consentAuthority.issueApproval(p1.prepared);
    assert.equal(a1.ok, true);
    if (!a1.ok) return;
    h1.setTrusted(false);

    const r1 = await h1.analyzer.executeAnalysis({
      preparedId: p1.prepared.preparedId,
      approval: a1.approval,
    });
    assert.equal(r1.ok, false);
    if (!r1.ok) assert.equal(r1.error.code, "AI_ACCESS_DENIED");
    assert.equal(h1.provider.calls.length, 0);

    // 2. Revoked during retry backoff -> aborts before 2nd attempt
    let attemptSeen = 0;
    const h2 = await setupHarness({
      providerHandler: async () => {
        attemptSeen += 1;
        return {
          ok: false,
          error: {
            code: "AI_PROVIDER_UNAVAILABLE",
            provider: "gemini",
            httpStatus: 503,
            retryable: true,
            message: "Service unavailable",
          },
        };
      },
      sleepFn: async () => {
        h2.setTrusted(false);
      },
    });
    const p2 = await h2.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(p2.ok, true);
    if (!p2.ok) return;
    const a2 = h2.consentAuthority.issueApproval(p2.prepared);
    assert.equal(a2.ok, true);
    if (!a2.ok) return;

    const r2 = await h2.analyzer.executeAnalysis({
      preparedId: p2.prepared.preparedId,
      approval: a2.approval,
    });
    assert.equal(r2.ok, false);
    if (!r2.ok) assert.equal(r2.error.code, "AI_ACCESS_DENIED");
    assert.equal(attemptSeen, 1);
  });

  it("Stale provider results discarded when credential or target invalidates mid-flight", async () => {
    let targetValid = true;
    const h = await setupHarness({
      providerHandler: async (req) => {
        targetValid = false;
        return {
          ok: true,
          response: {
            provider: "gemini",
            model: req.model,
            text: makeValidModelJson(["ev_status"]),
            finishReason: "STOP",
            latencyMs: 50,
          },
        };
      },
    });
    const prep = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(prep.ok, true);
    if (!prep.ok) return;
    const app = h.consentAuthority.issueApproval(prep.prepared);
    assert.equal(app.ok, true);
    if (!app.ok) return;

    const res = await h.analyzer.executeAnalysis({
      preparedId: prep.prepared.preparedId,
      approval: app.approval,
      currentTargetStillValid: () => targetValid,
    });
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.error.code, "AI_STALE_TARGET");
    // Stale result must NEVER enter the cache
    assert.equal(h.cache.getStats().entryCount, 0);
  });
});

describe("Grounded AI Failure Analyzer — Orchestration & Targets (Phase 4D)", () => {
  it("Successful failed-test, security-finding, and manual-response analysis keep deterministic status unchanged", async () => {
    const h = await setupHarness({
      providerHandler: async (req, idx) => {
        const evId = idx === 0 ? ["ev_status", "ev_assertion_2"] : idx === 1 ? ["ev_sec_primary", "ev_limitation_1"] : ["ev_status"];
        const category = idx === 1 ? "Server Error" : idx === 2 ? "Unexpected Response" : "Validation";
        return {
          ok: true,
          response: {
            provider: "gemini",
            model: req.model,
            text: makeValidModelJson(evId, { category }),
            finishReason: "STOP",
            latencyMs: 42,
          },
        };
      },
    });

    // 1. Failed test
    const testResult = makeTestResult();
    const p1 = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult },
    });
    assert.equal(p1.ok, true);
    if (p1.ok) {
      const a1 = h.consentAuthority.issueApproval(p1.prepared);
      assert.equal(a1.ok, true);
      if (a1.ok) {
        const r1 = await h.analyzer.executeAnalysis({
          preparedId: p1.prepared.preparedId,
          approval: a1.approval,
        });
        assert.equal(r1.ok, true);
        if (r1.ok) {
          assert.equal(r1.result.advisoryNotice, AI_ADVISORY_NOTICE);
          assert.equal(r1.result.analysis.observedEvidence.length, 2);
          assert.equal(r1.result.cached, false);
        }
      }
    }
    assert.equal(testResult.status, "failed");
    assert.equal(testResult.assertions[1].outcome, "failed");

    // 2. Informational security finding remains informational
    const infoFinding = makeSecurityFinding({ severity: "informational" });
    const p2 = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "security-finding", finding: infoFinding },
    });
    assert.equal(p2.ok, true);
    if (p2.ok) {
      assert.equal(
        p2.prepared.promptPackage.digest.securityMetadata?.isInformationalObservation,
        true
      );
      const a2 = h.consentAuthority.issueApproval(p2.prepared);
      assert.equal(a2.ok, true);
      if (a2.ok) {
        const r2 = await h.analyzer.executeAnalysis({
          preparedId: p2.prepared.preparedId,
          approval: a2.approval,
        });
        assert.equal(r2.ok, true);
        assert.equal(infoFinding.severity, "informational");
      }
    }

    // 3. Manual response
    const p3 = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: {
        kind: "manual-response",
        snapshot: {
          snapshotId: "snap_502",
          capturedAt: "2026-12-13T00:00:00Z",
          method: "POST",
          pathTemplate: "/api/echo",
          status: 502,
          latencyMs: 110,
          sizeBytes: 120,
          contentType: "text/html",
          truncated: false,
        },
      },
    });
    assert.equal(p3.ok, true);
    if (p3.ok) {
      const a3 = h.consentAuthority.issueApproval(p3.prepared);
      assert.equal(a3.ok, true);
      if (a3.ok) {
        const r3 = await h.analyzer.executeAnalysis({
          preparedId: p3.prepared.preparedId,
          approval: a3.approval,
        });
        assert.equal(r3.ok, true);
      }
    }
  });

  it("Inconclusive test is not represented as a confirmed failure", async () => {
    const h = await setupHarness();
    const prep = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: {
        kind: "failed-test",
        testResult: makeTestResult({
          status: "inconclusive",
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
          ],
        }),
      },
    });
    assert.equal(prep.ok, true);
    if (!prep.ok) return;
    assert.equal(prep.prepared.promptPackage.digest.testMetadata?.status, "inconclusive");
    assert.ok(
      prep.prepared.promptPackage.digest.limitations.some((l) =>
        l.includes("Heuristic expectations")
      )
    );
  });

  it("Handles missing API key, unsupported/unverified models without silent verification, and invalid provider responses cleanly", async () => {
    // Missing key
    const hNoKey = await setupHarness({ withKey: false });
    const pNoKey = await hNoKey.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(pNoKey.ok, true);
    if (pNoKey.ok) {
      const aNoKey = hNoKey.consentAuthority.issueApproval(pNoKey.prepared);
      assert.equal(aNoKey.ok, true);
      if (aNoKey.ok) {
        const r = await hNoKey.analyzer.executeAnalysis({
          preparedId: pNoKey.prepared.preparedId,
          approval: aNoKey.approval,
        });
        assert.equal(r.ok, false);
        if (!r.ok) assert.equal(r.error.code, "AI_KEY_MISSING");
      }
    }

    // Unsupported model ("invalid") & explicit unverified model policy
    const hUnverified = await setupHarness({ requireVerifiedModel: true });
    const pUnver = await hUnverified.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(pUnver.ok, true);
    if (pUnver.ok) {
      const aUnver = hUnverified.consentAuthority.issueApproval(pUnver.prepared);
      assert.equal(aUnver.ok, true);
      if (aUnver.ok) {
        const r = await hUnverified.analyzer.executeAnalysis({
          preparedId: pUnver.prepared.preparedId,
          approval: aUnver.approval,
        });
        assert.equal(r.ok, false);
        if (!r.ok) assert.equal(r.error.code, "AI_MODEL_UNSUPPORTED");
        assert.equal(hUnverified.provider.verifyCalls, 0);
      }
    }

    const hInvalidModel = await setupHarness();
    hInvalidModel.credService.markModelVerification("gemini", "invalid");
    const pInv = await hInvalidModel.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(pInv.ok, true);
    if (pInv.ok) {
      const aInv = hInvalidModel.consentAuthority.issueApproval(pInv.prepared);
      assert.equal(aInv.ok, true);
      if (aInv.ok) {
        const r = await hInvalidModel.analyzer.executeAnalysis({
          preparedId: pInv.prepared.preparedId,
          approval: aInv.approval,
        });
        assert.equal(r.ok, false);
        if (!r.ok) assert.equal(r.error.code, "AI_MODEL_UNSUPPORTED");
      }
    }

    // Invalid provider response leaves deterministic test unchanged & cache empty
    const hBadResp = await setupHarness({
      providerHandler: async () => ({
        ok: true,
        response: {
          provider: "gemini",
          model: "gemini-2.5-flash",
          text: "{broken",
          finishReason: "STOP",
          latencyMs: 15,
        },
      }),
    });
    const testRes = makeTestResult();
    const pBad = await hBadResp.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: testRes },
    });
    assert.equal(pBad.ok, true);
    if (pBad.ok) {
      const aBad = hBadResp.consentAuthority.issueApproval(pBad.prepared);
      assert.equal(aBad.ok, true);
      if (aBad.ok) {
        const r = await hBadResp.analyzer.executeAnalysis({
          preparedId: pBad.prepared.preparedId,
          approval: aBad.approval,
        });
        assert.equal(r.ok, false);
        if (!r.ok) assert.equal(r.error.code, "AI_INVALID_RESPONSE");
        assert.equal(hBadResp.cache.getStats().entryCount, 0);
        assert.equal(testRes.status, "failed");
      }
    }
  });
});

describe("Grounded AI Failure Analyzer — Reliability, Concurrency & Cache Integration (Phase 4D)", () => {
  it("One eligible transient retry up to 2 total attempts", async () => {
    let calls = 0;
    const hSuccessRetry = await setupHarness({
      providerHandler: async (req) => {
        calls += 1;
        if (calls === 1) {
          return {
            ok: false,
            error: {
              code: "AI_PROVIDER_UNAVAILABLE",
              provider: "gemini",
              httpStatus: 503,
              retryable: true,
              message: "Transient 503",
            },
          };
        }
        return {
          ok: true,
          response: {
            provider: "gemini",
            model: req.model,
            text: makeValidModelJson(["ev_status"]),
            finishReason: "STOP",
            latencyMs: 40,
          },
        };
      },
    });
    const p = await hSuccessRetry.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(p.ok, true);
    if (!p.ok) return;
    const a = hSuccessRetry.consentAuthority.issueApproval(p.prepared);
    assert.equal(a.ok, true);
    if (!a.ok) return;

    const r = await hSuccessRetry.analyzer.executeAnalysis({
      preparedId: p.prepared.preparedId,
      approval: a.approval,
    });
    assert.equal(r.ok, true);
    assert.equal(calls, MAX_AI_GENERATION_ATTEMPTS);

    // Exhausting both attempts stops cleanly at 2
    let alwaysFailCalls = 0;
    const hMaxRetry = await setupHarness({
      providerHandler: async () => {
        alwaysFailCalls += 1;
        return {
          ok: false,
          error: {
            code: "AI_NETWORK_ERROR",
            provider: "gemini",
            retryable: true,
            message: "Transient socket reset",
          },
        };
      },
    });
    const p2 = await hMaxRetry.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(p2.ok, true);
    if (p2.ok) {
      const a2 = hMaxRetry.consentAuthority.issueApproval(p2.prepared);
      assert.equal(a2.ok, true);
      if (a2.ok) {
        const r2 = await hMaxRetry.analyzer.executeAnalysis({
          preparedId: p2.prepared.preparedId,
          approval: a2.approval,
        });
        assert.equal(r2.ok, false);
        assert.equal(alwaysFailCalls, MAX_AI_GENERATION_ATTEMPTS);
      }
    }
  });

  it("No retry for HTTP 429, quota exhaustion, invalid credentials, malformed responses, or ambiguous timeout", async () => {
    const nonRetryCases: AiProviderError[] = [
      {
        code: "AI_RATE_LIMITED",
        provider: "gemini",
        httpStatus: 429,
        retryAfterSeconds: 18,
        retryable: true,
        message: "Rate limited",
      },
      {
        code: "AI_QUOTA_EXHAUSTED",
        provider: "gemini",
        httpStatus: 429,
        retryable: false,
        message: "Quota exhausted",
      },
      {
        code: "AI_KEY_INVALID",
        provider: "gemini",
        httpStatus: 401,
        retryable: false,
        message: "Invalid API key",
      },
      {
        code: "AI_MALFORMED_RESPONSE",
        provider: "gemini",
        httpStatus: 400,
        retryable: false,
        message: "Malformed",
      },
      {
        code: "AI_TIMEOUT",
        provider: "gemini",
        retryable: true,
        message: "Ambiguous timeout",
      },
    ];

    for (const err of nonRetryCases) {
      const h = await setupHarness({
        providerHandler: async () => ({ ok: false, error: err }),
      });
      const p = await h.analyzer.prepareAnalysis({
        workspaceScope: "file:///ws-a",
        input: { kind: "failed-test", testResult: makeTestResult() },
      });
      assert.equal(p.ok, true);
      if (!p.ok) continue;
      const a = h.consentAuthority.issueApproval(p.prepared);
      assert.equal(a.ok, true);
      if (!a.ok) continue;

      const r = await h.analyzer.executeAnalysis({
        preparedId: p.prepared.preparedId,
        approval: a.approval,
      });
      assert.equal(r.ok, false);
      assert.equal(h.provider.calls.length, 1, `Unexpected retry for ${err.code}`);
      if (!r.ok && err.code === "AI_RATE_LIMITED") {
        assert.equal(r.error.retryAfterSeconds, 18);
      }
    }
  });

  it("Overall 45-second deadline enforcement constrains requests and aborts insufficient retries", async () => {
    let clock = 10_000;
    const observedTimeouts: number[] = [];
    const h = await setupHarness({
      nowFn: () => clock,
      deadlineMs: MAX_AI_ANALYSIS_DEADLINE_MS,
      providerHandler: async (req) => {
        observedTimeouts.push(req.timeoutMs ?? -1);
        clock += 44_200; // Leaves 800 ms (< MIN_AI_TIMEOUT_MS = 1000), insufficient for another call
        return {
          ok: false,
          error: {
            code: "AI_PROVIDER_UNAVAILABLE",
            provider: "gemini",
            httpStatus: 503,
            retryable: true,
            message: "Transient 503",
          },
        };
      },
    });
    const p = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(p.ok, true);
    if (!p.ok) return;
    const a = h.consentAuthority.issueApproval(p.prepared, { nowMs: clock });
    assert.equal(a.ok, true);
    if (!a.ok) return;

    const r = await h.analyzer.executeAnalysis({
      preparedId: p.prepared.preparedId,
      approval: a.approval,
    });
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.error.code, "AI_DEADLINE_EXCEEDED");
    assert.equal(h.provider.calls.length, 1);
    assert.ok(observedTimeouts[0] <= MAX_AI_ANALYSIS_DEADLINE_MS);
  });

  it("Cancellation during provider request and during retry backoff cleans up active job state", async () => {
    // Cancel mid-provider-request
    let releaseProvider!: () => void;
    const hReq = await setupHarness({
      providerHandler: (req) =>
        new Promise((resolve) => {
          req.signal?.addEventListener("abort", () => {
            resolve({
              ok: false,
              error: {
                code: "AI_CANCELLED",
                provider: "gemini",
                retryable: false,
                message: "Cancelled",
              },
            });
          });
          releaseProvider = () =>
            resolve({
              ok: false,
              error: {
                code: "AI_CANCELLED",
                provider: "gemini",
                retryable: false,
                message: "Cancelled",
              },
            });
        }),
    });
    const p1 = await hReq.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(p1.ok, true);
    if (!p1.ok) return;
    const a1 = hReq.consentAuthority.issueApproval(p1.prepared);
    assert.equal(a1.ok, true);
    if (!a1.ok) return;

    const events: AiAnalysisProgressEvent[] = [];
    const pending = hReq.analyzer.executeAnalysis({
      preparedId: p1.prepared.preparedId,
      approval: a1.approval,
      onProgress: (ev) => events.push(ev),
    });
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(hReq.analyzer.isAnalysisActive(), true);
    assert.equal(hReq.analyzer.cancelActiveAnalysis(), true);
    releaseProvider?.();
    const res1 = await pending;
    assert.equal(res1.ok, false);
    if (!res1.ok) assert.equal(res1.error.code, "AI_CANCELLED");
    assert.equal(hReq.analyzer.isAnalysisActive(), false);
    assert.equal(hReq.cache.getStats().entryCount, 0);
    assert.equal(events.some((e) => e.stage === "cancelled"), true);

    // Cancel during backoff
    const hBackoff = await setupHarness({
      providerHandler: async () => ({
        ok: false,
        error: {
          code: "AI_PROVIDER_UNAVAILABLE",
          provider: "gemini",
          httpStatus: 503,
          retryable: true,
          message: "503",
        },
      }),
      sleepFn: async (_ms, sig) => {
        hBackoff.analyzer.cancelActiveAnalysis();
        if (sig?.aborted) {
          throw new Error("aborted");
        }
      },
    });
    const p2 = await hBackoff.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(p2.ok, true);
    if (!p2.ok) return;
    const a2 = hBackoff.consentAuthority.issueApproval(p2.prepared);
    assert.equal(a2.ok, true);
    if (!a2.ok) return;
    const res2 = await hBackoff.analyzer.executeAnalysis({
      preparedId: p2.prepared.preparedId,
      approval: a2.approval,
    });
    assert.equal(res2.ok, false);
    if (!res2.ok) assert.equal(res2.error.code, "AI_CANCELLED");
    assert.equal(hBackoff.provider.calls.length, 1);
    assert.equal(hBackoff.analyzer.isAnalysisActive(), false);
  });

  it("Concurrent analysis rejection and cache hit vs force refresh", async () => {
    let unblockFirst!: () => void;
    const h = await setupHarness({
      providerHandler: async (req) => {
        if (h.provider.calls.length === 1) {
          await new Promise<void>((res) => {
            unblockFirst = res;
          });
        }
        return {
          ok: true,
          response: {
            provider: "gemini",
            model: req.model,
            text: makeValidModelJson(["ev_status"]),
            finishReason: "STOP",
            latencyMs: 25,
          },
        };
      },
    });

    const p1 = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(p1.ok, true);
    if (!p1.ok) return;
    const a1 = h.consentAuthority.issueApproval(p1.prepared);
    const a2 = h.consentAuthority.issueApproval(p1.prepared);
    assert.equal(a1.ok && a2.ok, true);
    if (!a1.ok || !a2.ok) return;

    const firstJob = h.analyzer.executeAnalysis({
      preparedId: p1.prepared.preparedId,
      approval: a1.approval,
    });
    await new Promise((r) => setTimeout(r, 15));

    const concurrent = await h.analyzer.executeAnalysis({
      preparedId: p1.prepared.preparedId,
      approval: a2.approval,
    });
    assert.equal(concurrent.ok, false);
    if (!concurrent.ok) assert.equal(concurrent.error.code, "AI_CONCURRENT_BLOCKED");

    unblockFirst();
    const res1 = await firstJob;
    assert.equal(res1.ok, true);
    assert.equal(h.analyzer.isAnalysisActive(), false);
    assert.equal(h.provider.calls.length, 1);

    // Cache hit avoids second provider call
    const resCached = await h.analyzer.executeAnalysis({
      preparedId: p1.prepared.preparedId,
      approval: a2.approval,
    });
    assert.equal(resCached.ok, true);
    if (resCached.ok) assert.equal(resCached.result.cached, true);
    assert.equal(h.provider.calls.length, 1);

    // Force refresh bypasses cache & requires fresh approval
    const pRefresh = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: makeTestResult() },
    });
    assert.equal(pRefresh.ok, true);
    if (!pRefresh.ok) return;
    const aRefresh = h.consentAuthority.issueApproval(pRefresh.prepared);
    assert.equal(aRefresh.ok, true);
    if (!aRefresh.ok) return;

    const resRefresh = await h.analyzer.executeAnalysis({
      preparedId: pRefresh.prepared.preparedId,
      approval: aRefresh.approval,
      forceRefresh: true,
    });
    assert.equal(resRefresh.ok, true);
    if (resRefresh.ok) assert.equal(resRefresh.result.cached, false);
    assert.equal(h.provider.calls.length, 2);
  });

  it("No raw credentials, raw bodies, local HTTP execution, or persistent writes in AI Phase 4D modules", async () => {
    const h = await setupHarness();
    const secretSentinel = "AIzaDummyTestKey_HARNESS_123456";
    const bodySentinel = "RAW_RESPONSE_BODY_SENTINEL_XYZ";

    const testRes = makeTestResult();
    (testRes as unknown as Record<string, unknown>).rawResponseBody = bodySentinel;
    const p = await h.analyzer.prepareAnalysis({
      workspaceScope: "file:///ws-a",
      input: { kind: "failed-test", testResult: testRes },
    });
    assert.equal(p.ok, true);
    if (!p.ok) return;
    const a = h.consentAuthority.issueApproval(p.prepared);
    assert.equal(a.ok, true);
    if (!a.ok) return;
    const r = await h.analyzer.executeAnalysis({
      preparedId: p.prepared.preparedId,
      approval: a.approval,
    });
    assert.equal(r.ok, true);

    const serializedAll = JSON.stringify({ logs: h.logs, prompt: p.prepared, result: r });
    assert.equal(serializedAll.includes(secretSentinel), false);
    assert.equal(serializedAll.includes(bodySentinel), false);

    // Ensure Phase 4D modules never import local executor, storage, fs, or vscode
    for (const file of ["ai-response-validator.ts", "ai-cache.ts", "ai-analyzer.ts"]) {
      const src = fs.readFileSync(
        path.join(process.cwd(), "src", "services", file),
        "utf8"
      );
      assert.equal(
        /http-executor|LoopbackHttpExecutor|workspace-storage|test-storage|security-storage|\bfs\b|vscode/.test(
          src
        ),
        false,
        `Unexpected forbidden import/reference in ${file}`
      );
    }
  });
});
