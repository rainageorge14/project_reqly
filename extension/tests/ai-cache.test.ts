import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { createHash } from "node:crypto";
import {
  AI_ADVISORY_NOTICE,
  AI_DIGEST_SCHEMA_VERSION,
  AI_PROMPT_SCHEMA_VERSION,
  AI_RESPONSE_SCHEMA_VERSION,
  AiFailureAnalysisResult,
} from "../src/types/ai";
import {
  AiAnalysisCache,
  AiCacheKeyInput,
  MAX_AI_CACHE_TTL_MS,
  buildAiCacheKey,
} from "../src/services/ai-cache";

function makeKey(overrides: Partial<AiCacheKeyInput> = {}): AiCacheKeyInput {
  return {
    workspaceScope: "file:///workspace-a",
    targetKind: "failed-test",
    targetId: "tc_001",
    digestFingerprint: "fp_abc123",
    digestSchemaVersion: AI_DIGEST_SCHEMA_VERSION,
    promptSchemaVersion: AI_PROMPT_SCHEMA_VERSION,
    responseSchemaVersion: AI_RESPONSE_SCHEMA_VERSION,
    provider: "gemini",
    model: "gemini-2.5-flash",
    credentialRevision: "credrev_1_aaa",
    ...overrides,
  };
}

function makeResult(id: string, summary = "Validation mismatch"): AiFailureAnalysisResult {
  return {
    analysisId: id,
    target: { targetKind: "failed-test", targetId: "tc_001" },
    workspaceScope: "file:///workspace-a",
    provider: "gemini",
    model: "gemini-2.5-flash",
    generatedAt: "2026-12-13T00:00:00Z",
    digestFingerprint: "fp_abc123",
    digestSchemaVersion: AI_DIGEST_SCHEMA_VERSION,
    promptSchemaVersion: AI_PROMPT_SCHEMA_VERSION,
    responseSchemaVersion: AI_RESPONSE_SCHEMA_VERSION,
    credentialRevision: "credrev_1_aaa",
    cached: false,
    advisoryNotice: AI_ADVISORY_NOTICE,
    deterministicEvidence: [
      {
        evidenceId: "ev_status",
        sourceKind: "status",
        code: "HTTP_STATUS_200",
        summary: "Observed HTTP 200",
      },
    ],
    analysis: {
      summary,
      observedEvidence: [
        {
          evidenceId: "ev_status",
          sourceKind: "status",
          code: "HTTP_STATUS_200",
          summary: "Observed HTTP 200",
        },
      ],
      possibleCauses: ["Response type mismatch."],
      category: "Validation",
      confidence: "MEDIUM",
      recommendedFixes: ["Align serialization schema."],
      verificationSteps: ["Re-run baseline test."],
      limitations: ["Backend source unavailable."],
      advisoryNotice: AI_ADVISORY_NOTICE,
    },
  };
}

describe("Privacy-Conscious In-Memory AI Cache (Phase 4D)", () => {
  it("Cache hit avoids duplicate provider calls", () => {
    let now = 1_000_000;
    const cache = new AiAnalysisCache({ nowFn: () => now });
    const key = makeKey();
    assert.equal(cache.set(key, makeResult("ana_1"), { isWorkspaceTrusted: true }), true);
    const hit = cache.get(key, { isWorkspaceTrusted: true });
    assert.ok(hit);
    assert.equal(hit.analysisId, "ana_1");
    assert.equal(hit.cached, true);
    assert.equal(cache.getStats().hitCount, 1);

    // Untrusted workspace never receives cached entries
    assert.equal(cache.get(key, { isWorkspaceTrusted: false }), undefined);
    assert.equal(cache.set(makeKey({ targetId: "tc_untrusted" }), makeResult("ana_2"), { isWorkspaceTrusted: false }), false);
  });

  it("Cache expiry", () => {
    let now = 1_000_000;
    const cache = new AiAnalysisCache({ ttlMs: MAX_AI_CACHE_TTL_MS, nowFn: () => now });
    const key = makeKey();
    cache.set(key, makeResult("ana_ttl"), { isWorkspaceTrusted: true });

    now += MAX_AI_CACHE_TTL_MS - 1;
    assert.ok(cache.get(key, { isWorkspaceTrusted: true }));

    now += 2;
    assert.equal(cache.get(key, { isWorkspaceTrusted: true }), undefined);
  });

  it("LRU eviction", () => {
    let now = 1_000_000;
    const cache = new AiAnalysisCache({ maxEntries: 2, nowFn: () => now });
    const k1 = makeKey({ targetId: "tc_1" });
    const k2 = makeKey({ targetId: "tc_2" });
    const k3 = makeKey({ targetId: "tc_3" });

    cache.set(k1, makeResult("a1"), { isWorkspaceTrusted: true });
    cache.set(k2, makeResult("a2"), { isWorkspaceTrusted: true });
    // Access k1 so k2 becomes least-recently used
    assert.ok(cache.get(k1, { isWorkspaceTrusted: true }));
    cache.set(k3, makeResult("a3"), { isWorkspaceTrusted: true });

    assert.ok(cache.get(k1, { isWorkspaceTrusted: true }));
    assert.equal(cache.get(k2, { isWorkspaceTrusted: true }), undefined);
    assert.ok(cache.get(k3, { isWorkspaceTrusted: true }));
    assert.equal(cache.getStats().evictionCount, 1);
  });

  it("Total byte cap", () => {
    const cache = new AiAnalysisCache({ maxEntries: 25, maxTotalBytes: 2400 });
    const k1 = makeKey({ targetId: "tc_b1" });
    const k2 = makeKey({ targetId: "tc_b2" });
    const r1 = makeResult("b1", "x".repeat(300));
    const r2 = makeResult("b2", "y".repeat(300));

    assert.equal(cache.set(k1, r1, { isWorkspaceTrusted: true }), true);
    assert.equal(cache.set(k2, r2, { isWorkspaceTrusted: true }), true);
    assert.ok(cache.getStats().totalBytes <= 2400);
    // k1 was evicted because k1 + k2 > 2400 bytes
    assert.equal(cache.get(k1, { isWorkspaceTrusted: true }), undefined);
    assert.ok(cache.get(k2, { isWorkspaceTrusted: true }));
  });

  it("Workspace isolation", () => {
    const cache = new AiAnalysisCache();
    cache.set(makeKey({ workspaceScope: "ws-A" }), makeResult("a"), { isWorkspaceTrusted: true });
    assert.equal(
      cache.get(makeKey({ workspaceScope: "ws-B" }), { isWorkspaceTrusted: true }),
      undefined
    );
  });

  it("Target isolation", () => {
    const cache = new AiAnalysisCache();
    cache.set(makeKey({ targetKind: "failed-test", targetId: "t1" }), makeResult("a"), {
      isWorkspaceTrusted: true,
    });
    assert.equal(
      cache.get(makeKey({ targetKind: "failed-test", targetId: "t2" }), {
        isWorkspaceTrusted: true,
      }),
      undefined
    );
    assert.equal(
      cache.get(makeKey({ targetKind: "security-finding", targetId: "t1" }), {
        isWorkspaceTrusted: true,
      }),
      undefined
    );
  });

  it("Credential revision isolation", () => {
    const cache = new AiAnalysisCache();
    const rawKey = "AIzaDummySecretKey_NOT_IN_CACHE_KEY_1234";
    const rawHash = createHash("sha256").update(rawKey).digest("hex");
    const k1 = makeKey({ credentialRevision: "credrev_1_aaa" });
    const cacheKeyHex = buildAiCacheKey(k1);
    assert.equal(cacheKeyHex.includes(rawKey), false);
    assert.equal(cacheKeyHex.includes(rawHash), false);

    cache.set(k1, makeResult("a"), { isWorkspaceTrusted: true });
    assert.equal(
      cache.get(makeKey({ credentialRevision: "credrev_2_bbb" }), {
        isWorkspaceTrusted: true,
      }),
      undefined
    );

    cache.invalidateForCredentialChange("gemini", "credrev_2_bbb");
    assert.equal(cache.getStats().entryCount, 0);
  });

  it("Model isolation", () => {
    const cache = new AiAnalysisCache();
    cache.set(makeKey({ model: "gemini-2.5-flash" }), makeResult("a"), {
      isWorkspaceTrusted: true,
    });
    assert.equal(
      cache.get(makeKey({ model: "gemini-2.5-pro" }), { isWorkspaceTrusted: true }),
      undefined
    );
  });

  it("Schema version isolation", () => {
    const cache = new AiAnalysisCache();
    cache.set(makeKey(), makeResult("a"), { isWorkspaceTrusted: true });
    assert.equal(
      cache.get(makeKey({ digestSchemaVersion: "2.0.0" }), { isWorkspaceTrusted: true }),
      undefined
    );
    assert.equal(
      cache.get(makeKey({ promptSchemaVersion: "2.0.0" }), { isWorkspaceTrusted: true }),
      undefined
    );
    assert.equal(
      cache.get(makeKey({ responseSchemaVersion: "2.0.0" }), { isWorkspaceTrusted: true }),
      undefined
    );
  });

  it("Cache clearing and no persistent storage writes", () => {
    const cache = new AiAnalysisCache();
    cache.set(makeKey({ targetId: "t1" }), makeResult("a1"), { isWorkspaceTrusted: true });
    cache.set(makeKey({ targetId: "t2" }), makeResult("a2"), { isWorkspaceTrusted: true });
    cache.clear();
    assert.equal(cache.getStats().entryCount, 0);
    assert.equal(cache.getStats().totalBytes, 0);

    const rawSrc = fs.readFileSync(
      path.join(process.cwd(), "src", "services", "ai-cache.ts"),
      "utf8"
    );
    const codeOnly = rawSrc.replace(/\/\*[\s\S]*?\*\/|\/\/.*/g, "");
    assert.equal(
      /workspace-storage|WorkspaceStorageService|workspaceState|globalState|\bfs\b|vscode/.test(codeOnly),
      false
    );
  });
});
