import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import { HistoryStorageBackend } from "../src/services/request-history";
import {
  TEST_STORAGE_SCHEMA_VERSION,
  TestStorageService,
} from "../src/services/test-storage";
import { GeneratedTestCase, TestRunSummary } from "../src/types/testing";

class InMemoryStorageBackend implements HistoryStorageBackend {
  public readonly rawFiles = new Map<string, string>();
  async readJsonFile<T>(relativeName: string): Promise<T | undefined> {
    const raw = this.rawFiles.get(relativeName);
    return raw ? (JSON.parse(raw) as T) : undefined;
  }
  async writeJsonFile(relativeName: string, data: unknown): Promise<void> {
    this.rawFiles.set(relativeName, JSON.stringify(data));
  }
}

function makeTestCase(idSuffix: string, endpointId: string): GeneratedTestCase {
  return {
    id: `tc_GET_${idSuffix.padStart(24, "0")}`,
    endpointId,
    workspaceFolder: "/ws/one",
    endpointSource: "openapi",
    method: "GET",
    path: "/api/users/{id}?secretQuery=shouldNotPersist#frag",
    name: "Get user",
    description: "Desc",
    category: "valid-baseline",
    variant: "positive",
    confidence: "confirmed",
    runtimeVerified: false,
    mutatingMethod: false,
    requiresExecutionAuthorization: false,
    requiresConfiguration: false,
    readyForExecution: true,
    missingRequiredInputs: [],
    unsupportedMetadata: [],
    request: {
      method: "GET",
      pathTemplate: "/api/users/{id}",
      pathParams: { id: "sensitive-user-999" },
      queryParams: [{ key: "apiKey", value: "super-secret-query-key", enabled: true }],
      headers: [{ key: "Authorization", value: "Bearer top-secret-bearer", enabled: true }],
      bodyType: "application/json",
      bodyText: '{"password":"raw-body-secret-password"}',
      omitAuth: false,
      useConfiguredAuth: true,
    },
    assertions: [],
    contractWarnings: [],
  };
}

function makeRunSummary(runId: string, endpointId: string): TestRunSummary {
  const now = new Date().toISOString();
  return {
    runId,
    scope: "workspace",
    workspaceId: "ws-1",
    workspaceFolder: "/ws/one",
    targetOrigin: "http://localhost:3000",
    baseUrl: "http://localhost:3000?leak=ignored",
    status: "completed",
    startedAt: now,
    completedAt: now,
    durationMs: 22,
    allowMutatingMethods: false,
    totalSelected: 1,
    totalExecutableLimitReached: false,
    counts: {
      total: 1,
      passed: 1,
      failed: 0,
      skipped: 0,
      cancelled: 0,
      error: 0,
      inconclusive: 0,
    },
    diagnostics: [],
    results: [
      {
        testCaseId: "tc_GET_000000000000000000000001",
        endpointId,
        workspaceFolder: "/ws/one",
        method: "GET",
        pathTemplate: "/api/users/{id}?token=secret123",
        category: "valid-baseline",
        variant: "positive",
        confidence: "confirmed",
        status: "passed",
        startedAt: now,
        completedAt: now,
        durationMs: 22,
        httpStatus: 200,
        httpLatencyMs: 20,
        responseSizeBytes: 128,
        assertionSummary: {
          total: 1,
          passed: 1,
          failed: 0,
          warning: 0,
          unverified: 0,
          notApplicable: 0,
        },
        assertions: [
          {
            assertionId: "a1",
            type: "status-in",
            provenance: "documented",
            strict: true,
            outcome: "passed",
            message: "Should NOT persist raw response or sensitive values: SECRET_RESPONSE_SNIPPET",
            diagnostics: [],
          },
        ],
        diagnostics: [],
      },
    ],
  };
}

describe("Sanitized Local Test Storage (Phase 3C)", () => {
  it("isolates storage by workspace, enforces schema versions, and recovers cleanly from corruption", async () => {
    const backend = new InMemoryStorageBackend();
    const storage = new TestStorageService(backend);

    await storage.saveGeneratedReferences("ws-alpha", [makeTestCase("1", "ep_a")]);
    await storage.saveGeneratedReferences("ws-beta", [makeTestCase("2", "ep_b")]);

    const alpha = await storage.loadState("ws-alpha");
    const beta = await storage.loadState("ws-beta");
    assert.equal(alpha.testReferences.length, 1);
    assert.equal(alpha.testReferences[0].endpointId, "ep_a");
    assert.equal(beta.testReferences.length, 1);
    assert.equal(beta.testReferences[0].endpointId, "ep_b");

    // Corrupt storage for ws-alpha and verify safe recovery
    for (const key of backend.rawFiles.keys()) {
      if (key.startsWith("test-storage-")) {
        backend.rawFiles.set(key, "{invalid json");
      }
    }
    const recovered = await storage.loadState("ws-alpha");
    assert.equal(recovered.schemaVersion, TEST_STORAGE_SCHEMA_VERSION);
    assert.deepEqual(recovered.testReferences, []);
    assert.deepEqual(recovered.runs, []);
  });

  it("never persists raw request/response bodies, credentials, cookies, query strings, or assertion message snippets", async () => {
    const backend = new InMemoryStorageBackend();
    const storage = new TestStorageService(backend);

    await storage.saveGeneratedReferences("ws-1", [makeTestCase("1", "ep_1")]);
    await storage.saveTestRun("ws-1", makeRunSummary("run_1", "ep_1"));

    const serializedAll = Array.from(backend.rawFiles.values()).join("\n");
    assert.equal(serializedAll.includes("super-secret-query-key"), false);
    assert.equal(serializedAll.includes("top-secret-bearer"), false);
    assert.equal(serializedAll.includes("raw-body-secret-password"), false);
    assert.equal(serializedAll.includes("sensitive-user-999"), false);
    assert.equal(serializedAll.includes("SECRET_RESPONSE_SNIPPET"), false);
    assert.equal(serializedAll.includes("token=secret123"), false);
    assert.equal(serializedAll.includes("secretQuery=shouldNotPersist"), false);
  });

  it("enforces run retention limits, storage byte limits, concurrent write safety, and stale endpoint flagging", async () => {
    const backend = new InMemoryStorageBackend();
    const storage = new TestStorageService(backend, {
      maxRuns: 3,
      maxTestRefs: 5,
    });

    await storage.saveGeneratedReferences("ws-1", [
      makeTestCase("1", "ep_active"),
      makeTestCase("2", "ep_removed"),
    ]);

    // Concurrent writes should not lose runs
    await Promise.all([
      storage.saveTestRun("ws-1", makeRunSummary("run_1", "ep_active")),
      storage.saveTestRun("ws-1", makeRunSummary("run_2", "ep_active")),
      storage.saveTestRun("ws-1", makeRunSummary("run_3", "ep_active")),
      storage.saveTestRun("ws-1", makeRunSummary("run_4", "ep_active")),
    ]);

    const loaded = await storage.loadState("ws-1", new Set(["ep_active"]));
    assert.equal(loaded.runs.length, 3);
    assert.deepEqual(
      loaded.runs.map((r) => r.runId),
      ["run_4", "run_3", "run_2"]
    );
    assert.equal(loaded.testReferences[0].staleEndpoint, false);
    assert.equal(loaded.testReferences[1].staleEndpoint, true);

    // Byte size cap enforcement evicts oldest runs automatically
    const tightStorage = new TestStorageService(backend, {
      maxRuns: 25,
      maxFileBytes: 1500,
    });
    await tightStorage.saveTestRun("ws-size", makeRunSummary("run_a", "ep_active"));
    await tightStorage.saveTestRun("ws-size", makeRunSummary("run_b", "ep_active"));
    const tightState = await tightStorage.loadState("ws-size");
    assert.ok(tightState.runs.length <= 1);
  });
});
