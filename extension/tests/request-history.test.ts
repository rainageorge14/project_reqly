import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import {
  HistoryStorageBackend,
  REQUEST_HISTORY_SCHEMA_VERSION,
  RequestHistoryService,
} from "../src/services/request-history";

function createMemoryHistoryBackend(): HistoryStorageBackend & {
  files: Map<string, unknown>;
} {
  const files = new Map<string, unknown>();
  return {
    files,
    async readJsonFile<T>(name: string): Promise<T | undefined> {
      return files.get(name) as T | undefined;
    },
    async writeJsonFile(name: string, data: unknown): Promise<void> {
      // Simulate JSON serialize/deserialize boundary
      files.set(name, JSON.parse(JSON.stringify(data)));
    },
  };
}

describe("Request History Service", () => {
  it("records, loads, isolates workspaces, and clears sanitized entries", async () => {
    const backend = createMemoryHistoryBackend();
    const history = new RequestHistoryService(backend);

    await history.recordEntry("ws-one", {
      id: "req-1",
      method: "POST",
      sanitizedTemplateUrl: "http://localhost:3000/api/users/{id}?token=SECRET_SHOULD_STRIP",
      endpointId: "ep-1",
      status: 201,
      statusText: "Created",
      latencyMs: 14,
      sizeBytes: 42,
      hadAuth: true,
      headersRedacted: 2,
      queryParamsRedacted: 1,
    });

    await history.recordEntry("ws-two", {
      id: "req-2",
      method: "GET",
      sanitizedTemplateUrl: "http://localhost:3000/api/health",
      status: 200,
      statusText: "OK",
      latencyMs: 5,
      sizeBytes: 10,
      hadAuth: false,
      headersRedacted: 0,
      queryParamsRedacted: 0,
    });

    const listOne = await history.loadHistory("ws-one");
    const listTwo = await history.loadHistory("ws-two");

    assert.equal(listOne.length, 1);
    assert.equal(listTwo.length, 1);
    assert.equal(listOne[0].id, "req-1");
    assert.equal(listOne[0].url, "http://localhost:3000/api/users/{id}");
    assert.equal(listOne[0].redactedSummary.bodyOmitted, true);
    assert.equal(listOne[0].redactedSummary.hadAuth, true);

    const rawSerialized = JSON.stringify(Array.from(backend.files.values()));
    assert.equal(rawSerialized.includes("SECRET_SHOULD_STRIP"), false);

    await history.clearHistory("ws-one");
    assert.equal((await history.loadHistory("ws-one")).length, 0);
    assert.equal((await history.loadHistory("ws-two")).length, 1);
  });

  it("enforces maximum history entries and evicts oldest entries cleanly", async () => {
    const backend = createMemoryHistoryBackend();
    const history = new RequestHistoryService(backend, { maxEntries: 3 });

    for (let i = 1; i <= 5; i++) {
      await history.recordEntry("ws", {
        id: `req-${i}`,
        method: "GET",
        sanitizedTemplateUrl: "http://localhost:3000/api/items",
        status: 200,
        statusText: "OK",
        latencyMs: 10,
        sizeBytes: 20,
        hadAuth: false,
        headersRedacted: 0,
        queryParamsRedacted: 0,
      });
    }

    const loaded = await history.loadHistory("ws");
    assert.equal(loaded.length, 3);
    assert.deepEqual(
      loaded.map((e) => e.id),
      ["req-5", "req-4", "req-3"]
    );
  });

  it("handles concurrent updates safely without losing entries", async () => {
    const backend = createMemoryHistoryBackend();
    const history = new RequestHistoryService(backend);

    await Promise.all(
      Array.from({ length: 10 }, (_, idx) =>
        history.recordEntry("ws-concurrent", {
          id: `c-${idx}`,
          method: "GET",
          sanitizedTemplateUrl: "http://localhost:3000/api/ping",
          status: 200,
          statusText: "OK",
          latencyMs: 2,
          sizeBytes: 4,
          hadAuth: false,
          headersRedacted: 0,
          queryParamsRedacted: 0,
        })
      )
    );

    const loaded = await history.loadHistory("ws-concurrent");
    assert.equal(loaded.length, 10);
  });

  it("recovers cleanly from corrupted or wrong-version storage payloads", async () => {
    const backend = createMemoryHistoryBackend();
    const history = new RequestHistoryService(backend);

    // Seed corrupted data under history file key
    await history.recordEntry("ws-corrupt", {
      id: "initial",
      method: "GET",
      sanitizedTemplateUrl: "http://localhost:3000/api/ok",
      status: 200,
      statusText: "OK",
      latencyMs: 1,
      sizeBytes: 1,
      hadAuth: false,
      headersRedacted: 0,
      queryParamsRedacted: 0,
    });
    const key = Array.from(backend.files.keys())[0];
    backend.files.set(key, {
      schemaVersion: REQUEST_HISTORY_SCHEMA_VERSION + 99,
      entries: "not-an-array",
    });

    assert.deepEqual(await history.loadHistory("ws-corrupt"), []);

    backend.files.set(key, "corrupt-primitive");
    assert.deepEqual(await history.loadHistory("ws-corrupt"), []);
  });

  it("redacts sensitive values inside persisted error messages", async () => {
    const backend = createMemoryHistoryBackend();
    const history = new RequestHistoryService(backend);

    await history.recordEntry("ws-err", {
      id: "req-err",
      method: "POST",
      sanitizedTemplateUrl: "http://localhost:3000/api/login",
      status: null,
      statusText: "NETWORK_ERROR",
      latencyMs: 30,
      sizeBytes: null,
      error: "Request failed with Bearer secret-token-999",
      hadAuth: true,
      headersRedacted: 1,
      queryParamsRedacted: 0,
      sensitiveValues: ["secret-token-999"],
    });

    const loaded = await history.loadHistory("ws-err");
    assert.equal(loaded[0].error?.includes("secret-token-999"), false);
    assert.ok(loaded[0].error?.includes("[REDACTED]"));
  });

  it("uses conservative [Manual request] label without template and strips server-controlled status strings", async () => {
    const backend = createMemoryHistoryBackend();
    const history = new RequestHistoryService(backend);

    await history.recordEntry("ws-manual", {
      id: "req-manual-1",
      method: "GET",
      sanitizedTemplateUrl: "http://localhost:3000/api/private/user-123/reset",
      hasTrustedTemplate: false,
      status: 401,
      statusText: "Unauthorized Bearer leaked_tok cookie=session_abc eyJhbGciOiJIUzI1NiJ9.aaa.bbb",
      latencyMs: 12,
      sizeBytes: 0,
      error: "Server returned cookie=sess_999 secret=topsecret",
      hadAuth: false,
      headersRedacted: 0,
      queryParamsRedacted: 0,
    });

    const loaded = await history.loadHistory("ws-manual");
    assert.equal(loaded.length, 1);
    assert.equal(loaded[0].url, "http://localhost:3000/[Manual request]");
    assert.equal(loaded[0].statusText, "Unauthorized");
    assert.equal(loaded[0].statusText.includes("leaked_tok"), false);
    assert.equal(loaded[0].error?.includes("sess_999"), false);
    assert.equal(loaded[0].error?.includes("topsecret"), false);
  });
});
