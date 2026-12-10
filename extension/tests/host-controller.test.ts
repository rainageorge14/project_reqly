import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import * as http from "node:http";
import * as net from "node:net";
import { SecretStore } from "../src/services/auth-resolver";
import {
  HostEnvironmentAdapter,
  ReqlyHostController,
} from "../src/services/host-controller";
import { HistoryStorageBackend } from "../src/services/request-history";
import { DiscoveredEndpoint, RequestConfiguration } from "../src/types/api";
import { HostToWebviewMessage } from "../src/types/messages";

function createTestHarness(options?: {
  trusted?: boolean;
  workspaceName?: string;
  workspaceRoot?: string;
  confirmModalResult?: boolean;
  promptSecretValue?: string;
  endpointsToDiscover?: DiscoveredEndpoint[];
  discoverDelayMs?: number;
}) {
  let trusted = options?.trusted ?? true;
  let confirmResult = options?.confirmModalResult ?? true;
  let secretInput = options?.promptSecretValue;
  const modalPrompts: Array<{ message: string; confirmLabel: string }> = [];
  const secretPrompts: Array<{ title: string; password: boolean }> = [];
  const logs: string[] = [];

  const secrets = new Map<string, string>();
  const secretStore: SecretStore = {
    async getSecret(k) {
      return secrets.get(k);
    },
    async setSecret(k, v) {
      secrets.set(k, v);
    },
    async deleteSecret(k) {
      secrets.delete(k);
    },
  };

  const files = new Map<string, unknown>();
  const historyStorage: HistoryStorageBackend = {
    async readJsonFile<T>(name: string) {
      return files.get(name) as T | undefined;
    },
    async writeJsonFile(name: string, data: unknown) {
      files.set(name, JSON.parse(JSON.stringify(data)));
    },
  };

  const metadata = new Map<string, unknown>();
  const endpointsFixture: DiscoveredEndpoint[] =
    options?.endpointsToDiscover ?? [
      {
        id: "ep-users-get",
        workspaceFolder: options?.workspaceName ?? "ws-app",
        specId: "spec-1",
        method: "GET",
        path: "/api/users/{id}",
        primarySource: "openapi",
        confidence: "confirmed",
        runtimeVerified: false,
        sources: [
          {
            source: "openapi",
            confidence: "confirmed",
            workspaceFolder: options?.workspaceName ?? "ws-app",
            specId: "spec-1",
            specTitle: "App API",
            sourceFile: "openapi.json",
          },
        ],
        summary: "Get user",
        tags: ["users"],
        parameters: [
          {
            name: "id",
            location: "path",
            required: true,
            pathKind: "normal",
            enabled: true,
            value: "",
          },
        ],
      },
      {
        id: "ep-items-post",
        workspaceFolder: options?.workspaceName ?? "ws-app",
        method: "POST",
        path: "/api/items",
        primarySource: "nextjs-app-router",
        confidence: "inferred",
        runtimeVerified: false,
        sources: [
          {
            source: "nextjs-app-router",
            confidence: "inferred",
            workspaceFolder: options?.workspaceName ?? "ws-app",
            sourceFile: "app/api/items/route.ts",
            lineNumber: 3,
          },
        ],
        tags: [],
        parameters: [],
      },
    ];

  const env: HostEnvironmentAdapter = {
    isWorkspaceTrusted: () => trusted,
    getWorkspaces: () => [
      {
        name: options?.workspaceName ?? "ws-app",
        rootPath: options?.workspaceRoot ?? "C:\\ws-app",
        scheme: "file",
      },
    ],
    getWorkspaceScopeId: () =>
      `file:///${options?.workspaceName ?? "ws-app"}`,
    async confirmModal(opts) {
      modalPrompts.push({ message: opts.message, confirmLabel: opts.confirmLabel });
      return confirmResult;
    },
    async pickOpenApiFile() {
      return undefined;
    },
    async promptForSecret(opts) {
      secretPrompts.push({ title: opts.title, password: opts.password });
      return secretInput;
    },
    getMetadata: <T>(k: string) => metadata.get(k) as T | undefined,
    async setMetadata<T>(k: string, v: T) {
      metadata.set(k, v);
    },
    async discoverFn(discoverOpts) {
      if (options?.discoverDelayMs) {
        await new Promise((r) => setTimeout(r, options.discoverDelayMs));
      }
      if (discoverOpts.cancellationToken?.isCancellationRequested) {
        return {
          status: "cancelled",
          scannedFiles: 1,
          endpoints: [],
          diagnostics: [],
          startedAt: new Date().toISOString(),
          completedAt: new Date().toISOString(),
        };
      }
      return {
        status: "completed",
        scannedFiles: 2,
        endpoints: endpointsFixture,
        diagnostics: [],
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
      };
    },
  };

  const controller = new ReqlyHostController({
    env,
    secretStore,
    historyStorage,
    logger: {
      info: (m) => logs.push(`INFO:${m}`),
      warn: (m) => logs.push(`WARN:${m}`),
      error: (m) => logs.push(`ERROR:${m}`),
    },
  });

  const emitted: HostToWebviewMessage[] = [];
  controller.subscribe((msg) => emitted.push(msg));

  return {
    controller,
    emitted,
    modalPrompts,
    secretPrompts,
    secrets,
    files,
    metadata,
    setTrusted: (v: boolean) => {
      trusted = v;
    },
    setConfirmResult: (v: boolean) => {
      confirmResult = v;
    },
    setPromptSecret: (v: string | undefined) => {
      secretInput = v;
    },
  };
}

async function startServer(handler: http.RequestListener): Promise<{
  baseUrl: string;
  close: () => Promise<void>;
}> {
  const srv = http.createServer(handler);
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const { port } = srv.address() as net.AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>((res, rej) => srv.close((e) => (e ? rej(e) : res()))),
  };
}

describe("ReqlyHostController Integration (Phase 2D)", () => {
  it("rejects unknown and malformed messages cleanly", async () => {
    const h = createTestHarness();
    await h.controller.handleWebviewMessage({ type: "nonexistentCommand" });
    await h.controller.handleWebviewMessage("invalid-root");

    const errs = h.emitted.filter((m) => m.type === "error");
    assert.equal(errs.length, 2);
    h.controller.dispose();
  });

  it("enforces workspace trust for discovery and execution", async () => {
    const h = createTestHarness({ trusted: false });

    await h.controller.handleWebviewMessage({ type: "scanWorkspace" });
    assert.ok(h.emitted.some((m) => m.type === "scanError"));
    assert.equal(h.controller.getStateSnapshot().endpoints.length, 0);

    await h.controller.handleWebviewMessage({
      type: "executeRequest",
      payload: {
        requestId: "r-untrusted",
        config: h.controller.getStateSnapshot().requestConfig,
      },
    });
    assert.ok(
      h.emitted.some(
        (m) => m.type === "requestFailed" && m.payload.error.code === "UNTRUSTED_WORKSPACE"
      )
    );
    h.controller.dispose();
  });

  it("handles discovery scan, cancellation, endpoint selection, and sidebar/dashboard sync", async () => {
    const h = createTestHarness({ discoverDelayMs: 40 });

    // Start slow scan then cancel before completion
    const scanPromise = h.controller.handleWebviewMessage({ type: "scanWorkspace" });
    await new Promise((r) => setTimeout(r, 10));
    await h.controller.handleWebviewMessage({ type: "cancelScan" });
    await scanPromise;
    assert.equal(h.controller.getStateSnapshot().scanStatus, "cancelled");

    // Re-run scan to completion
    await h.controller.handleWebviewMessage({ type: "scanWorkspace" });
    const snapAfterScan = h.controller.getStateSnapshot();
    assert.equal(snapAfterScan.scanStatus, "completed");
    assert.equal(snapAfterScan.endpoints.length, 2);

    // Reject unknown endpointId
    await h.controller.handleWebviewMessage({
      type: "selectEndpoint",
      payload: { endpointId: "missing-id" },
    });
    assert.ok(h.emitted.some((m) => m.type === "error"));

    // Select valid inferred Next.js endpoint (never auto-executes, never invents params)
    await h.controller.handleWebviewMessage({
      type: "selectEndpoint",
      payload: { endpointId: "ep-items-post" },
    });
    const snap = h.controller.getStateSnapshot();
    assert.equal(snap.selectedEndpointId, "ep-items-post");
    assert.equal(snap.requestConfig.method, "POST");
    assert.equal(snap.requestConfig.path, "/api/items");
    assert.equal(h.emitted.some((m) => m.type === "requestStarted"), false);

    h.controller.dispose();
  });

  it("validates base URL updates and enforces target-origin credential binding", async () => {
    const srvA = await startServer((req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ authSeen: req.headers.authorization || null }));
    });
    const srvB = await startServer((req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ authSeen: req.headers.authorization || null }));
    });

    const h = createTestHarness({ promptSecretValue: "origin-a-secret-token" });

    try {
      // Reject non-loopback baseUrl
      await h.controller.handleWebviewMessage({
        type: "updateBaseUrl",
        payload: { baseUrl: "https://api.example.com" },
      });
      assert.equal(h.controller.getStateSnapshot().baseUrl, "http://localhost:3000");

      // Set valid loopback baseUrl A and store masked secret via native prompt (no raw secret in message!)
      await h.controller.handleWebviewMessage({
        type: "updateBaseUrl",
        payload: { baseUrl: srvA.baseUrl },
      });
      await h.controller.handleWebviewMessage({
        type: "saveAuthSecret",
        payload: { scopeKey: "default-bearer", authType: "bearer" },
      });

      assert.equal(h.secretPrompts.length, 1);
      assert.equal(h.secretPrompts[0].password, true);

      // Verify stateSync never contains raw secret value
      const serializedState = JSON.stringify(h.emitted);
      assert.equal(serializedState.includes("origin-a-secret-token"), false);
      assert.equal(
        h.controller.getStateSnapshot().authSecretStatuses[0]?.hasSecret,
        true
      );

      // Execute against srvA -> token attached
      const cfgA: RequestConfiguration = {
        ...h.controller.getStateSnapshot().requestConfig,
        path: "/api/check",
        auth: { type: "bearer", secretKeyId: "default-bearer" },
      };
      await h.controller.handleWebviewMessage({
        type: "executeRequest",
        payload: { requestId: "req-ori-a", config: cfgA },
      });
      const respA = h.controller.getStateSnapshot().lastResponse!;
      assert.ok(respA.bodyText.includes("Bearer origin-a-secret-token"));

      // Switch to different port baseUrl B -> origin A credential MUST NOT carry over!
      await h.controller.handleWebviewMessage({
        type: "updateBaseUrl",
        payload: { baseUrl: srvB.baseUrl },
      });
      assert.equal(h.controller.getStateSnapshot().authSecretStatuses.length, 0);
      assert.equal(h.controller.getStateSnapshot().requestConfig.auth.type, "none");

      // Even if a stale config tries referencing default-bearer against origin B, SecretStorage misses cleanly
      await h.controller.handleWebviewMessage({
        type: "executeRequest",
        payload: {
          requestId: "req-ori-b",
          config: {
            ...h.controller.getStateSnapshot().requestConfig,
            baseUrl: srvB.baseUrl,
            path: "/api/check",
            auth: { type: "bearer", secretKeyId: "default-bearer" },
          },
        },
      });
      assert.equal(
        h.controller.getStateSnapshot().lastRequestError?.code,
        "MISSING_CREDENTIALS"
      );
    } finally {
      h.controller.dispose();
      await srvA.close();
      await srvB.close();
    }
  });

  it("requires state-changing confirmation, cancels active requests, prevents duplicates, and drops stale responses", async () => {
    let serverPostHits = 0;
    const srv = await startServer((req, res) => {
      if (req.method === "POST") {
        serverPostHits += 1;
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ created: true }));
        return;
      }
      if (req.url === "/api/slow") {
        setTimeout(() => {
          if (!res.destroyed) {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ which: "slow" }));
          }
        }, 80);
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ which: "fast" }));
    });

    const h = createTestHarness({ confirmModalResult: false });

    try {
      await h.controller.handleWebviewMessage({ type: "scanWorkspace" });
      await h.controller.handleWebviewMessage({
        type: "updateBaseUrl",
        payload: { baseUrl: srv.baseUrl },
      });

      // Declined POST confirmation must make 0 network requests
      await h.controller.handleWebviewMessage({
        type: "executeRequest",
        payload: {
          requestId: "post-declined",
          config: {
            ...h.controller.getStateSnapshot().requestConfig,
            endpointId: "ep-items-post",
            method: "POST",
            path: "/api/items",
          },
        },
      });
      assert.equal(serverPostHits, 0);
      assert.equal(h.modalPrompts.length, 1);
      assert.equal(h.controller.getStateSnapshot().lastRequestError?.code, "USER_CANCELLED");

      // Launch slow request 1, then immediately launch fast request 2 (stale response prevention)
      const slowP = h.controller.handleWebviewMessage({
        type: "executeRequest",
        payload: {
          requestId: "req-slow-1",
          config: {
            ...h.controller.getStateSnapshot().requestConfig,
            endpointId: undefined,
            method: "GET",
            path: "/api/slow",
          },
        },
      });

      // Duplicate requestId while active must be rejected
      await h.controller.handleWebviewMessage({
        type: "executeRequest",
        payload: {
          requestId: "req-slow-1",
          config: {
            ...h.controller.getStateSnapshot().requestConfig,
            endpointId: undefined,
            method: "GET",
            path: "/api/fast",
          },
        },
      });
      assert.ok(
        h.emitted.some(
          (m) =>
            m.type === "requestFailed" &&
            m.payload.error.message.includes("Duplicate requestId")
        )
      );

      const fastP = h.controller.handleWebviewMessage({
        type: "executeRequest",
        payload: {
          requestId: "req-fast-2",
          config: {
            ...h.controller.getStateSnapshot().requestConfig,
            endpointId: undefined,
            method: "GET",
            path: "/api/fast",
          },
        },
      });

      await Promise.all([slowP, fastP]);
      // Fast request 2 completed first; slow request 1 finished later and MUST NOT overwrite lastResponse
      assert.ok(h.controller.getStateSnapshot().lastResponse?.bodyText.includes("fast"));
      assert.equal(h.controller.getStateSnapshot().lastResponse?.bodyText.includes("slow"), false);

      // Test manual sensitive path redaction + history clearing confirmation
      await h.controller.handleWebviewMessage({
        type: "executeRequest",
        payload: {
          requestId: "req-manual-secret",
          config: {
            ...h.controller.getStateSnapshot().requestConfig,
            endpointId: undefined,
            method: "GET",
            path: "/api/tokens/sk_live_secretToken999/verify",
          },
        },
      });

      const historyAfterManual = h.controller.getStateSnapshot().history;
      const latestEntry = historyAfterManual[0];
      assert.equal(latestEntry.url.includes("sk_live_secretToken999"), false);
      assert.equal(latestEntry.url.includes("/api/tokens"), false);
      assert.ok(latestEntry.url.endsWith("/[Manual request]"));

      // Clear history requires confirmation modal
      h.setConfirmResult(false);
      await h.controller.handleWebviewMessage({ type: "clearHistory" });
      assert.ok(h.controller.getStateSnapshot().history.length > 0);

      h.setConfirmResult(true);
      await h.controller.handleWebviewMessage({ type: "clearHistory" });
      assert.equal(h.controller.getStateSnapshot().history.length, 0);
    } finally {
      h.controller.dispose();
      await srv.close();
    }
  });

  it("cancels active requests via cancelRequest and disposes cleanly", async () => {
    const sockets = new Set<net.Socket>();
    const srv = await startServer((req, _res) => {
      sockets.add(req.socket);
      req.socket.on("close", () => sockets.delete(req.socket));
    });

    const h = createTestHarness();
    try {
      await h.controller.handleWebviewMessage({
        type: "updateBaseUrl",
        payload: { baseUrl: srv.baseUrl },
      });

      const reqP = h.controller.handleWebviewMessage({
        type: "executeRequest",
        payload: {
          requestId: "req-cancel-me",
          config: { ...h.controller.getStateSnapshot().requestConfig, path: "/api/hang" },
        },
      });

      await new Promise((r) => setTimeout(r, 20));
      await h.controller.handleWebviewMessage({
        type: "cancelRequest",
        payload: { requestId: "req-cancel-me" },
      });
      await reqP;

      assert.equal(h.controller.getStateSnapshot().lastRequestError?.cancelled, true);
    } finally {
      for (const s of sockets) s.destroy();
      h.controller.dispose();
      await srv.close();
    }
  });
});
