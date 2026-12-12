import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import * as http from "node:http";
import { SecretStore } from "../src/services/auth-resolver";
import {
  HostEnvironmentAdapter,
  ReqlyHostController,
} from "../src/services/host-controller";
import { HistoryStorageBackend } from "../src/services/request-history";
import { sanitizeEndpointTemplatePath } from "../src/services/test-storage";
import { DiscoveredEndpoint } from "../src/types/api";
import { HostToWebviewMessage } from "../src/types/messages";

function createOpenApiEndpoints(workspaceName = "ws-phase3f"): DiscoveredEndpoint[] {
  return [
    {
      id: "ep_get_items",
      workspaceFolder: workspaceName,
      specId: "spec-items",
      method: "GET",
      path: "/api/items/{id}",
      primarySource: "openapi",
      confidence: "confirmed",
      runtimeVerified: false,
      sources: [
        {
          source: "openapi",
          confidence: "confirmed",
          workspaceFolder: workspaceName,
          specId: "spec-items",
          specTitle: "Items API",
          sourceFile: "openapi.yaml",
        },
      ],
      summary: "Get item by ID",
      tags: ["items"],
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
      openapiContract: {
        parameters: [
          {
            name: "id",
            location: "path",
            required: true,
            schema: { type: "string", minLength: 1 },
          },
          {
            name: "verbose",
            location: "query",
            required: false,
            schema: { type: "boolean" },
          },
        ],
        securityAlternatives: [[{ name: "bearerAuth", type: "http", scheme: "bearer" }]],
        securityRequired: true,
        securityExplicitlyPublic: false,
        responses: [
          {
            statusCode: 200,
            contentType: "application/json",
            supportedContentTypes: ["application/json"],
            schema: {
              type: "object",
              required: ["id", "name"],
              properties: {
                id: { type: "string" },
                name: { type: "string" },
              },
            },
          },
        ],
      },
    },
    {
      id: "ep_get_health",
      workspaceFolder: workspaceName,
      specId: "spec-items",
      method: "GET",
      path: "/api/health",
      primarySource: "openapi",
      confidence: "confirmed",
      runtimeVerified: false,
      sources: [
        {
          source: "openapi",
          confidence: "confirmed",
          workspaceFolder: workspaceName,
          specId: "spec-items",
          specTitle: "Items API",
          sourceFile: "openapi.yaml",
        },
      ],
      summary: "Health check",
      tags: ["health"],
      parameters: [],
      openapiContract: {
        parameters: [],
        securityAlternatives: [],
        securityRequired: false,
        securityExplicitlyPublic: true,
        responses: [
          {
            statusCode: 200,
            contentType: "application/json",
            supportedContentTypes: ["application/json"],
            schema: {
              type: "object",
              required: ["ok"],
              properties: {
                ok: { type: "boolean" },
              },
            },
          },
        ],
      },
    },
    {
      id: "ep_post_items",
      workspaceFolder: workspaceName,
      specId: "spec-items",
      method: "POST",
      path: "/api/items",
      primarySource: "openapi",
      confidence: "confirmed",
      runtimeVerified: false,
      sources: [
        {
          source: "openapi",
          confidence: "confirmed",
          workspaceFolder: workspaceName,
          specId: "spec-items",
          specTitle: "Items API",
          sourceFile: "openapi.yaml",
        },
      ],
      summary: "Create item",
      tags: ["items"],
      parameters: [],
      openapiContract: {
        parameters: [],
        securityAlternatives: [],
        securityRequired: false,
        securityExplicitlyPublic: false,
        requestBody: {
          required: true,
          contentType: "application/json",
          supportedContentTypes: ["application/json"],
          schema: {
            type: "object",
            required: ["name"],
            properties: { name: { type: "string", minLength: 2 } },
          },
        },
        responses: [{ statusCode: 201, contentType: "application/json" }],
      },
    },
  ];
}

function createPhase3FHarness(options?: {
  trusted?: boolean;
  confirmResults?: boolean[];
  endpoints?: DiscoveredEndpoint[];
}) {
  let trusted = options?.trusted ?? true;
  const confirmQueue = [...(options?.confirmResults ?? [])];
  const modalPrompts: Array<{ message: string; confirmLabel: string }> = [];
  const files = new Map<string, unknown>();
  const metadata = new Map<string, unknown>();
  const secrets = new Map<string, string>();
  const endpoints = options?.endpoints ?? createOpenApiEndpoints();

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

  const historyStorage: HistoryStorageBackend = {
    async readJsonFile<T>(name: string) {
      return files.get(name) as T | undefined;
    },
    async writeJsonFile(name: string, data: unknown) {
      files.set(name, JSON.parse(JSON.stringify(data)));
    },
  };

  const env: HostEnvironmentAdapter = {
    isWorkspaceTrusted: () => trusted,
    getWorkspaces: () => [
      {
        name: "ws-phase3f",
        rootPath: "C:\\ws-phase3f",
        scheme: "file",
      },
    ],
    getWorkspaceScopeId: () => "file:///ws-phase3f",
    async confirmModal(opts) {
      modalPrompts.push({ message: opts.message, confirmLabel: opts.confirmLabel });
      if (confirmQueue.length > 0) {
        return confirmQueue.shift() ?? true;
      }
      return true;
    },
    async pickOpenApiFile() {
      return undefined;
    },
    async promptForSecret() {
      return undefined;
    },
    getMetadata: <T>(k: string) => metadata.get(k) as T | undefined,
    async setMetadata<T>(k: string, v: T) {
      metadata.set(k, v);
    },
    async discoverFn() {
      return {
        status: "completed",
        scannedFiles: 1,
        endpoints,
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
    logger: { info: () => {}, warn: () => {}, error: () => {} },
  });

  const emitted: HostToWebviewMessage[] = [];
  controller.subscribe((m) => emitted.push(m));

  return {
    controller,
    emitted,
    modalPrompts,
    files,
    secrets,
    setTrusted(v: boolean) {
      trusted = v;
      controller.notifyWorkspaceContextChanged();
    },
    pushConfirmResults(...vals: boolean[]) {
      confirmQueue.push(...vals);
    },
  };
}

function startLocalServer(handler: http.RequestListener): Promise<{
  server: http.Server;
  baseUrl: string;
  requestLog: Array<{ method: string; url: string }>;
}> {
  const requestLog: Array<{ method: string; url: string }> = [];
  const server = http.createServer((req, res) => {
    requestLog.push({ method: req.method ?? "GET", url: req.url ?? "/" });
    handler(req, res);
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        throw new Error("Unexpected server address");
      }
      resolve({
        server,
        baseUrl: `http://127.0.0.1:${addr.port}`,
        requestLog,
      });
    });
  });
}

describe("ReqlyHostController Phase 3F Integration", () => {
  it("opens tests/security views via host callback and updates activeSection", async () => {
    const h = createPhase3FHarness();
    let openedPanelCount = 0;

    await h.controller.handleWebviewMessage(
      { type: "openTestsView" },
      { openDashboardPanel: () => { openedPanelCount += 1; } }
    );
    assert.equal(openedPanelCount, 1);
    assert.equal(h.controller.getStateSnapshot().activeSection, "automated-tests");

    await h.controller.handleWebviewMessage(
      { type: "openSecurityView" },
      { openDashboardPanel: () => { openedPanelCount += 1; } }
    );
    assert.equal(openedPanelCount, 2);
    assert.equal(h.controller.getStateSnapshot().activeSection, "security");
    h.controller.dispose();
  });

  it("generates tests, configures non-secret inputs cleanly, requires target modal, and executes read-only tests", async () => {
    const { server, baseUrl, requestLog } = await startLocalServer((req, res) => {
      res.setHeader("Content-Type", "application/json");
      if (req.url === "/api/health") {
        res.statusCode = 200;
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (req.url === "/api/items/item-7") {
        res.statusCode = 200;
        res.end(JSON.stringify({ id: "item-7", name: "Widget" }));
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: "Not found" }));
    });

    try {
      const h = createPhase3FHarness();
      await h.controller.handleWebviewMessage({ type: "ready" });
      await h.controller.handleWebviewMessage({ type: "scanWorkspace" });
      await h.controller.handleWebviewMessage({
        type: "updateBaseUrl",
        payload: { baseUrl },
      });

      await h.controller.handleWebviewMessage({
        type: "generateTests",
        payload: { scope: "workspace" },
      });

      const genState = h.controller.getStateSnapshot();
      assert.ok((genState.generatedTests?.length ?? 0) >= 3);
      // Dynamic path param id requires config (never fabricated)
      const pathTest = genState.generatedTests?.find(
        (t) => t.endpointId === "ep_get_items"
      );
      assert.ok(pathTest);
      assert.equal(pathTest.requiresConfiguration, true);

      // Provide non-secret path parameter id and regenerate
      await h.controller.handleWebviewMessage({
        type: "configureTestInputs",
        payload: {
          endpointId: "ep_get_items",
          inputs: { id: "item-7" },
          regenerate: true,
        },
      });
      const updatedPathTest = h.controller
        .getStateSnapshot()
        .generatedTests?.find((t) => t.endpointId === "ep_get_items");
      assert.ok(updatedPathTest);
      assert.equal(
        updatedPathTest.missingRequiredInputs.some((m) => m.kind === "path-parameter"),
        false
      );
      assert.equal(
        updatedPathTest.missingRequiredInputs.some((m) => m.kind === "auth-credential"),
        true
      );

      // Declining target authorization modal dispatches 0 sockets
      h.pushConfirmResults(false);
      await h.controller.handleWebviewMessage({
        type: "runTests",
        payload: { scope: "endpoint", endpointId: "ep_get_health" },
      });
      assert.equal(requestLog.length, 0);
      assert.equal(h.controller.getStateSnapshot().activeJob, undefined);

      // Approving target authorization executes read-only tests and persists sanitized history
      h.pushConfirmResults(true);
      await h.controller.handleWebviewMessage({
        type: "runTests",
        payload: { scope: "workspace", allowMutatingMethods: false },
      });

      const afterRun = h.controller.getStateSnapshot();
      assert.ok(afterRun.latestTestRun);
      assert.equal(afterRun.latestTestRun.status, "completed");
      assert.equal(afterRun.activeJob, undefined);
      assert.ok((afterRun.testRunHistory?.length ?? 0) >= 1);
      // Confirm POST was never called over HTTP when mutating is disabled
      assert.equal(
        requestLog.some((r) => r.method === "POST"),
        false
      );

      // Historical selection works and sets isHistorical
      const runId = afterRun.testRunHistory![0].runId;
      await h.controller.handleWebviewMessage({
        type: "selectHistoricalRun",
        payload: { kind: "test", runId },
      });
      assert.equal(h.controller.getStateSnapshot().latestTestRun?.isHistorical, true);
      assert.equal(h.controller.getStateSnapshot().selectedHistoricalTestRunId, runId);

      // Clearing history honors confirmation
      h.pushConfirmResults(true);
      await h.controller.handleWebviewMessage({ type: "clearTestHistory" });
      assert.equal(h.controller.getStateSnapshot().testRunHistory?.length ?? 0, 0);

      h.controller.dispose();
    } finally {
      server.close();
    }
  });

  it("blocks test runs exceeding 200 executable cases cleanly", async () => {
    const manyEndpoints: DiscoveredEndpoint[] = Array.from(
      { length: 205 },
      (_, idx) => ({
        id: `ep_many_${idx}`,
        workspaceFolder: "ws-phase3f",
        specId: "spec-many",
        method: "GET",
        path: `/api/resource/${idx}`,
        primarySource: "openapi",
        confidence: "confirmed",
        runtimeVerified: false,
        sources: [
          {
            source: "openapi",
            confidence: "confirmed",
            workspaceFolder: "ws-phase3f",
            specId: "spec-many",
            sourceFile: "openapi.yaml",
          },
        ],
        tags: [],
        parameters: [],
        openapiContract: {
          parameters: [],
          securityAlternatives: [],
          securityRequired: false,
          securityExplicitlyPublic: true,
          responses: [{ statusCode: 200, contentType: "application/json" }],
        },
      })
    );

    const h = createPhase3FHarness({ endpoints: manyEndpoints });
    await h.controller.handleWebviewMessage({ type: "ready" });
    await h.controller.handleWebviewMessage({ type: "scanWorkspace" });
    await h.controller.handleWebviewMessage({
      type: "generateTests",
      payload: { scope: "workspace" },
    });
    await h.controller.handleWebviewMessage({
      type: "runTests",
      payload: { scope: "workspace" },
    });

    const suiteErr = h.emitted.find(
      (m) => m.type === "error" && m.payload.code === "SUITE_TOO_LARGE"
    );
    assert.ok(suiteErr, "Expected SUITE_TOO_LARGE error when >200 tests selected");
    assert.equal(h.modalPrompts.length, 0);
    h.controller.dispose();
  });

  it("executes security scans with score calculation, origin isolation across ports, stale policy detection, and mutual exclusion", async () => {
    const server1 = await startLocalServer((req, res) => {
      res.setHeader("Content-Type", "application/json");
      if (req.url === "/api/health") {
        res.statusCode = 200;
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.statusCode = 401;
      res.end(JSON.stringify({ error: "Unauthorized" }));
    });
    const server2 = await startLocalServer((_req, res) => {
      res.statusCode = 200;
      res.end("ok");
    });

    try {
      const h = createPhase3FHarness();
      await h.controller.handleWebviewMessage({ type: "ready" });
      await h.controller.handleWebviewMessage({ type: "scanWorkspace" });
      await h.controller.handleWebviewMessage({
        type: "updateBaseUrl",
        payload: { baseUrl: server1.baseUrl },
      });

      // Declining authorization modal dispatches 0 sockets
      h.pushConfirmResults(false);
      await h.controller.handleWebviewMessage({
        type: "runSecurityScan",
        payload: { scope: "workspace" },
      });
      assert.equal(server1.requestLog.length, 0);

      // Approving runs scan and persists score isolated to server1 origin
      h.pushConfirmResults(true);
      await h.controller.handleWebviewMessage({
        type: "runSecurityScan",
        payload: {
          scope: "workspace",
        },
      });

      const afterScan = h.controller.getStateSnapshot();
      assert.ok(afterScan.latestSecurityScan);
      assert.equal(afterScan.latestSecurityScan.targetOrigin, server1.baseUrl);
      assert.equal(afterScan.latestSecurityScan.stale, false);
      assert.equal(
        afterScan.securityScore?.coverage.byCategory.authorization.conclusiveChecks,
        0
      );
      assert.ok(
        afterScan.securityScore?.untestedCategories.includes("authorization")
      );
      assert.ok((afterScan.securityScanHistory?.length ?? 0) === 1);

      // Changing endpoint auth policy flags persisted scan as stale
      await h.controller.handleWebviewMessage({
        type: "setEndpointSecurityPolicy",
        payload: {
          endpointId: "ep_get_health",
          authPolicy: "required",
          sensitive: true,
        },
      });
      const staleState = h.controller.getStateSnapshot();
      assert.equal(staleState.latestSecurityScan?.stale, true);

      // Switching baseUrl to another localhost port clears previous port's scan & history view
      await h.controller.handleWebviewMessage({
        type: "updateBaseUrl",
        payload: { baseUrl: server2.baseUrl },
      });
      const switchedState = h.controller.getStateSnapshot();
      assert.equal(switchedState.latestSecurityScan, undefined);
      assert.equal(switchedState.securityScanHistory?.length ?? 0, 0);

      // Switching back to server1 port restores server1 scan & history
      await h.controller.handleWebviewMessage({
        type: "updateBaseUrl",
        payload: { baseUrl: server1.baseUrl },
      });
      const restoredState = h.controller.getStateSnapshot();
      assert.ok(restoredState.latestSecurityScan);
      assert.equal(restoredState.latestSecurityScan.targetOrigin, server1.baseUrl);

      h.controller.dispose();
    } finally {
      server1.server.close();
      server2.server.close();
    }
  });

  it("blocks concurrent manual execution while background test/security job is active and cancels on trust revocation", async () => {
    const slowServer = await startLocalServer((_req, res) => {
      setTimeout(() => {
        res.statusCode = 200;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ ok: true }));
      }, 250);
    });

    try {
      const h = createPhase3FHarness();
      await h.controller.handleWebviewMessage({ type: "ready" });
      await h.controller.handleWebviewMessage({ type: "scanWorkspace" });
      await h.controller.handleWebviewMessage({
        type: "updateBaseUrl",
        payload: { baseUrl: slowServer.baseUrl },
      });
      await h.controller.handleWebviewMessage({
        type: "generateTests",
        payload: { scope: "workspace" },
      });

      // Start background test run (don't await immediately)
      h.pushConfirmResults(true);
      const runPromise = h.controller.handleWebviewMessage({
        type: "runTests",
        payload: { scope: "workspace" },
      });

      // Wait briefly until activeJob enters running state
      await new Promise((r) => setTimeout(r, 30));
      assert.ok(h.controller.getStateSnapshot().activeJob);

      // Try sending a manual request concurrently -> blocked!
      await h.controller.handleWebviewMessage({
        type: "executeRequest",
        payload: {
          requestId: "manual-concurrent-1",
          config: h.controller.getStateSnapshot().requestConfig,
        },
      });
      const blockedErr = h.emitted.find(
        (m) =>
          m.type === "requestFailed" &&
          m.payload.error.code === "CONCURRENCY_LIMIT" &&
          m.payload.error.message.includes("temporarily blocked")
      );
      assert.ok(blockedErr, "Expected concurrent manual request to be blocked");

      // Revoke workspace trust mid-run -> aborts background job cleanly
      h.setTrusted(false);
      await runPromise;

      const finalState = h.controller.getStateSnapshot();
      assert.equal(finalState.activeJob, undefined);
      assert.equal(finalState.workspaceTrusted, false);
      h.controller.dispose();
    } finally {
      slowServer.server.close();
    }
  });

  it("acquires job lock before async target authorization, prevents overlap/late dispatch on cancel, and blocks reverse overlap during manual confirmation", async () => {
    const server = await startLocalServer((_req, res) => {
      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ ok: true }));
    });

    try {
      let resolveModal: ((v: boolean) => void) | undefined;
      const modalWaiters: Array<() => void> = [];
      const secrets = new Map<string, string>();
      const files = new Map<string, unknown>();
      const metadata = new Map<string, unknown>();
      const endpoints = createOpenApiEndpoints();

      const env: HostEnvironmentAdapter = {
        isWorkspaceTrusted: () => true,
        getWorkspaces: () => [
          { name: "ws-phase3f", rootPath: "C:\\ws-phase3f", scheme: "file" },
        ],
        getWorkspaceScopeId: () => "file:///ws-phase3f",
        async confirmModal() {
          return await new Promise<boolean>((resolve) => {
            resolveModal = resolve;
            const w = modalWaiters.shift();
            if (w) w();
          });
        },
        async pickOpenApiFile() {
          return undefined;
        },
        async promptForSecret() {
          return undefined;
        },
        getMetadata: <T>(k: string) => metadata.get(k) as T | undefined,
        async setMetadata<T>(k: string, v: T) {
          metadata.set(k, v);
        },
        async discoverFn() {
          return {
            status: "completed",
            scannedFiles: 1,
            endpoints,
            diagnostics: [],
            startedAt: new Date().toISOString(),
            completedAt: new Date().toISOString(),
          };
        },
      };

      const controller = new ReqlyHostController({
        env,
        secretStore: {
          async getSecret(k) { return secrets.get(k); },
          async setSecret(k, v) { secrets.set(k, v); },
          async deleteSecret(k) { secrets.delete(k); },
        },
        historyStorage: {
          async readJsonFile<T>(n: string) { return files.get(n) as T | undefined; },
          async writeJsonFile(n: string, d: unknown) { files.set(n, d); },
        },
        logger: { info: () => {}, warn: () => {}, error: () => {} },
      });

      const emitted: HostToWebviewMessage[] = [];
      controller.subscribe((m) => emitted.push(m));
      await controller.handleWebviewMessage({ type: "ready" });
      await controller.handleWebviewMessage({ type: "scanWorkspace" });
      await controller.handleWebviewMessage({
        type: "updateBaseUrl",
        payload: { baseUrl: server.baseUrl },
      });
      await controller.handleWebviewMessage({
        type: "generateTests",
        payload: { scope: "workspace" },
      });

      // 1. Start security scan and wait until confirmModal is awaiting user response
      const modalOpened = new Promise<void>((r) => modalWaiters.push(r));
      const scanPromise = controller.handleWebviewMessage({
        type: "runSecurityScan",
        payload: { scope: "workspace" },
      });
      await modalOpened;
      assert.ok(controller.getStateSnapshot().activeJob);

      // Concurrent test run & manual request must BOTH be blocked while modal is pending
      await controller.handleWebviewMessage({
        type: "runTests",
        payload: { scope: "workspace" },
      });
      assert.ok(
        emitted.some((m) => m.type === "error" && m.payload.code === "CONCURRENT_RUN_BLOCKED")
      );

      await controller.handleWebviewMessage({
        type: "executeRequest",
        payload: {
          requestId: "manual-during-auth-1",
          config: controller.getStateSnapshot().requestConfig,
        },
      });
      assert.ok(
        emitted.some(
          (m) =>
            m.type === "requestFailed" &&
            m.payload.error.requestId === "manual-during-auth-1" &&
            m.payload.error.code === "CONCURRENCY_LIMIT"
        )
      );

      // Cancel during confirmation modal -> approving late still must send 0 requests!
      await controller.handleWebviewMessage({ type: "cancelSecurityScan" });
      resolveModal?.(true);
      await scanPromise;
      assert.equal(server.requestLog.length, 0);
      assert.equal(controller.getStateSnapshot().activeJob, undefined);

      // 2. Reverse direction: manual mutating POST holding confirmation modal blocks background test/security jobs
      const postModalOpened = new Promise<void>((r) => modalWaiters.push(r));
      const postEp = endpoints.find((e) => e.id === "ep_post_items")!;
      await controller.handleWebviewMessage({
        type: "selectEndpoint",
        payload: { endpointId: postEp.id },
      });
      const postPromise = controller.handleWebviewMessage({
        type: "executeRequest",
        payload: {
          requestId: "manual-post-holding-modal",
          config: controller.getStateSnapshot().requestConfig,
        },
      });
      await postModalOpened;

      const beforeCount = emitted.filter(
        (m) => m.type === "error" && m.payload.code === "CONCURRENT_RUN_BLOCKED"
      ).length;
      await controller.handleWebviewMessage({
        type: "runSecurityScan",
        payload: { scope: "workspace" },
      });
      const afterCount = emitted.filter(
        (m) => m.type === "error" && m.payload.code === "CONCURRENT_RUN_BLOCKED"
      ).length;
      assert.equal(afterCount, beforeCount + 1);

      resolveModal?.(false);
      await postPromise;
      assert.equal(server.requestLog.length, 0);
      controller.dispose();
    } finally {
      server.server.close();
    }
  });

  it("blocks custom OpenAPI security scheme headers in configureTestInputs and conservatively redacts literal paths", async () => {
    const customAuthEndpoint: DiscoveredEndpoint = {
      id: "ep_custom_sig",
      workspaceFolder: "ws-phase3f",
      specId: "spec-custom",
      method: "GET",
      path: "/api/tenant/orders",
      primarySource: "openapi",
      confidence: "confirmed",
      runtimeVerified: false,
      sources: [
        {
          source: "openapi",
          confidence: "confirmed",
          workspaceFolder: "ws-phase3f",
          specId: "spec-custom",
          sourceFile: "openapi.yaml",
        },
      ],
      tags: [],
      parameters: [],
      openapiContract: {
        parameters: [
          { name: "X-Custom-Tenant-Sig", location: "header", required: true },
        ],
        securityAlternatives: [
          [{ name: "tenantSigAuth", type: "apiKey", in: "header", headerOrParamName: "X-Custom-Tenant-Sig" }],
        ],
        securityRequired: true,
        securityExplicitlyPublic: false,
        responses: [{ statusCode: 200, contentType: "application/json" }],
      },
    };

    const h = createPhase3FHarness({ endpoints: [customAuthEndpoint] });
    await h.controller.handleWebviewMessage({ type: "ready" });
    await h.controller.handleWebviewMessage({ type: "scanWorkspace" });
    await h.controller.handleWebviewMessage({
      type: "configureTestInputs",
      payload: {
        endpointId: customAuthEndpoint.id,
        inputs: { "X-Custom-Tenant-Sig": "sig-value" },
      },
    });

    const err = h.emitted.find(
      (m) =>
        m.type === "error" &&
        m.payload.code === "INVALID_REQUEST" &&
        m.payload.message.includes("SecretStorage")
    );
    assert.ok(err, "Expected custom OpenAPI security header input to be rejected");

    // Verify conservative structural path sanitization beyond UUIDs alone
    assert.equal(
      sanitizeEndpointTemplatePath("/api/users/alice@example.com/orders/987654?secret=1"),
      "/api/users/{email}/orders/{id}"
    );
    assert.equal(
      sanitizeEndpointTemplatePath("/api/reset/a1b2c3d4e5f6g7h8i9"),
      "/api/reset/{token}"
    );
    assert.equal(
      sanitizeEndpointTemplatePath("/api/items/{id}/[slug]/[...rest]"),
      "/api/items/{id}/[slug]/[...rest]"
    );

    h.controller.dispose();
  });

  it("synchronizes test authentication readiness on SecretStorage save/replace/remove, origin switch, and combined auth", async () => {
    const profileEndpoint: DiscoveredEndpoint = {
      id: "ep_profile_auth",
      workspaceFolder: "ws-phase3f",
      specId: "spec-auth",
      method: "GET",
      path: "/api/profile",
      primarySource: "openapi",
      confidence: "confirmed",
      runtimeVerified: false,
      sources: [
        {
          source: "openapi",
          confidence: "confirmed",
          workspaceFolder: "ws-phase3f",
          specId: "spec-auth",
          sourceFile: "openapi.json",
        },
      ],
      tags: [],
      parameters: [],
      openapiContract: {
        parameters: [],
        securityAlternatives: [[{ name: "bearerAuth", type: "http", scheme: "bearer" }]],
        securityRequired: true,
        securityExplicitlyPublic: false,
        responses: [{ statusCode: 200, contentType: "application/json" }],
      },
    };
    const combinedAuthEndpoint: DiscoveredEndpoint = {
      id: "ep_combined_auth",
      workspaceFolder: "ws-phase3f",
      specId: "spec-auth",
      method: "GET",
      path: "/api/combined",
      primarySource: "openapi",
      confidence: "confirmed",
      runtimeVerified: false,
      sources: [
        {
          source: "openapi",
          confidence: "confirmed",
          workspaceFolder: "ws-phase3f",
          specId: "spec-auth",
          sourceFile: "openapi.json",
        },
      ],
      tags: [],
      parameters: [],
      openapiContract: {
        parameters: [],
        securityAlternatives: [
          [
            { name: "bearerAuth", type: "http", scheme: "bearer" },
            { name: "apiKeyAuth", type: "apiKey", in: "header", headerOrParamName: "X-API-Key" },
          ],
        ],
        securityRequired: true,
        securityExplicitlyPublic: false,
        responses: [{ statusCode: 200, contentType: "application/json" }],
      },
    };

    let promptSecret = "dummy-token-v1";
    const secrets = new Map<string, string>();
    const files = new Map<string, unknown>();
    const metadata = new Map<string, unknown>();
    const endpoints = [profileEndpoint, combinedAuthEndpoint];
    const env: HostEnvironmentAdapter = {
      isWorkspaceTrusted: () => true,
      getWorkspaces: () => [
        { name: "ws-phase3f", rootPath: "C:\\ws-phase3f", scheme: "file" },
      ],
      getWorkspaceScopeId: () => "file:///ws-phase3f",
      async confirmModal() { return true; },
      async pickOpenApiFile() { return undefined; },
      async promptForSecret() { return promptSecret; },
      getMetadata: <T>(k: string) => metadata.get(k) as T | undefined,
      async setMetadata<T>(k: string, v: T) { metadata.set(k, v); },
      async discoverFn() {
        return {
          status: "completed",
          scannedFiles: 1,
          endpoints,
          diagnostics: [],
          startedAt: new Date().toISOString(),
          completedAt: new Date().toISOString(),
        };
      },
    };

    const controller = new ReqlyHostController({
      env,
      secretStore: {
        async getSecret(k) { return secrets.get(k); },
        async setSecret(k, v) { secrets.set(k, v); },
        async deleteSecret(k) { secrets.delete(k); },
      },
      historyStorage: {
        async readJsonFile<T>(n: string) { return files.get(n) as T | undefined; },
        async writeJsonFile(n: string, d: unknown) { files.set(n, d); },
      },
      logger: { info: () => {}, warn: () => {}, error: () => {} },
    });

    const emitted: HostToWebviewMessage[] = [];
    controller.subscribe((m) => emitted.push(m));
    await controller.handleWebviewMessage({ type: "ready" });
    await controller.handleWebviewMessage({ type: "scanWorkspace" });
    await controller.handleWebviewMessage({
      type: "generateTests",
      payload: { scope: "workspace" },
    });

    const getBaseline = (epId: string) =>
      controller
        .getStateSnapshot()
        .generatedTests?.find((t) => t.endpointId === epId && t.category === "valid-baseline");
    const getMissingAuth = (epId: string) =>
      controller
        .getStateSnapshot()
        .generatedTests?.find((t) => t.endpointId === epId && t.category === "missing-auth");

    // 1. Before credential saved -> missing auth readiness
    assert.equal(getBaseline("ep_profile_auth")?.authReadiness, "missing");
    assert.equal(getBaseline("ep_profile_auth")?.requiresConfiguration, true);
    assert.equal(getBaseline("ep_profile_auth")?.readyForExecution, false);
    assert.equal(getBaseline("ep_combined_auth")?.authReadiness, "unsupported");
    assert.equal(getMissingAuth("ep_profile_auth")?.authReadiness, "not-required");

    // 2. Save Bearer secret via SecretStorage -> immediately flips profile test to ready (without regenerating)
    await controller.handleWebviewMessage({
      type: "saveAuthSecret",
      payload: { scopeKey: "bearer-default", authType: "bearer" },
    });
    assert.equal(getBaseline("ep_profile_auth")?.authReadiness, "configured");
    assert.equal(getBaseline("ep_profile_auth")?.requiresConfiguration, false);
    assert.equal(getBaseline("ep_profile_auth")?.readyForExecution, true);
    assert.equal(getBaseline("ep_profile_auth")?.missingRequiredInputs.length, 0);
    // Combined auth stays unsupported even with a single Bearer secret stored
    assert.equal(getBaseline("ep_combined_auth")?.authReadiness, "unsupported");
    assert.equal(getBaseline("ep_combined_auth")?.requiresConfiguration, true);
    // Intentional missing-auth negative test remains unchanged
    assert.equal(getMissingAuth("ep_profile_auth")?.authReadiness, "not-required");
    assert.equal(getMissingAuth("ep_profile_auth")?.readyForExecution, true);

    // Raw secret value must NEVER appear in emitted messages or snapshot
    assert.equal(JSON.stringify(emitted).includes("dummy-token-v1"), false);
    assert.equal(JSON.stringify(controller.getStateSnapshot()).includes("dummy-token-v1"), false);

    // 3. Replace credential -> stays configured and never leaks replacement value
    promptSecret = "dummy-token-v2";
    await controller.handleWebviewMessage({
      type: "saveAuthSecret",
      payload: { scopeKey: "bearer-default", authType: "bearer" },
    });
    assert.equal(getBaseline("ep_profile_auth")?.authReadiness, "configured");
    assert.equal(JSON.stringify(emitted).includes("dummy-token-v2"), false);

    // 4. Switch baseUrl to another port -> origin isolation resets readiness back to missing
    await controller.handleWebviewMessage({
      type: "updateBaseUrl",
      payload: { baseUrl: "http://localhost:4005" },
    });
    assert.equal(getBaseline("ep_profile_auth")?.authReadiness, "missing");
    assert.equal(getBaseline("ep_profile_auth")?.requiresConfiguration, true);

    // 5. Switch back to port 3000 -> configured readiness restores cleanly, then clear removes it
    await controller.handleWebviewMessage({
      type: "updateBaseUrl",
      payload: { baseUrl: "http://localhost:3000" },
    });
    assert.equal(getBaseline("ep_profile_auth")?.authReadiness, "configured");

    await controller.handleWebviewMessage({
      type: "clearAuthSecret",
      payload: { scopeKey: "bearer-default" },
    });
    assert.equal(getBaseline("ep_profile_auth")?.authReadiness, "missing");
    assert.equal(getBaseline("ep_profile_auth")?.requiresConfiguration, true);
    assert.equal(getBaseline("ep_profile_auth")?.readyForExecution, false);

    controller.dispose();
  });
});
