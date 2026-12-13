import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import * as http from "node:http";
import { SecretStore } from "../src/services/auth-resolver";
import { MAX_PREPARED_SNAPSHOTS } from "../src/services/ai-analyzer";
import { SecretStorageService } from "../src/services/secret-storage";
import {
  HostEnvironmentAdapter,
  ReqlyHostController,
} from "../src/services/host-controller";
import { HistoryStorageBackend } from "../src/services/request-history";
import {
  AiModelMetadata,
  AiProvider,
  AiProviderError,
  AiProviderRequest,
  AiProviderResponse,
} from "../src/types/ai";
import { DiscoveredEndpoint } from "../src/types/api";
import {
  HostToWebviewMessage,
  validateWebviewToHostMessage,
} from "../src/types/messages";

function createTestEndpoints(workspaceName = "ws-phase4e"): DiscoveredEndpoint[] {
  return [
    {
      id: "ep_get_fail",
      workspaceFolder: workspaceName,
      specId: "spec-1",
      method: "GET",
      path: "/api/schema-mismatch",
      primarySource: "openapi",
      confidence: "confirmed",
      runtimeVerified: false,
      sources: [
        {
          source: "openapi",
          confidence: "confirmed",
          workspaceFolder: workspaceName,
          specId: "spec-1",
          sourceFile: "openapi.json",
        },
      ],
      summary: "Returns schema mismatch",
      tags: ["products"],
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
              required: ["price"],
              properties: { price: { type: "number" } },
            },
          },
        ],
      },
    },
    {
      id: "ep_get_ok",
      workspaceFolder: workspaceName,
      specId: "spec-1",
      method: "GET",
      path: "/api/ok",
      primarySource: "openapi",
      confidence: "confirmed",
      runtimeVerified: false,
      sources: [
        {
          source: "openapi",
          confidence: "confirmed",
          workspaceFolder: workspaceName,
          specId: "spec-1",
          sourceFile: "openapi.json",
        },
      ],
      summary: "Returns ok",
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
              properties: { ok: { type: "boolean" } },
            },
          },
        ],
      },
    },
    {
      id: "ep_debug_error",
      workspaceFolder: workspaceName,
      specId: "spec-1",
      method: "GET",
      path: "/api/debug-error",
      primarySource: "openapi",
      confidence: "confirmed",
      runtimeVerified: false,
      sources: [
        {
          source: "openapi",
          confidence: "confirmed",
          workspaceFolder: workspaceName,
          specId: "spec-1",
          sourceFile: "openapi.json",
        },
      ],
      summary: "Simulates stack trace disclosure",
      tags: ["debug"],
      parameters: [],
      openapiContract: {
        parameters: [],
        securityAlternatives: [],
        securityRequired: false,
        securityExplicitlyPublic: true,
        responses: [{ statusCode: 200, contentType: "application/json" }],
      },
    },
  ];
}

class MockControllerAiProvider implements AiProvider {
  public readonly providerId = "gemini" as const;
  public listCalls = 0;
  public verifyCalls: string[] = [];
  public generateCalls: AiProviderRequest[] = [];

  public listHandler?: () => Promise<
    { ok: true; models: AiModelMetadata[] } | { ok: false; error: AiProviderError }
  >;
  public verifyHandler?: (model: string) => Promise<{
    provider: "gemini";
    model: string;
    status: "verified" | "invalid" | "unverified";
    modelMetadata?: AiModelMetadata;
    error?: AiProviderError;
  }>;
  public generateHandler?: (
    req: AiProviderRequest,
    idx: number
  ) => Promise<
    { ok: true; response: AiProviderResponse } | { ok: false; error: AiProviderError }
  >;

  constructor(private readonly onVerifyMark?: (model: string, status: "verified" | "invalid" | "unverified") => void) {}

  async listModels() {
    this.listCalls += 1;
    if (this.listHandler) return this.listHandler();
    return {
      ok: true as const,
      models: [
        {
          id: "gemini-2.5-flash",
          displayName: "Gemini 2.5 Flash",
          supportedGenerationMethods: ["generateContent"],
          supportsGenerateContent: true,
          metadataVerifiedOnly: true as const,
        },
        {
          id: "gemini-2.5-pro",
          displayName: "Gemini 2.5 Pro",
          supportedGenerationMethods: ["generateContent"],
          supportsGenerateContent: true,
          metadataVerifiedOnly: true as const,
        },
      ],
    };
  }

  async verifyModel(model: string) {
    this.verifyCalls.push(model);
    if (this.verifyHandler) return this.verifyHandler(model);
    this.onVerifyMark?.(model, "verified");
    return {
      provider: "gemini" as const,
      model,
      status: "verified" as const,
      verifiedAt: new Date().toISOString(),
      modelMetadata: {
        id: model,
        displayName: model,
        supportedGenerationMethods: ["generateContent"],
        supportsGenerateContent: true,
        metadataVerifiedOnly: true as const,
      },
    };
  }

  async generateContent(req: AiProviderRequest) {
    const idx = this.generateCalls.length;
    this.generateCalls.push(req);
    if (this.generateHandler) return this.generateHandler(req, idx);
    return {
      ok: true as const,
      response: {
        provider: "gemini" as const,
        model: req.model,
        finishReason: "STOP",
        latencyMs: 35,
        usageMetadata: { promptTokenCount: 250, candidatesTokenCount: 90, totalTokenCount: 340 },
        text: JSON.stringify({
          summary: "Advisory explanation referencing host evidence.",
          citedEvidenceIds: ["ev_status"],
          possibleCauses: ["Hypothesis: backend response or configuration mismatch."],
          category: "Validation",
          confidence: "MEDIUM",
          recommendedFixes: ["Align server behavior with API specification."],
          verificationSteps: ["Re-run the check locally to confirm resolution."],
          limitations: ["Server source code and internal logs were not inspected."],
        }),
      },
    };
  }
}

function createPhase4EHarness(options?: {
  trusted?: boolean;
  workspaceName?: string;
  workspaceScope?: string;
  endpoints?: DiscoveredEndpoint[];
  nowFn?: () => number;
  sleepFn?: (ms: number, sig?: AbortSignal) => Promise<void>;
}) {
  let trusted = options?.trusted ?? true;
  let workspaceName = options?.workspaceName ?? "ws-phase4e";
  let workspaceScope = options?.workspaceScope ?? `file:///${workspaceName}`;
  let nowClock = options?.nowFn ? options.nowFn() : Date.UTC(2026, 11, 13, 10, 0, 0);

  const promptQueue: Array<string | undefined | (() => Promise<string | undefined>)> = [];
  const confirmQueue: Array<boolean | (() => Promise<boolean>)> = [];
  const modalPrompts: Array<{ message: string; detail?: string; confirmLabel: string }> = [];
  const files = new Map<string, unknown>();
  const metadata = new Map<string, unknown>();
  const rawSecrets = new Map<string, string>();
  const logs: string[] = [];
  const endpoints = options?.endpoints ?? createTestEndpoints(workspaceName);

  const secretStorageService = new SecretStorageService({
    get: async (k: string) => rawSecrets.get(k),
    store: async (k: string, v: string) => {
      rawSecrets.set(k, v);
    },
    delete: async (k: string) => {
      rawSecrets.delete(k);
    },
    onDidChange: () => ({ dispose() {} }),
  } as never);

  const secretStore: SecretStore = secretStorageService;

  const historyStorage: HistoryStorageBackend = {
    async readJsonFile<T>(name: string) {
      return files.get(name) as T | undefined;
    },
    async writeJsonFile(name: string, data: unknown) {
      files.set(name, JSON.parse(JSON.stringify(data)));
    },
  };

  let controller!: ReqlyHostController;
  const mockAiProvider = new MockControllerAiProvider((model, status) => {
    const internalSvc = (controller as unknown as {
      aiCredentialService: {
        markModelVerification: (p: "gemini", s: "verified" | "invalid" | "unverified") => void;
      };
    }).aiCredentialService;
    if (model) {
      internalSvc.markModelVerification("gemini", status);
    }
  });

  const env: HostEnvironmentAdapter = {
    isWorkspaceTrusted: () => trusted,
    getWorkspaces: () => [
      {
        name: workspaceName,
        rootPath: `C:\\${workspaceName}`,
        scheme: "file",
      },
    ],
    getWorkspaceScopeId: () => workspaceScope,
    async confirmModal(opts) {
      modalPrompts.push(opts);
      const next = confirmQueue.shift();
      if (typeof next === "function") return next();
      return next ?? true;
    },
    async pickOpenApiFile() {
      return undefined;
    },
    async promptForSecret() {
      const next = promptQueue.shift();
      if (typeof next === "function") return next();
      return next;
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
        startedAt: new Date(nowClock).toISOString(),
        completedAt: new Date(nowClock).toISOString(),
      };
    },
  };

  controller = new ReqlyHostController({
    env,
    secretStore,
    historyStorage,
    logger: {
      info: (m) => logs.push(`[INFO] ${m}`),
      warn: (m) => logs.push(`[WARN] ${m}`),
      error: (m) => logs.push(`[ERROR] ${m}`),
    },
    aiDeps: {
      provider: mockAiProvider,
      requireVerifiedModel: true,
      retryBaseMs: 5,
      retryMaxMs: 10,
      nowFn: () => (options?.nowFn ? options.nowFn() : nowClock),
      sleepFn: options?.sleepFn ?? (async () => {}),
    },
  });

  const emitted: HostToWebviewMessage[] = [];
  let dashboardOpens = 0;
  controller.subscribe((m) => emitted.push(m));

  const send = (msg: unknown) =>
    controller.handleWebviewMessage(msg, {
      openDashboardPanel: () => {
        dashboardOpens += 1;
      },
    });

  return {
    controller,
    mockAiProvider,
    emitted,
    modalPrompts,
    promptQueue,
    confirmQueue,
    files,
    metadata,
    rawSecrets,
    logs,
    send,
    getDashboardOpens: () => dashboardOpens,
    setTrusted: async (v: boolean) => {
      trusted = v;
      await controller.notifyWorkspaceContextChanged();
    },
    setTrustedRaw: (v: boolean) => {
      trusted = v;
    },
    switchWorkspace: async (nextName: string) => {
      workspaceName = nextName;
      workspaceScope = `file:///${nextName}`;
      await controller.notifyWorkspaceContextChanged();
    },
    advanceNow: (ms: number) => {
      nowClock += ms;
    },
  };
}

function startLocalMockApi(): Promise<{ server: http.Server; baseUrl: string }> {
  const server = http.createServer((req, res) => {
    const url = (req.url ?? "/").split("?")[0];
    if (url === "/api/ok") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    if (url === "/api/schema-mismatch") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ price: "not-a-number-raw-body-sentinel" }));
      return;
    }
    if (url === "/api/debug-error") {
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          error: "SimulatedError\n  at handleDebug (C:\\dev\\secret\\server.ts:42:11)",
        })
      );
      return;
    }
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "not found" }));
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (addr && typeof addr === "object") {
        resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
      }
    });
  });
}

async function configureKeyAndVerify(h: ReturnType<typeof createPhase4EHarness>, key = "AIzaDummyKey_PHASE4E_123456") {
  h.promptQueue.push(key);
  await h.send({ type: "configureAiApiKey", payload: { mode: "configure" } });
  await h.send({ type: "verifyAiModel", payload: { model: "gemini-2.5-flash" } });
}

describe("Phase 4E Host Protocol Validation", () => {
  it("Rejects raw credentials, approval bindings, seals, prompt strings, and unknown fields in AI messages", () => {
    const invalidMessages = [
      { type: "configureAiApiKey", payload: { value: "AIzaRawSecret" } },
      { type: "configureAiApiKey", payload: { apiKey: "AIzaRawSecret" } },
      { type: "selectAiModel", payload: { model: "../evil" } },
      { type: "verifyAiModel", payload: { model: "models/bad?key=1", extra: true } },
      { type: "prepareAiAnalysis", payload: { targetKind: "failed-test", targetId: "t1", prompt: "raw prompt" } },
      { type: "prepareAiAnalysis", payload: { targetKind: "unknown", targetId: "t1" } },
      { type: "confirmAiAnalysis", payload: { preparedId: "p1", approval: { forged: true } } },
      { type: "confirmAiAnalysis", payload: { preparedId: "p1", seal: "abc" } },
      { type: "confirmAiAnalysis", payload: { preparedId: "p1", credentialRevision: "rev_1" } },
      { type: "declineAiAnalysis", payload: { preparedId: "p1", extra: 1 } },
      { type: "openAiAnalysisView", payload: { unexpected: true } },
    ];
    for (const msg of invalidMessages) {
      assert.equal(validateWebviewToHostMessage(msg).valid, false);
    }

    assert.equal(
      validateWebviewToHostMessage({ type: "confirmAiAnalysis", payload: { preparedId: "prep_123", forceRefresh: true } }).valid,
      true
    );
  });
});

describe("Phase 4E AI Configuration & Model Lifecycle", () => {
  it("Saving key causes zero network calls, cancelled input preserves key, replacement invalidates verification, and stale verification discards", async () => {
    const h = createPhase4EHarness();
    h.promptQueue.push("AIzaDummyKey_ORIGINAL_123456");
    await h.send({ type: "configureAiApiKey", payload: { mode: "configure" } });

    assert.equal(h.mockAiProvider.listCalls, 0);
    assert.equal(h.mockAiProvider.verifyCalls.length, 0);
    assert.equal(h.mockAiProvider.generateCalls.length, 0);

    let state = h.controller.getStateSnapshot();
    assert.equal(state.aiState?.providerConfig.hasApiKey, true);
    assert.equal(state.aiState?.providerConfig.modelStatus, "unverified");

    // Cancelled key prompt preserves existing key
    h.promptQueue.push(undefined);
    await h.send({ type: "configureAiApiKey", payload: { mode: "replace" } });
    assert.equal(
      h.rawSecrets.get("reqly.ai.gemini.apiKey"),
      "AIzaDummyKey_ORIGINAL_123456"
    );

    // Explicit discovery & verification contact mock provider
    await h.send({ type: "discoverAiModels" });
    assert.equal(h.mockAiProvider.listCalls, 1);
    assert.equal(h.controller.getStateSnapshot().aiState?.providerConfig.availableModels.length, 2);

    await h.send({ type: "verifyAiModel", payload: { model: "gemini-2.5-flash" } });
    assert.equal(h.controller.getStateSnapshot().aiState?.providerConfig.modelStatus, "verified");

    // Replacing key invalidates verification without making network requests
    h.promptQueue.push("AIzaDummyKey_REPLACED_999999");
    await h.send({ type: "configureAiApiKey", payload: { mode: "replace" } });
    state = h.controller.getStateSnapshot();
    assert.equal(state.aiState?.providerConfig.modelStatus, "unverified");
    assert.equal(h.mockAiProvider.verifyCalls.length, 1);

    // Unverified models cannot initiate production analysis
    const api = await startLocalMockApi();
    try {
      await h.send({ type: "updateBaseUrl", payload: { baseUrl: api.baseUrl } });
      await h.send({ type: "scanWorkspace" });
      await h.send({ type: "generateTests", payload: { scope: "workspace" } });
      await h.send({ type: "runTests", payload: { scope: "workspace" } });
      const run = h.controller.getStateSnapshot().latestTestRun!;
      const failCase = run.results.find((r) => r.status === "failed")!;

      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "failed-test", targetId: failCase.testCaseId, runId: run.runId },
      });
      const prepId = h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;
      await h.send({ type: "confirmAiAnalysis", payload: { preparedId: prepId } });

      assert.equal(h.mockAiProvider.generateCalls.length, 0);
      assert.equal(h.controller.getStateSnapshot().aiState?.lastError?.code, "AI_MODEL_UNSUPPORTED");

      // Stale model verification discarded when model changes mid-flight
      let releaseVerify!: () => void;
      h.mockAiProvider.verifyHandler = (model) =>
        new Promise((resolve) => {
          releaseVerify = () =>
            resolve({
              provider: "gemini",
              model,
              status: "verified",
              modelMetadata: {
                id: model,
                displayName: model,
                supportedGenerationMethods: ["generateContent"],
                supportsGenerateContent: true,
                metadataVerifiedOnly: true,
              },
            });
        });

      const verifyPromise = h.send({ type: "verifyAiModel", payload: { model: "gemini-2.5-flash" } });
      await new Promise((r) => setTimeout(r, 15));
      await h.send({ type: "selectAiModel", payload: { model: "gemini-2.5-pro" } });
      releaseVerify();
      await verifyPromise;

      const afterStale = h.controller.getStateSnapshot().aiState?.providerConfig;
      assert.equal(afterStale?.selectedModel, "gemini-2.5-pro");
      assert.equal(afterStale?.modelStatus, "unverified");
    } finally {
      api.server.close();
      h.controller.dispose();
    }
  });
});

describe("Phase 4E Target Resolution, Consent, Execution & Privacy Projections", () => {
  it("Resolves failed-test, security-finding, and manual-response targets strictly and rejects invalid/stale/cross-workspace targets", async () => {
    const api = await startLocalMockApi();
    const h = createPhase4EHarness();
    try {
      await configureKeyAndVerify(h);
      await h.send({ type: "updateBaseUrl", payload: { baseUrl: api.baseUrl } });
      await h.send({ type: "scanWorkspace" });
      await h.send({ type: "generateTests", payload: { scope: "workspace" } });
      await h.send({ type: "runTests", payload: { scope: "workspace" } });

      const state1 = h.controller.getStateSnapshot();
      const run1 = state1.latestTestRun!;
      const failed1 = run1.results.find((r) => r.endpointId === "ep_get_fail")!;
      const passed1 = run1.results.find((r) => r.endpointId === "ep_get_ok")!;

      // Passed test rejected
      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "failed-test", targetId: passed1.testCaseId, runId: run1.runId },
      });
      assert.equal(h.controller.getStateSnapshot().aiState?.lastError?.code, "AI_INVALID_CONTEXT");

      // Unknown target / wrong run ID rejected
      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "failed-test", targetId: failed1.testCaseId, runId: "run_nonexistent" },
      });
      assert.equal(h.controller.getStateSnapshot().aiState?.lastError?.code, "AI_STALE_TARGET");

      // Valid failed-test prepared -> preview created, 0 provider calls
      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "failed-test", targetId: failed1.testCaseId, runId: run1.runId },
      });
      assert.equal(h.mockAiProvider.generateCalls.length, 0);
      let snap = h.controller.getStateSnapshot();
      const prepTestId = snap.aiState!.preparedPreview!.preparedId;
      assert.equal(snap.activeSection, "ai-analysis");
      assert.equal(snap.aiState!.preparedPreview!.target.localPathTemplate, "/api/schema-mismatch");
      assert.equal(
        snap.aiState!.preparedPreview!.contextPreviewJson.includes("not-a-number-raw-body-sentinel"),
        false
      );

      // Confirm via native modal -> executes mocked Gemini call & separates deterministic vs AI
      h.confirmQueue.push(true);
      await h.send({ type: "confirmAiAnalysis", payload: { preparedId: prepTestId } });
      assert.equal(h.mockAiProvider.generateCalls.length, 1);
      snap = h.controller.getStateSnapshot();
      assert.equal(snap.aiState?.latestResult?.targetKind, "failed-test");
      assert.equal(snap.aiState?.latestResult?.analysis.observedEvidence[0].evidenceId, "ev_status");
      assert.equal(snap.latestTestRun?.counts.failed, 2);

      // Manual HTTP error response creates immutable metadata snapshot without raw body
      await h.send({
        type: "executeRequest",
        payload: {
          requestId: "req_manual_500",
          config: {
            ...snap.requestConfig,
            method: "GET",
            path: "/api/debug-error",
          },
        },
      });
      snap = h.controller.getStateSnapshot();
      const manualCand = snap.latestManualAnalysisCandidate!;
      assert.ok(manualCand);
      assert.equal(manualCand.status, 500);

      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "manual-response", targetId: manualCand.snapshotId },
      });
      const prepManual = h.controller.getStateSnapshot().aiState!.preparedPreview!;
      assert.equal(prepManual.contextPreviewJson.includes("SimulatedError"), false);
      h.confirmQueue.push(true);
      await h.send({ type: "confirmAiAnalysis", payload: { preparedId: prepManual.preparedId } });
      assert.equal(h.controller.getStateSnapshot().aiState?.latestResult?.targetKind, "manual-response");

      // Security finding keeps informational status intact
      await h.send({
        type: "runSecurityScan",
        payload: {
          scope: "endpoint",
          endpointId: "ep_debug_error",
          categories: ["error-disclosure"],
        },
      });
      snap = h.controller.getStateSnapshot();
      const scan = snap.latestSecurityScan!;
      const infoFinding = scan.findings[0];
      assert.ok(infoFinding);
      const scoreBefore = snap.securityScore?.score;

      await h.send({
        type: "prepareAiAnalysis",
        payload: {
          targetKind: "security-finding",
          targetId: infoFinding.findingId,
          scanId: scan.scanId,
        },
      });
      const prepSec = h.controller.getStateSnapshot().aiState!.preparedPreview!;
      h.mockAiProvider.generateHandler = async (req) => ({
        ok: true,
        response: {
          provider: "gemini",
          model: req.model,
          finishReason: "STOP",
          latencyMs: 22,
          text: JSON.stringify({
            summary: "Informational stack trace indicator in local dev server.",
            citedEvidenceIds: ["ev_sec_primary"],
            possibleCauses: ["Development mode error handler includes stack traces."],
            category: "Server Error",
            confidence: "LOW",
            recommendedFixes: ["Disable detailed error traces in production."],
            verificationSteps: ["Check NODE_ENV error serialization middleware."],
            limitations: ["Informational observation only."],
          }),
        },
      });
      h.confirmQueue.push(true);
      await h.send({ type: "confirmAiAnalysis", payload: { preparedId: prepSec.preparedId } });
      assert.equal(h.controller.getStateSnapshot().securityScore?.score, scoreBefore);

      // Verify zero raw credentials, revisions, or seals in emitted messages, logs, or state
      const dumped = JSON.stringify({ emitted: h.emitted, logs: h.logs, state: h.controller.getStateSnapshot() });
      assert.equal(dumped.includes("AIzaDummyKey_PHASE4E_123456"), false);
      assert.equal(dumped.includes("credentialRevision"), false);
      assert.equal(dumped.includes("credrev_"), false);
      assert.equal(dumped.includes("\"seal\""), false);
      const dumpedAi = JSON.stringify({
        logs: h.logs,
        aiCalls: h.mockAiProvider.generateCalls,
        aiState: h.controller.getStateSnapshot().aiState,
        manualCandidate: h.controller.getStateSnapshot().latestManualAnalysisCandidate,
      });
      assert.equal(dumpedAi.includes("SimulatedError"), false);
      assert.equal(dumpedAi.includes("not-a-number-raw-body-sentinel"), false);
    } finally {
      api.server.close();
      h.controller.dispose();
    }
  });

  it("Enforces consent decline, mid-dialog invalidation, expiry, 10-snapshot cap, retry policy, cache hit vs force refresh, trust revocation, and disposal", async () => {
    const api = await startLocalMockApi();
    let nowMs = Date.UTC(2026, 11, 13, 12, 0, 0);
    const h = createPhase4EHarness({ nowFn: () => nowMs });
    try {
      await configureKeyAndVerify(h);
      await h.send({ type: "updateBaseUrl", payload: { baseUrl: api.baseUrl } });
      await h.send({ type: "scanWorkspace" });
      await h.send({ type: "generateTests", payload: { scope: "workspace" } });
      await h.send({ type: "runTests", payload: { scope: "workspace" } });

      const run = h.controller.getStateSnapshot().latestTestRun!;
      const failed = run.results.find((r) => r.endpointId === "ep_get_fail")!;

      // 1. Native confirm declined -> zero external calls & cleans prepared preview
      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "failed-test", targetId: failed.testCaseId, runId: run.runId },
      });
      const pDecline = h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;
      h.confirmQueue.push(false);
      await h.send({ type: "confirmAiAnalysis", payload: { preparedId: pDecline } });
      assert.equal(h.mockAiProvider.generateCalls.length, 0);
      assert.equal(h.controller.getStateSnapshot().aiState?.preparedPreview, undefined);

      // 2. Model change while confirmation dialog open rejects approval & makes 0 calls
      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "failed-test", targetId: failed.testCaseId, runId: run.runId },
      });
      const pMidDialog = h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;
      h.confirmQueue.push(async () => {
        await h.send({ type: "selectAiModel", payload: { model: "gemini-2.5-pro" } });
        return true;
      });
      await h.send({ type: "confirmAiAnalysis", payload: { preparedId: pMidDialog } });
      assert.equal(h.mockAiProvider.generateCalls.length, 0);

      // Re-verify selected model for subsequent checks
      await h.send({ type: "verifyAiModel", payload: { model: "gemini-2.5-pro" } });

      // 3. Max 10 prepared snapshots bound + expiry cleanup
      const analyzerInternals = (h.controller as unknown as {
        aiAnalyzer: { getPreparedSnapshotCount: () => number };
      }).aiAnalyzer;
      for (let i = 0; i < 12; i++) {
        await h.send({
          type: "prepareAiAnalysis",
          payload: { targetKind: "failed-test", targetId: failed.testCaseId, runId: run.runId },
        });
      }
      assert.ok(analyzerInternals.getPreparedSnapshotCount() <= MAX_PREPARED_SNAPSHOTS);

      const pExpire = h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;
      nowMs += 16 * 60 * 1000;
      await h.send({ type: "confirmAiAnalysis", payload: { preparedId: pExpire } });
      assert.equal(h.controller.getStateSnapshot().aiState?.lastError?.code, "AI_STALE_TARGET");

      // 4. HTTP 429 & redirect/TLS error never retried
      for (const nonRetryErr of [
        { code: "AI_RATE_LIMITED" as const, provider: "gemini" as const, httpStatus: 429, retryable: true, message: "Rate limit" },
        { code: "AI_PROVIDER_UNAVAILABLE" as const, provider: "gemini" as const, httpStatus: 302, retryable: true, message: "Redirect" },
        { code: "AI_NETWORK_ERROR" as const, provider: "gemini" as const, retryable: true, message: "TLS certificate verification failed" },
      ]) {
        const before: number = h.mockAiProvider.generateCalls.length;
        h.mockAiProvider.generateHandler = async () => ({ ok: false, error: nonRetryErr });
        await h.send({
          type: "prepareAiAnalysis",
          payload: { targetKind: "failed-test", targetId: failed.testCaseId, runId: run.runId },
        });
        const pId = h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;
        h.confirmQueue.push(true);
        await h.send({ type: "confirmAiAnalysis", payload: { preparedId: pId } });
        assert.equal(h.mockAiProvider.generateCalls.length - before, 1);
      }

      // 5. Cache hit avoids duplicate provider call; forceRefresh bypasses cache with fresh approval
      const callsBeforeSuccess: number = h.mockAiProvider.generateCalls.length;
      h.mockAiProvider.generateHandler = async (req) => ({
        ok: true,
        response: {
          provider: "gemini",
          model: req.model,
          finishReason: "STOP",
          latencyMs: 25,
          text: JSON.stringify({
            summary: "Cached vs fresh test summary.",
            citedEvidenceIds: ["ev_status"],
            possibleCauses: ["Schema mismatch."],
            category: "Validation",
            confidence: "MEDIUM",
            recommendedFixes: ["Fix type."],
            verificationSteps: ["Re-run."],
            limitations: ["No code access."],
          }),
        },
      });
      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "failed-test", targetId: failed.testCaseId, runId: run.runId },
      });
      let pid = h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;
      h.confirmQueue.push(true);
      await h.send({ type: "confirmAiAnalysis", payload: { preparedId: pid } });
      assert.equal(h.mockAiProvider.generateCalls.length, callsBeforeSuccess + 1);

      // Prepare & confirm again without forceRefresh -> cache hit (0 new provider calls)
      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "failed-test", targetId: failed.testCaseId, runId: run.runId },
      });
      pid = h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;
      h.confirmQueue.push(true);
      await h.send({ type: "confirmAiAnalysis", payload: { preparedId: pid } });
      assert.equal(h.mockAiProvider.generateCalls.length, callsBeforeSuccess + 1);
      assert.equal(h.controller.getStateSnapshot().aiState?.latestResult?.cached, true);

      // Force refresh -> requires fresh confirm and calls provider
      await h.send({
        type: "prepareAiAnalysis",
        payload: {
          targetKind: "failed-test",
          targetId: failed.testCaseId,
          runId: run.runId,
          forceRefresh: true,
        },
      });
      pid = h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;
      h.confirmQueue.push(true);
      await h.send({
        type: "confirmAiAnalysis",
        payload: { preparedId: pid, forceRefresh: true },
      });
      assert.equal(h.mockAiProvider.generateCalls.length, callsBeforeSuccess + 2);
      assert.equal(h.controller.getStateSnapshot().aiState?.latestResult?.cached, false);

      // 6. Workspace Trust revocation during execution cancels active job & discards result
      let releaseFlight!: () => void;
      h.mockAiProvider.generateHandler = () =>
        new Promise((resolve) => {
          releaseFlight = () =>
            resolve({
              ok: true,
              response: {
                provider: "gemini",
                model: "gemini-2.5-pro",
                finishReason: "STOP",
                latencyMs: 50,
                text: JSON.stringify({
                  summary: "Late stale result.",
                  citedEvidenceIds: ["ev_status"],
                  possibleCauses: ["Cause."],
                  category: "Validation",
                  confidence: "LOW",
                  recommendedFixes: [],
                  verificationSteps: ["Re-check."],
                  limitations: [],
                }),
              },
            });
        });

      await h.send({
        type: "prepareAiAnalysis",
        payload: {
          targetKind: "failed-test",
          targetId: failed.testCaseId,
          runId: run.runId,
          forceRefresh: true,
        },
      });
      pid = h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;
      h.confirmQueue.push(true);
      const pendingExec = h.send({
        type: "confirmAiAnalysis",
        payload: { preparedId: pid, forceRefresh: true },
      });
      await new Promise((r) => setTimeout(r, 15));
      await h.setTrusted(false);
      releaseFlight();
      await pendingExec;

      // Trust revocation cleared prepared previews and did not store late stale result
      assert.equal(h.controller.getStateSnapshot().aiState?.preparedPreview, undefined);

      // Zero AI data written to persistent storage files
      for (const fileKey of h.files.keys()) {
        assert.equal(fileKey.toLowerCase().includes("ai"), false);
      }
      assert.equal(h.metadata.has("reqly.ai.gemini.apiKey"), false);
      assert.equal(h.metadata.has("reqly.ai.gemini.selectedModel"), true);
    } finally {
      api.server.close();
      h.controller.dispose();
    }
  });

  it("Activates without an AI key, handles webview reload without duplicate calls, isolates workspace switch, and cleans up on dispose", async () => {
    const h = createPhase4EHarness();
    // 1. Initializes without any API key & zero external network calls
    const initState = await h.controller.ensureInitialized();
    assert.equal(initState.aiState?.providerConfig.hasApiKey, false);
    assert.equal(initState.aiState?.providerConfig.modelStatus, "unverified");
    assert.equal(h.mockAiProvider.listCalls, 0);
    assert.equal(h.mockAiProvider.verifyCalls.length, 0);
    assert.equal(h.mockAiProvider.generateCalls.length, 0);

    // 2. Webview reload ("ready") triggers state sync with zero external Gemini calls
    await h.send({ type: "ready" });
    await h.send({ type: "requestCurrentState" });
    assert.equal(h.mockAiProvider.generateCalls.length, 0);

    // 3. Configure key + verify + run manual failure analysis, then switch workspace -> clears AI session history cleanly
    const api = await startLocalMockApi();
    try {
      await configureKeyAndVerify(h);
      await h.send({ type: "updateBaseUrl", payload: { baseUrl: api.baseUrl } });
      await h.send({
        type: "executeRequest",
        payload: {
          requestId: "req_err_ws",
          config: { ...h.controller.getStateSnapshot().requestConfig, method: "GET", path: "/api/debug-error" },
        },
      });
      const cand = h.controller.getStateSnapshot().latestManualAnalysisCandidate!;
      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "manual-response", targetId: cand.snapshotId },
      });
      const pid = h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;
      h.confirmQueue.push(true);
      await h.send({ type: "confirmAiAnalysis", payload: { preparedId: pid } });
      assert.equal(h.controller.getStateSnapshot().aiState?.sessionHistory.length, 1);

      // Switching workspace clears session history & prepared snapshots without restarting AI
      await h.switchWorkspace("ws-other");
      const postSwitch = h.controller.getStateSnapshot();
      assert.equal(postSwitch.aiState?.sessionHistory.length, 0);
      assert.equal(postSwitch.aiState?.preparedPreview, undefined);
      assert.equal(postSwitch.latestManualAnalysisCandidate, undefined);
      assert.equal(h.mockAiProvider.generateCalls.length, 1);
    } finally {
      api.server.close();
      h.controller.dispose();
    }
  });
});

function createDeferred<T>() {
  let resolve!: (v: T) => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe("Phase 4E Final Hardening — Consent Concurrency & Post-Confirmation Invariants", () => {
  it("prevents concurrent modals and duplicate external dispatch for repeated confirms of same target and different targets", async () => {
    const api = await startLocalMockApi();
    const h = createPhase4EHarness();
    try {
      await configureKeyAndVerify(h);
      await h.send({ type: "updateBaseUrl", payload: { baseUrl: api.baseUrl } });
      await h.send({ type: "scanWorkspace" });
      await h.send({ type: "generateTests", payload: { scope: "workspace" } });
      await h.send({ type: "runTests", payload: { scope: "workspace" } });
      const run = h.controller.getStateSnapshot().latestTestRun!;
      const failed = run.results.find((r) => r.status === "failed")!;

      // Manual error candidate so we also have a second distinct prepared target
      await h.send({
        type: "executeRequest",
        payload: {
          requestId: "req_err_diff_target",
          config: { ...h.controller.getStateSnapshot().requestConfig, method: "GET", path: "/api/debug-error" },
        },
      });
      const cand = h.controller.getStateSnapshot().latestManualAnalysisCandidate!;

      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "failed-test", targetId: failed.testCaseId, runId: run.runId },
      });
      const pid1 = h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;

      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "manual-response", targetId: cand.snapshotId },
      });
      const pid2 = h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;

      const deferredModal = createDeferred<boolean>();
      h.confirmQueue.push(() => deferredModal.promise);

      const promptsBefore: number = h.modalPrompts.length;
      const pFirst = h.send({ type: "confirmAiAnalysis", payload: { preparedId: pid1 } });
      // Wait one microtask tick so pFirst enters confirmModal()
      await Promise.resolve();
      await Promise.resolve();

      // Same-target duplicate click AND different-target simultaneous click while modal is open
      const pSameDup = h.send({ type: "confirmAiAnalysis", payload: { preparedId: pid1 } });
      const pOtherTarget = h.send({ type: "confirmAiAnalysis", payload: { preparedId: pid2 } });
      await Promise.all([pSameDup, pOtherTarget]);

      assert.equal(h.modalPrompts.length - promptsBefore, 1);
      assert.equal(h.controller.getStateSnapshot().aiState?.lastError?.code, "AI_CONCURRENT_BLOCKED");
      assert.equal(h.mockAiProvider.generateCalls.length, 0);

      // Resolving first modal completes exactly one generation and releases lock for next valid request
      deferredModal.resolve(true);
      await pFirst;
      assert.equal(h.mockAiProvider.generateCalls.length, 1);
      assert.equal(h.controller.getStateSnapshot().aiState?.sessionHistory.length, 1);

      // Guard must now be released so pid2 can be confirmed legitimately
      h.confirmQueue.push(true);
      await h.send({ type: "confirmAiAnalysis", payload: { preparedId: pid2 } });
      assert.equal(h.mockAiProvider.generateCalls.length, 2);
      assert.equal(h.controller.getStateSnapshot().aiState?.sessionHistory.length, 2);
    } finally {
      api.server.close();
      h.controller.dispose();
    }
  });

  it("rejects delayed positive consent if declined, key deleted/replaced, model changed, workspace switched, expired, trust revoked, or disposed", async () => {
    const api = await startLocalMockApi();
    try {
      // Helper to prepare failed-test preview cleanly
      const prepareFailed = async (h: ReturnType<typeof createPhase4EHarness>): Promise<string> => {
        await h.send({ type: "updateBaseUrl", payload: { baseUrl: api.baseUrl } });
        await h.send({ type: "scanWorkspace" });
        await h.send({ type: "generateTests", payload: { scope: "workspace" } });
      await h.send({ type: "runTests", payload: { scope: "workspace" } });
        const run = h.controller.getStateSnapshot().latestTestRun!;
        const failed = run.results.find((r) => r.status === "failed")!;
        await h.send({
          type: "prepareAiAnalysis",
          payload: { targetKind: "failed-test", targetId: failed.testCaseId, runId: run.runId },
        });
        return h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;
      };

      // Case A: Declined while modal pending
      {
        const h = createPhase4EHarness();
        await configureKeyAndVerify(h);
        const pid = await prepareFailed(h);
        const d = createDeferred<boolean>();
        h.confirmQueue.push(() => d.promise);
        const p = h.send({ type: "confirmAiAnalysis", payload: { preparedId: pid } });
        await Promise.resolve();
        await h.send({ type: "declineAiAnalysis", payload: { preparedId: pid } });
        d.resolve(true);
        await p;
        assert.equal(h.mockAiProvider.generateCalls.length, 0);
        h.controller.dispose();
      }

      // Case B: Key deleted while modal pending
      {
        const h = createPhase4EHarness();
        await configureKeyAndVerify(h);
        const pid = await prepareFailed(h);
        const d = createDeferred<boolean>();
        h.confirmQueue.push(() => d.promise);
        const p = h.send({ type: "confirmAiAnalysis", payload: { preparedId: pid } });
        await new Promise((r) => setTimeout(r, 10));
        await (h.controller as unknown as {
          aiCredentialService: { deleteApiKey: (p: "gemini") => Promise<void> };
        }).aiCredentialService.deleteApiKey("gemini");
        d.resolve(true);
        await p;
        assert.equal(h.mockAiProvider.generateCalls.length, 0);
        assert.equal(h.controller.getStateSnapshot().aiState?.lastError?.code, "AI_CONSENT_INVALID");
        h.controller.dispose();
      }

      // Case C: Model changed while modal pending
      {
        const h = createPhase4EHarness();
        await configureKeyAndVerify(h);
        const pid = await prepareFailed(h);
        const d = createDeferred<boolean>();
        h.confirmQueue.push(() => d.promise);
        const p = h.send({ type: "confirmAiAnalysis", payload: { preparedId: pid } });
        await Promise.resolve();
        await h.send({ type: "selectAiModel", payload: { model: "gemini-2.5-pro" } });
        d.resolve(true);
        await p;
        assert.equal(h.mockAiProvider.generateCalls.length, 0);
        h.controller.dispose();
      }

      // Case D: Workspace switched while modal pending
      {
        const h = createPhase4EHarness();
        await configureKeyAndVerify(h);
        const pid = await prepareFailed(h);
        const d = createDeferred<boolean>();
        h.confirmQueue.push(() => d.promise);
        const p = h.send({ type: "confirmAiAnalysis", payload: { preparedId: pid } });
        await Promise.resolve();
        await h.switchWorkspace("ws-switched-mid-modal");
        d.resolve(true);
        await p;
        assert.equal(h.mockAiProvider.generateCalls.length, 0);
        h.controller.dispose();
      }

      // Case E: Snapshot expired during modal & trust revoked without event (VS Code API limitation check)
      {
        const h = createPhase4EHarness();
        await configureKeyAndVerify(h);
        const pid = await prepareFailed(h);
        const d = createDeferred<boolean>();
        h.confirmQueue.push(() => d.promise);
        const p = h.send({ type: "confirmAiAnalysis", payload: { preparedId: pid } });
        await Promise.resolve();
        h.advanceNow(20 * 60 * 1000);
        d.resolve(true);
        await p;
        assert.equal(h.mockAiProvider.generateCalls.length, 0);
        assert.equal(h.controller.getStateSnapshot().aiState?.lastError?.code, "AI_STALE_TARGET");

        // Now test silent trust revocation via setTrustedRaw(false)
        await h.send({ type: "generateTests", payload: { scope: "workspace" } });
      await h.send({ type: "runTests", payload: { scope: "workspace" } });
        const run2 = h.controller.getStateSnapshot().latestTestRun!;
        const failed2 = run2.results.find((r) => r.status === "failed")!;
        await h.send({
          type: "prepareAiAnalysis",
          payload: { targetKind: "failed-test", targetId: failed2.testCaseId, runId: run2.runId },
        });
        const pid2 = h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;
        const d2 = createDeferred<boolean>();
        h.confirmQueue.push(() => d2.promise);
        const p2 = h.send({ type: "confirmAiAnalysis", payload: { preparedId: pid2 } });
        await Promise.resolve();
        h.setTrustedRaw(false);
        d2.resolve(true);
        await p2;
        assert.equal(h.mockAiProvider.generateCalls.length, 0);
        assert.equal(h.controller.getStateSnapshot().aiState?.lastError?.code, "AI_ACCESS_DENIED");

        // Restore trust -> confirm lock was properly released on error so new flow succeeds
        h.setTrustedRaw(true);
        await h.send({
          type: "prepareAiAnalysis",
          payload: { targetKind: "failed-test", targetId: failed2.testCaseId, runId: run2.runId },
        });
        const pid3 = h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;
        h.confirmQueue.push(true);
        await h.send({ type: "confirmAiAnalysis", payload: { preparedId: pid3 } });
        assert.equal(h.mockAiProvider.generateCalls.length, 1);
        h.controller.dispose();
      }

      // Case F: Disposed while modal pending
      {
        const h = createPhase4EHarness();
        await configureKeyAndVerify(h);
        const pid = await prepareFailed(h);
        const d = createDeferred<boolean>();
        h.confirmQueue.push(() => d.promise);
        const p = h.send({ type: "confirmAiAnalysis", payload: { preparedId: pid } });
        await Promise.resolve();
        h.controller.dispose();
        d.resolve(true);
        await p;
        assert.equal(h.mockAiProvider.generateCalls.length, 0);
      }
    } finally {
      api.server.close();
    }
  });
});

describe("Phase 4E Final Hardening — Configuration, Model Concurrency & Restricted Mode", () => {
  it("blocks selectAiModel in Restricted Mode, verifies clearAiApiKey flow, and rejects overlapping model ops and AI dispatch", async () => {
    const api = await startLocalMockApi();
    const h = createPhase4EHarness({ trusted: false });
    try {
      await h.controller.ensureInitialized();

      // 1. selectAiModel blocked in Restricted Mode
      await h.send({ type: "selectAiModel", payload: { model: "gemini-2.5-pro" } });
      assert.equal(h.controller.getStateSnapshot().aiState?.lastError?.code, "AI_ACCESS_DENIED");
      assert.equal(h.metadata.has("reqly.ai.gemini.selectedModel"), false);

      // 2. Grant trust, configure key + verify + prepare analysis BEFORE starting model op
      await h.setTrusted(true);
      await configureKeyAndVerify(h);
      await h.send({ type: "updateBaseUrl", payload: { baseUrl: api.baseUrl } });
      await h.send({ type: "scanWorkspace" });
      await h.send({ type: "generateTests", payload: { scope: "workspace" } });
      await h.send({ type: "runTests", payload: { scope: "workspace" } });
      const run = h.controller.getStateSnapshot().latestTestRun!;
      const failed = run.results.find((r) => r.status === "failed")!;
      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "failed-test", targetId: failed.testCaseId, runId: run.runId },
      });
      const pid = h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;

      const dList = createDeferred<{ ok: true; models: AiModelMetadata[] }>();
      h.mockAiProvider.listHandler = () => dList.promise;
      const pList1 = h.send({ type: "discoverAiModels" });
      await new Promise((r) => setTimeout(r, 10));
      // Second list, verify, and confirmAiAnalysis must all be blocked while list is running
      await h.send({ type: "discoverAiModels" });
      assert.equal(h.controller.getStateSnapshot().aiState?.lastError?.code, "AI_CONCURRENT_BLOCKED");
      await h.send({ type: "verifyAiModel", payload: { model: "gemini-2.5-pro" } });
      assert.equal(h.controller.getStateSnapshot().aiState?.lastError?.code, "AI_CONCURRENT_BLOCKED");

      h.confirmQueue.push(true);
      await h.send({ type: "confirmAiAnalysis", payload: { preparedId: pid } });
      assert.equal(h.controller.getStateSnapshot().aiState?.lastError?.code, "AI_CONCURRENT_BLOCKED");
      h.confirmQueue.length = 0;

      // Finish list while live trust silently revoked -> discarded
      h.setTrustedRaw(false);
      dList.resolve({
        ok: true,
        models: [
          {
            id: "gemini-2.5-pro",
            displayName: "Gemini 2.5 Pro",
            supportedGenerationMethods: ["generateContent"],
            supportsGenerateContent: true,
            metadataVerifiedOnly: true,
          },
        ],
      });
      await pList1;
      assert.equal(h.controller.getStateSnapshot().aiState?.lastError?.code, "AI_ACCESS_DENIED");
      h.mockAiProvider.listHandler = undefined;
      h.setTrustedRaw(true);

      // 3. Test model discovery blocked when active AI generation is running
      const dGen = createDeferred<
        { ok: true; response: AiProviderResponse } | { ok: false; error: AiProviderError }
      >();
      h.mockAiProvider.generateHandler = () => dGen.promise;
      h.confirmQueue.push(true);
      const pConfirm = h.send({ type: "confirmAiAnalysis", payload: { preparedId: pid } });
      await new Promise((r) => setTimeout(r, 15));
      await h.send({ type: "discoverAiModels" });
      assert.equal(h.controller.getStateSnapshot().aiState?.lastError?.code, "AI_CONCURRENT_BLOCKED");
      dGen.resolve({
        ok: true,
        response: {
          provider: "gemini",
          model: "gemini-2.5-flash",
          finishReason: "STOP",
          latencyMs: 12,
          text: JSON.stringify({
            summary: "Done.",
            citedEvidenceIds: ["ev_status"],
            possibleCauses: ["Schema mismatch."],
            category: "Validation",
            confidence: "MEDIUM",
            recommendedFixes: ["Fix schema."],
            verificationSteps: ["Re-run."],
            limitations: [],
          }),
        },
      });
      await pConfirm;
      h.mockAiProvider.generateHandler = undefined;

      // 4. clearAiApiKey removes key, invalidates prepared/verified state, preserves test history
      h.confirmQueue.push(true);
      await h.send({ type: "clearAiApiKey" });
      const afterClear = h.controller.getStateSnapshot();
      assert.equal(afterClear.aiState?.providerConfig.hasApiKey, false);
      assert.equal(afterClear.aiState?.providerConfig.modelStatus, "unverified");
      assert.ok(afterClear.latestTestRun);
    } finally {
      api.server.close();
      h.controller.dispose();
    }
  });
});

describe("Phase 4E Final Hardening — Target Resolution, Isolation & Manual History Clearing", () => {
  it("disambiguates identical testCaseIds across runs, rejects cross-workspace/insufficient-evidence targets, supports transport failure snapshots, and isolates clearHistory", async () => {
    const api = await startLocalMockApi();
    const h = createPhase4EHarness();
    try {
      await configureKeyAndVerify(h);
      await h.send({ type: "updateBaseUrl", payload: { baseUrl: api.baseUrl } });
      await h.send({ type: "scanWorkspace" });

      // Run #1 and Run #2 share identical deterministic testCaseId for failed endpoint
      await h.send({ type: "generateTests", payload: { scope: "workspace" } });
      await h.send({ type: "runTests", payload: { scope: "workspace" } });
      const run1 = h.controller.getStateSnapshot().latestTestRun!;
      const failed1 = run1.results.find((r) => r.status === "failed")!;

      await h.send({ type: "generateTests", payload: { scope: "workspace" } });
      await h.send({ type: "runTests", payload: { scope: "workspace" } });
      const run2 = h.controller.getStateSnapshot().latestTestRun!;
      const failed2 = run2.results.find((r) => r.status === "failed")!;
      assert.equal(failed1.testCaseId, failed2.testCaseId);
      assert.notEqual(run1.runId, run2.runId);

      // Prepare explicitly targeting run1
      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "failed-test", targetId: failed1.testCaseId, runId: run1.runId },
      });
      assert.ok(
        h.controller
          .getStateSnapshot()
          .aiState?.preparedPreview?.target.sourceSummary.includes("Historical")
      );

      // Changing target origin (different localhost port) invalidates prepared preview
      const unusedPort = 59997;
      await h.send({
        type: "updateBaseUrl",
        payload: { baseUrl: `http://127.0.0.1:${unusedPort}` },
      });
      assert.equal(h.controller.getStateSnapshot().aiState?.preparedPreview, undefined);

      // Seed cross-workspace test run & insufficient-evidence run directly via TestStorageService
      const internalTestStorage = (h.controller as unknown as {
        testStorage: { saveTestRun: (ws: string, run: unknown) => Promise<unknown> };
      }).testStorage;
      await internalTestStorage.saveTestRun("file:///ws-phase4e", {
        runId: "run_empty_ev",
        scope: "workspace",
        workspaceFolder: "ws-phase4e",
        targetOrigin: api.baseUrl,
        status: "completed",
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        durationMs: 5,
        allowMutatingMethods: false,
        totalSelected: 1,
        totalExecutableLimitReached: false,
        counts: {
          total: 1,
          passed: 0,
          failed: 1,
          skipped: 0,
          cancelled: 0,
          error: 0,
          inconclusive: 0,
        },
        diagnostics: [],
        results: [
          {
            testCaseId: "tc_no_evidence",
            endpointId: "ep_get_fail",
            workspaceFolder: "ws-phase4e",
            method: "GET",
            pathTemplate: "/api/schema-mismatch",
            category: "valid-baseline",
            variant: "positive",
            confidence: "confirmed",
            status: "failed",
            startedAt: new Date().toISOString(),
            completedAt: new Date().toISOString(),
            durationMs: 5,
            httpStatus: null,
            httpLatencyMs: null,
            responseSizeBytes: null,
            assertionSummary: { total: 0, passed: 0, failed: 1, warning: 0, unverified: 0, notApplicable: 0 },
            assertions: [],
            diagnostics: [],
          },
        ],
      });
      await internalTestStorage.saveTestRun("file:///ws-phase4e", {
        runId: "run_other_ws",
        scope: "workspace",
        workspaceFolder: "ws-foreign-folder",
        targetOrigin: api.baseUrl,
        status: "completed",
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        durationMs: 5,
        allowMutatingMethods: false,
        totalSelected: 1,
        totalExecutableLimitReached: false,
        counts: {
          total: 1,
          passed: 0,
          failed: 1,
          skipped: 0,
          cancelled: 0,
          error: 0,
          inconclusive: 0,
        },
        diagnostics: [],
        results: [
          {
            testCaseId: "tc_foreign_ws",
            endpointId: "ep_get_fail",
            workspaceFolder: "ws-foreign-folder",
            method: "GET",
            pathTemplate: "/api/schema-mismatch",
            category: "valid-baseline",
            variant: "positive",
            confidence: "confirmed",
            status: "failed",
            startedAt: new Date().toISOString(),
            completedAt: new Date().toISOString(),
            durationMs: 5,
            httpStatus: 500,
            httpLatencyMs: 5,
            responseSizeBytes: 20,
            assertionSummary: { total: 1, passed: 0, failed: 1, warning: 0, unverified: 0, notApplicable: 0 },
            assertions: [],
            diagnostics: [],
          },
        ],
      });

      await h.send({ type: "updateBaseUrl", payload: { baseUrl: api.baseUrl } });
      await h.send({
        type: "prepareAiAnalysis",
        payload: {
          targetKind: "failed-test",
          targetId: "tc_foreign_ws",
          runId: "run_other_ws",
        },
      });
      assert.equal(h.controller.getStateSnapshot().aiState?.lastError?.code, "AI_STALE_TARGET");

      await h.send({
        type: "prepareAiAnalysis",
        payload: {
          targetKind: "failed-test",
          targetId: "tc_no_evidence",
          runId: "run_empty_ev",
        },
      });
      assert.equal(h.controller.getStateSnapshot().aiState?.lastError?.code, "AI_INVALID_CONTEXT");
      assert.equal(h.mockAiProvider.generateCalls.length, 0);

      // Manual transport failure snapshot against closed port
      await h.send({
        type: "updateBaseUrl",
        payload: { baseUrl: "http://127.0.0.1:59998" },
      });
      await h.send({
        type: "executeRequest",
        payload: {
          requestId: "req_transport_fail",
          config: { ...h.controller.getStateSnapshot().requestConfig, method: "GET", path: "/api/health" },
        },
      });
      const candErr = h.controller.getStateSnapshot().latestManualAnalysisCandidate;
      assert.ok(candErr);
      assert.ok(candErr.transportErrorCode);

      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "manual-response", targetId: candErr.snapshotId },
      });
      const pidManual = h.controller.getStateSnapshot().aiState?.preparedPreview?.preparedId;
      assert.ok(pidManual);

      // Also analyze a failed test BEFORE clearing manual history so we verify failed-test history survives clearHistory
      await h.send({ type: "updateBaseUrl", payload: { baseUrl: api.baseUrl } });
      // Prepare manual preview against live api error
      await h.send({
        type: "executeRequest",
        payload: {
          requestId: "req_manual_live_err",
          config: { ...h.controller.getStateSnapshot().requestConfig, method: "GET", path: "/api/debug-error" },
        },
      });
      const liveCand = h.controller.getStateSnapshot().latestManualAnalysisCandidate!;
      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "manual-response", targetId: liveCand.snapshotId },
      });
      h.confirmQueue.push(true);
      await h.send({
        type: "confirmAiAnalysis",
        payload: { preparedId: h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId },
      });

      // Now prepare manual again, then trigger clearHistory -> invalidates manual snapshot, prepared preview, and manual cache
      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "manual-response", targetId: liveCand.snapshotId },
      });
      assert.ok(h.controller.getStateSnapshot().aiState?.preparedPreview);
      h.confirmQueue.push(true);
      await h.send({ type: "clearHistory" });

      const afterManualClear = h.controller.getStateSnapshot();
      assert.equal(afterManualClear.aiState?.preparedPreview, undefined);
      assert.equal(afterManualClear.latestManualAnalysisCandidate, undefined);
      assert.ok(afterManualClear.latestTestRun);

      // Stale snapshot preparation fails cleanly after clearHistory
      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "manual-response", targetId: liveCand.snapshotId },
      });
      assert.equal(h.controller.getStateSnapshot().aiState?.lastError?.code, "AI_STALE_TARGET");
    } finally {
      api.server.close();
      h.controller.dispose();
    }
  });
});

describe("Phase 4E Final Hardening — Prompt Correspondence, Cache/Session Bounds, Protocol & Panel Disposal", () => {
  it("verifies exact outgoing prompt transparency, cancel/clearAiCache race protection, bounded session history, strict protocol & panel dispose", async () => {
    const api = await startLocalMockApi();
    const h = createPhase4EHarness();
    try {
      await configureKeyAndVerify(h);
      await h.send({ type: "updateBaseUrl", payload: { baseUrl: api.baseUrl } });
      await h.send({ type: "scanWorkspace" });
      await h.send({ type: "generateTests", payload: { scope: "workspace" } });
      await h.send({ type: "runTests", payload: { scope: "workspace" } });
      const run = h.controller.getStateSnapshot().latestTestRun!;
      const failed = run.results.find((r) => r.status === "failed")!;

      // 1. Exact prompt correspondence check
      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "failed-test", targetId: failed.testCaseId, runId: run.runId },
      });
      const preview = h.controller.getStateSnapshot().aiState!.preparedPreview!;
      assert.ok(preview.exactUserPrompt.length > 0);
      assert.equal(preview.exactUserPrompt.includes("SECRET_GEMINI_KEY_VALUE"), false);

      h.confirmQueue.push(true);
      await h.send({ type: "confirmAiAnalysis", payload: { preparedId: preview.preparedId } });
      assert.equal(h.mockAiProvider.generateCalls.length, 1);
      assert.equal(h.mockAiProvider.generateCalls[0].systemInstruction, preview.systemInstruction);
      assert.equal(h.mockAiProvider.generateCalls[0].prompt, preview.exactUserPrompt);
      const lastModalDetail = h.modalPrompts[h.modalPrompts.length - 1]?.detail ?? "";
      assert.ok(lastModalDetail.includes("x-goog-api-key"));
      assert.ok(lastModalDetail.includes("target API credentials"));
      assert.equal(lastModalDetail.includes("Authorization"), false);

      // 2. Active job cancellation & cache clearing prevents late repopulation
      const dSlow = createDeferred<
        { ok: true; response: AiProviderResponse } | { ok: false; error: AiProviderError }
      >();
      h.mockAiProvider.generateHandler = () => dSlow.promise;
      await h.send({
        type: "prepareAiAnalysis",
        payload: {
          targetKind: "failed-test",
          targetId: failed.testCaseId,
          runId: run.runId,
          forceRefresh: true,
        },
      });
      const pidSlow = h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;
      h.confirmQueue.push(true);
      const pSlow = h.send({
        type: "confirmAiAnalysis",
        payload: { preparedId: pidSlow, forceRefresh: true },
      });
      await new Promise((r) => setTimeout(r, 15));

      // Clear AI cache while request is in flight
      h.confirmQueue.push(true);
      await h.send({ type: "clearAiCache" });
      assert.equal(h.controller.getStateSnapshot().aiState?.sessionHistory.length, 0);

      // Late completion must NOT repopulate sessionHistory OR leave cache warm
      dSlow.resolve({
        ok: true,
        response: {
          provider: "gemini",
          model: "gemini-2.5-flash",
          finishReason: "STOP",
          latencyMs: 10,
          text: JSON.stringify({
            summary: "Late response that must be ignored.",
            citedEvidenceIds: ["ev_status"],
            possibleCauses: ["Stale."],
            category: "Validation",
            confidence: "LOW",
            recommendedFixes: ["Ignore."],
            verificationSteps: ["Re-run."],
            limitations: [],
          }),
        },
      });
      await pSlow;
      assert.equal(h.controller.getStateSnapshot().aiState?.sessionHistory.length, 0);
      h.mockAiProvider.generateHandler = undefined;

      // Also verify cancelAiAnalysis cancels an active job cleanly
      const dCancel = createDeferred<
        { ok: true; response: AiProviderResponse } | { ok: false; error: AiProviderError }
      >();
      h.mockAiProvider.generateHandler = (req) => {
        req.signal?.addEventListener("abort", () => {
          dCancel.resolve({
            ok: false,
            error: {
              code: "AI_CANCELLED",
              provider: "gemini",
              message: "Aborted.",
              retryable: false,
            },
          });
        });
        return dCancel.promise;
      };
      await h.send({
        type: "prepareAiAnalysis",
        payload: {
          targetKind: "failed-test",
          targetId: failed.testCaseId,
          runId: run.runId,
          forceRefresh: true,
        },
      });
      const pidCan = h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;
      h.confirmQueue.push(true);
      const pCan = h.send({
        type: "confirmAiAnalysis",
        payload: { preparedId: pidCan, forceRefresh: true },
      });
      await new Promise((r) => setTimeout(r, 15));
      await h.send({ type: "cancelAiAnalysis" });
      await pCan;
      assert.equal(h.controller.getStateSnapshot().aiState?.activeJob, undefined);
      h.mockAiProvider.generateHandler = undefined;

      // 3. Session history bounds (<= 15 entries & <= 256 KiB) + selectAiSessionResult zero network + invalid ID
      const callsBeforeBounds: number = h.mockAiProvider.generateCalls.length;
      for (let i = 0; i < 16; i += 1) {
        await h.send({
          type: "prepareAiAnalysis",
          payload: {
            targetKind: "failed-test",
            targetId: failed.testCaseId,
            runId: run.runId,
            forceRefresh: true,
          },
        });
        const pidLoop = h.controller.getStateSnapshot().aiState!.preparedPreview!.preparedId;
        h.confirmQueue.push(true);
        await h.send({
          type: "confirmAiAnalysis",
          payload: { preparedId: pidLoop, forceRefresh: true },
        });
      }
      assert.equal(h.mockAiProvider.generateCalls.length - callsBeforeBounds, 16);
      const sessionHist = h.controller.getStateSnapshot().aiState!.sessionHistory;
      assert.equal(sessionHist.length <= 15, true);
      assert.equal(Buffer.byteLength(JSON.stringify(sessionHist), "utf8") <= 256 * 1024, true);

      const pickSecondId: string = sessionHist[1].analysisId;
      const callsBeforeSwitch: number = h.mockAiProvider.generateCalls.length;
      await h.send({ type: "selectAiSessionResult", payload: { analysisId: pickSecondId } });
      assert.equal(h.controller.getStateSnapshot().aiState?.latestResult?.analysisId, pickSecondId);
      assert.equal(h.mockAiProvider.generateCalls.length, callsBeforeSwitch);

      await h.send({ type: "selectAiSessionResult", payload: { analysisId: "missing_id_999" } });
      assert.equal(h.controller.getStateSnapshot().aiState?.lastError?.code, "AI_STALE_TARGET");

      // 4. Dashboard panel dispose invalidates pending preview without wiping session history
      await h.send({
        type: "prepareAiAnalysis",
        payload: { targetKind: "failed-test", targetId: failed.testCaseId, runId: run.runId },
      });
      assert.ok(h.controller.getStateSnapshot().aiState?.preparedPreview);
      h.controller.notifyDashboardPanelDisposed();
      await Promise.resolve();
      const afterPanelDispose = h.controller.getStateSnapshot();
      assert.equal(afterPanelDispose.aiState?.preparedPreview, undefined);
      assert.equal(afterPanelDispose.aiState?.sessionHistory.length, 15);

      // 5. Strict runtime protocol validation rejections
      assert.equal(
        validateWebviewToHostMessage({
          type: "selectAiSessionResult",
          payload: { analysisId: "" },
        }).valid,
        false
      );
      assert.equal(
        validateWebviewToHostMessage({
          type: "selectAiSessionResult",
          payload: { analysisId: "valid_id", extraField: true },
        }).valid,
        false
      );
      assert.equal(
        validateWebviewToHostMessage({
          type: "clearAiApiKey",
          payload: { unexpected: "x" },
        }).valid,
        false
      );
    } finally {
      api.server.close();
      h.controller.dispose();
    }
  });
});
