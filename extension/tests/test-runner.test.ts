import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import * as http from "node:http";
import { AddressInfo } from "node:net";
import { AuthResolver, SecretStore } from "../src/services/auth-resolver";
import {
  ExecutionSecurityContext,
  LoopbackHttpExecutor,
} from "../src/services/http-executor";
import { parseOpenApiSpecificationContent } from "../src/services/openapi-discovery";
import {
  HistoryStorageBackend,
  RequestHistoryService,
} from "../src/services/request-history";
import { generateDeterministicTests } from "../src/services/test-generator";
import { AutomatedTestRunner } from "../src/services/test-runner";
import { GeneratedTestCase, TestRunProgress } from "../src/types/testing";

class InMemorySecretStore implements SecretStore {
  private readonly store = new Map<string, string>();
  async getSecret(key: string): Promise<string | undefined> {
    return this.store.get(key);
  }
  async setSecret(key: string, value: string): Promise<void> {
    this.store.set(key, value);
  }
  async deleteSecret(key: string): Promise<void> {
    this.store.delete(key);
  }
}

class InMemoryHistoryBackend implements HistoryStorageBackend {
  private readonly files = new Map<string, string>();
  async readJsonFile<T>(relativeName: string): Promise<T | undefined> {
    const raw = this.files.get(relativeName);
    return raw ? (JSON.parse(raw) as T) : undefined;
  }
  async writeJsonFile(relativeName: string, data: unknown): Promise<void> {
    this.files.set(relativeName, JSON.stringify(data));
  }
}

async function startMockServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse, body: string) => void
): Promise<{ server: http.Server; baseUrl: string }> {
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    req.on("end", () => handler(req, res, Buffer.concat(chunks).toString("utf8")));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as AddressInfo;
  return { server, baseUrl: `http://127.0.0.1:${addr.port}` };
}

function createRunnerHarness(options?: {
  trusted?: boolean;
  confirmResult?: boolean | ((method: string) => boolean);
  maxConcurrentRequests?: number;
}) {
  let trusted = options?.trusted ?? true;
  const confirmations: Array<{ method: string; sanitizedTarget: string }> = [];
  const securityContext: ExecutionSecurityContext = {
    isWorkspaceTrusted: () => trusted,
    confirmStateChangingRequest: async (prompt) => {
      confirmations.push({
        method: prompt.method,
        sanitizedTarget: prompt.sanitizedTarget,
      });
      if (typeof options?.confirmResult === "function") {
        return options.confirmResult(prompt.method);
      }
      return options?.confirmResult ?? false;
    },
  };
  const secretStore = new InMemorySecretStore();
  const authResolver = new AuthResolver(secretStore, "/workspace/api");
  const historyBackend = new InMemoryHistoryBackend();
  const historyService = new RequestHistoryService(historyBackend);
  const httpExecutor = new LoopbackHttpExecutor({
    securityContext,
    authResolver,
    historyService,
    maxConcurrentRequests: options?.maxConcurrentRequests ?? 3,
  });
  const runner = new AutomatedTestRunner({
    httpExecutor,
    securityContext,
    authResolver,
  });

  return {
    runner,
    httpExecutor,
    authResolver,
    historyService,
    confirmations,
    setTrusted: (val: boolean) => {
      trusted = val;
    },
  };
}

describe("Automated Test Runner (Phase 3C)", () => {
  it("executes read-only suites cleanly, checks assertions, reconciles progress, and isolates manual request history", async () => {
    const requestsSeen: string[] = [];
    const { server, baseUrl } = await startMockServer((req, res) => {
      requestsSeen.push(`${req.method} ${req.url}`);
      const u = new URL(req.url || "/", "http://127.0.0.1");
      const limit = u.searchParams.get("limit");
      if (!limit) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "limit missing" }));
        return;
      }
      if (!Number.isInteger(Number(limit)) || Number(limit) < 1) {
        res.writeHead(422, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "invalid limit" }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ items: ["a"], total: 1 }));
    });

    try {
      const parsed = parseOpenApiSpecificationContent({
        content: JSON.stringify({
          openapi: "3.0.3",
          info: { title: "Catalog", version: "1.0.0" },
          paths: {
            "/api/items": {
              get: {
                parameters: [
                  {
                    name: "limit",
                    in: "query",
                    required: true,
                    schema: { type: "integer", minimum: 1, default: 10 },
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
                },
              },
            },
          },
        }),
        sourceFile: "openapi.json",
        workspaceFolder: "/workspace/api",
        appRoot: "/workspace/api",
      });
      assert.equal(parsed.success, true);

      const generated = generateDeterministicTests(parsed.output.endpoints);
      const harness = createRunnerHarness();
      const progressEvents: TestRunProgress[] = [];

      const summary = await harness.runner.runSuite({
        tests: generated.tests,
        endpoints: parsed.output.endpoints,
        options: {
          scope: "workspace",
          baseUrl,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          onProgress: (p) => progressEvents.push(p),
        },
      });

      assert.equal(summary.status, "completed");
      assert.equal(summary.counts.total, generated.tests.length);
      assert.equal(summary.counts.passed, generated.tests.length);
      assert.equal(summary.counts.failed, 0);
      assert.equal(summary.counts.skipped, 0);
      assert.ok(requestsSeen.length >= 3);

      // Reconciled progress counter
      const lastProgress = progressEvents[progressEvents.length - 1];
      assert.equal(lastProgress.status, "completed");
      assert.equal(lastProgress.completedCount, summary.counts.total);

      // Manual request history MUST NOT be polluted by automated test runs
      const historyAfterAuto = await harness.historyService.loadHistory("/workspace/api");
      assert.equal(historyAfterAuto.length, 0);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it("excludes mutating methods by default and requires per-request confirmation when enabled", async () => {
    let postCallCount = 0;
    const { server, baseUrl } = await startMockServer((req, res) => {
      if (req.method === "POST") postCallCount += 1;
      res.writeHead(201, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });

    try {
      const parsed = parseOpenApiSpecificationContent({
        content: JSON.stringify({
          openapi: "3.0.3",
          info: { title: "Orders", version: "1.0.0" },
          paths: {
            "/api/orders": {
              post: {
                requestBody: {
                  required: true,
                  content: {
                    "application/json": {
                      schema: {
                        type: "object",
                        required: ["sku"],
                        properties: { sku: { type: "string", example: "A1" } },
                      },
                    },
                  },
                },
                responses: { "201": { description: "Created" } },
              },
            },
          },
        }),
        sourceFile: "openapi.json",
        workspaceFolder: "/workspace/api",
        appRoot: "/workspace/api",
      });
      assert.equal(parsed.success, true);
      const tests = generateDeterministicTests(parsed.output.endpoints).tests.slice(0, 2);

      // Default: excluded
      const harnessDeclined = createRunnerHarness({ confirmResult: false });
      const defaultSummary = await harnessDeclined.runner.runSuite({
        tests,
        endpoints: parsed.output.endpoints,
        options: {
          scope: "endpoint",
          baseUrl,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
        },
      });
      assert.equal(defaultSummary.counts.skipped, tests.length);
      assert.equal(postCallCount, 0);
      assert.equal(harnessDeclined.confirmations.length, 0);

      // Explicitly enabled, declined confirmation -> zero network requests
      const declinedSummary = await harnessDeclined.runner.runSuite({
        tests,
        endpoints: parsed.output.endpoints,
        options: {
          scope: "endpoint",
          baseUrl,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          allowMutatingMethods: true,
        },
      });
      assert.equal(declinedSummary.counts.cancelled, tests.length);
      assert.equal(postCallCount, 0);
      assert.equal(harnessDeclined.confirmations.length, tests.length);

      // Explicitly enabled and approved -> each mutating request confirmed individually
      const harnessApproved = createRunnerHarness({ confirmResult: true });
      const approvedSummary = await harnessApproved.runner.runSuite({
        tests,
        endpoints: parsed.output.endpoints,
        options: {
          scope: "endpoint",
          baseUrl,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          allowMutatingMethods: true,
        },
      });
      assert.equal(postCallCount, tests.length);
      assert.equal(harnessApproved.confirmations.length, tests.length);
      assert.equal(approvedSummary.results[0].status, "passed");
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it("handles authentication eligibility, origin isolation, combined auth skip, missing-auth isolation, and synthetic invalid credentials", async () => {
    const authHeadersSeen: Array<{ path: string; authHeader?: string }> = [];
    const { server, baseUrl } = await startMockServer((req, res) => {
      authHeadersSeen.push({
        path: req.url || "/",
        authHeader: req.headers.authorization,
      });
      if (req.headers.authorization === "Bearer valid-secret-123") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "unauthorized" }));
    });

    try {
      const parsed = parseOpenApiSpecificationContent({
        content: JSON.stringify({
          openapi: "3.0.3",
          info: { title: "Auth API", version: "1.0.0" },
          components: {
            securitySchemes: {
              bearerAuth: { type: "http", scheme: "bearer" },
              apiKeyAuth: { type: "apiKey", in: "header", name: "X-API-Key" },
            },
          },
          paths: {
            "/api/me": {
              get: {
                security: [{ bearerAuth: [] }],
                responses: { "200": { description: "OK" } },
              },
            },
            "/api/combined": {
              get: {
                security: [{ bearerAuth: [], apiKeyAuth: [] }],
                responses: { "200": { description: "OK" } },
              },
            },
          },
        }),
        sourceFile: "openapi.json",
        workspaceFolder: "/workspace/api",
        appRoot: "/workspace/api",
      });
      assert.equal(parsed.success, true);

      const generated = generateDeterministicTests(parsed.output.endpoints);
      const harness = createRunnerHarness();
      const targetOrigin = new URL(baseUrl).origin;
      await harness.authResolver.saveSecret("bearer-default", "valid-secret-123", targetOrigin);

      const summary = await harness.runner.runSuite({
        tests: generated.tests,
        endpoints: parsed.output.endpoints,
        options: {
          scope: "workspace",
          baseUrl,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          configuredAuth: {
            type: "bearer",
            secretKeyId: "bearer-default",
          },
        },
      });

      const meBaseline = summary.results.find(
        (r) => r.pathTemplate === "/api/me" && r.category === "valid-baseline"
      );
      const meMissing = summary.results.find(
        (r) => r.pathTemplate === "/api/me" && r.category === "missing-auth"
      );
      const meInvalid = summary.results.find(
        (r) => r.pathTemplate === "/api/me" && r.category === "invalid-auth"
      );
      const combinedBaseline = summary.results.find(
        (r) => r.pathTemplate === "/api/combined" && r.category === "valid-baseline"
      );

      assert.equal(meBaseline?.status, "passed");
      assert.equal(meBaseline?.httpStatus, 200);
      assert.equal(meMissing?.status, "passed");
      assert.equal(meMissing?.httpStatus, 401);
      assert.equal(meInvalid?.status, "passed");
      assert.equal(meInvalid?.httpStatus, 401);

      // Combined AND auth cannot be partially satisfied -> skipped
      assert.equal(combinedBaseline?.status, "skipped");
      assert.equal(combinedBaseline?.skipCode, "UNSUPPORTED_COMBINED_AUTH");

      // Missing-auth sent zero Authorization header; invalid-auth sent fixed dummy token
      assert.ok(authHeadersSeen.some((h) => h.path === "/api/me" && h.authHeader === undefined));
      assert.ok(
        authHeadersSeen.some(
          (h) => h.path === "/api/me" && h.authHeader?.startsWith("Bearer reqly-synthetic-")
        )
      );

      // Origin isolation: valid-secret-123 is bound to targetOrigin, NOT http://localhost:<samePort> or different port
      const wrongOriginSummary = await harness.runner.runSuite({
        tests: generated.tests.filter(
          (t) => t.path === "/api/me" && t.category === "valid-baseline"
        ),
        endpoints: parsed.output.endpoints,
        options: {
          scope: "single",
          baseUrl: "https://api.external.example.com",
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          configuredAuth: { type: "bearer", secretKeyId: "bearer-default" },
        },
      });
      assert.equal(wrongOriginSummary.results[0].status, "skipped");
      assert.equal(wrongOriginSummary.results[0].skipCode, "UNAPPROVED_ORIGIN");
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it("skips unresolved configuration without skipping valid negative-test omissions and stops queued dispatch upon cancellation or trust revocation", async () => {
    let activeCalls = 0;
    let maxObservedConcurrency = 0;
    let totalCallsMade = 0;
    const abortController = new AbortController();

    const { server, baseUrl } = await startMockServer((req, res) => {
      totalCallsMade += 1;
      activeCalls += 1;
      maxObservedConcurrency = Math.max(maxObservedConcurrency, activeCalls);
      setTimeout(() => {
        activeCalls -= 1;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      }, 40);
    });

    try {
      const harness = createRunnerHarness();
      const baseTestTemplate = (idx: number): GeneratedTestCase => ({
        id: `tc_GET_${String(idx).padStart(24, "0")}`,
        endpointId: "ep_GET_000000000000000000000001",
        workspaceFolder: "/workspace/api",
        endpointSource: "openapi",
        method: "GET",
        path: "/api/ping",
        name: `Ping ${idx}`,
        description: "Ping",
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
          pathTemplate: "/api/ping",
          pathParams: {},
          queryParams: [],
          headers: [],
          bodyType: "none",
          bodyText: "",
          omitAuth: true,
          useConfiguredAuth: false,
        },
        assertions: [
          {
            id: "a1",
            type: "status-in",
            provenance: "documented",
            strict: true,
            expectedStatuses: [200],
            description: "200",
          },
        ],
        contractWarnings: [],
      });

      const batch = Array.from({ length: 6 }, (_, idx) => baseTestTemplate(idx));
      const summaryConcurrent = await harness.runner.runSuite({
        tests: batch,
        options: {
          scope: "workspace",
          baseUrl,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          concurrency: 10, // should clamp cleanly to <= 2
        },
      });
      assert.equal(summaryConcurrent.counts.passed, 6);
      assert.ok(maxObservedConcurrency <= 2);

      // Cancel mid-run after 25ms
      totalCallsMade = 0;
      setTimeout(() => abortController.abort(), 25);
      const cancelledSummary = await harness.runner.runSuite({
        tests: Array.from({ length: 12 }, (_, idx) => baseTestTemplate(idx + 100)),
        options: {
          scope: "workspace",
          baseUrl,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          concurrency: 2,
          signal: abortController.signal,
        },
      });
      assert.equal(cancelledSummary.status, "cancelled");
      assert.ok(cancelledSummary.counts.cancelled >= 1);
      assert.ok(totalCallsMade < 12);

      // Untrusted workspace before execution
      harness.setTrusted(false);
      const untrustedSummary = await harness.runner.runSuite({
        tests: [baseTestTemplate(200)],
        options: {
          scope: "single",
          baseUrl,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
        },
      });
      assert.equal(untrustedSummary.results[0].status, "skipped");
      assert.equal(untrustedSummary.results[0].skipCode, "UNTRUSTED_WORKSPACE");
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it("enforces aggregate executable case limit (200) cleanly with diagnostics", async () => {
    const { server, baseUrl } = await startMockServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end("{}");
    });

    try {
      const harness = createRunnerHarness();
      const tests: GeneratedTestCase[] = Array.from({ length: 10 }, (_, i) => ({
        id: `tc_GET_${String(i).padStart(24, "1")}`,
        endpointId: "ep_1",
        workspaceFolder: "/workspace/api",
        endpointSource: "openapi",
        method: "GET",
        path: "/api/a",
        name: `Test ${i}`,
        description: "Test",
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
          pathTemplate: "/api/a",
          pathParams: {},
          queryParams: [],
          headers: [],
          bodyType: "none",
          bodyText: "",
          omitAuth: true,
          useConfiguredAuth: false,
        },
        assertions: [],
        contractWarnings: [],
      }));

      const summary = await harness.runner.runSuite({
        tests,
        options: {
          scope: "workspace",
          baseUrl,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          maxExecutableCases: 3,
        },
      });

      assert.equal(summary.status, "limit-reached");
      assert.equal(summary.totalExecutableLimitReached, true);
      assert.equal(summary.counts.inconclusive, 3);
      assert.equal(summary.counts.skipped, 7);
      assert.ok(
        summary.diagnostics.some((d) => d.code === "EXECUTABLE_LIMIT_REACHED")
      );
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it("handles failed assertions, inconclusive heuristic warnings, transport errors, pre-aborted runs, missing config skips, and preserves manual history", async () => {
    let callsAfterAbort = 0;
    const { server, baseUrl } = await startMockServer((req, res) => {
      if (req.url === "/api/abort-check") {
        callsAfterAbort += 1;
      }
      if (req.url === "/api/fail-404") {
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "not found" }));
        return;
      }
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "server failure" }));
    });

    try {
      const harness = createRunnerHarness();

      // Seed 1 manual request into history first
      await harness.httpExecutor.execute({
        requestId: "manual_1",
        workspaceId: "/workspace/api",
        config: {
          method: "GET",
          baseUrl,
          path: "/api/fail-404",
          pathParams: {},
          queryParams: [],
          headers: [],
          body: "",
          bodyContentType: "none",
          auth: { type: "none" },
          timeoutMs: 3000,
        },
      });
      const historyBefore = await harness.historyService.loadHistory("/workspace/api");
      assert.equal(historyBefore.length, 1);

      const failTest: GeneratedTestCase = {
        id: "tc_GET_fail00000000000000000001",
        endpointId: "ep_1",
        workspaceFolder: "/workspace/api",
        endpointSource: "openapi",
        method: "GET",
        path: "/api/fail-404",
        name: "Expect 200 fail",
        description: "Strict fail",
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
          pathTemplate: "/api/fail-404",
          pathParams: {},
          queryParams: [],
          headers: [],
          bodyType: "none",
          bodyText: "",
          omitAuth: true,
          useConfiguredAuth: false,
        },
        assertions: [
          {
            id: "a_strict",
            type: "status-in",
            provenance: "documented",
            strict: true,
            expectedStatuses: [200],
            description: "200 expected",
          },
        ],
        contractWarnings: [],
      };

      const heuristicInconclusiveTest: GeneratedTestCase = {
        ...failTest,
        id: "tc_GET_heur00000000000000000002",
        path: "/api/server-500",
        category: "smoke-inferred",
        variant: "smoke",
        confidence: "inferred",
        request: { ...failTest.request, pathTemplate: "/api/server-500" },
        assertions: [
          {
            id: "a_heur",
            type: "status-non-5xx",
            provenance: "heuristic",
            strict: false,
            description: "Non 5xx heuristic",
          },
        ],
      };

      const unresolvedConfigTest: GeneratedTestCase = {
        ...failTest,
        id: "tc_GET_skip00000000000000000003",
        requiresConfiguration: true,
        readyForExecution: false,
        missingRequiredInputs: [
          { kind: "path-parameter", name: "userId", reason: "Missing path param userId" },
        ],
      };

      const suiteSummary = await harness.runner.runSuite({
        tests: [unresolvedConfigTest, heuristicInconclusiveTest, failTest],
        options: {
          scope: "selected",
          baseUrl,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
        },
      });

      const byId = new Map(suiteSummary.results.map((r) => [r.testCaseId, r]));
      assert.equal(byId.get(failTest.id)?.status, "failed");
      assert.equal(byId.get(heuristicInconclusiveTest.id)?.status, "inconclusive");
      assert.equal(byId.get(unresolvedConfigTest.id)?.status, "skipped");
      assert.equal(byId.get(unresolvedConfigTest.id)?.skipCode, "MISSING_REQUIRED_PATH_PARAM");

      // Pre-aborted signal dispatches zero requests
      const preAbort = new AbortController();
      preAbort.abort();
      const preAbortSummary = await harness.runner.runSuite({
        tests: [
          {
            ...failTest,
            id: "tc_GET_abrt00000000000000000004",
            request: { ...failTest.request, pathTemplate: "/api/abort-check" },
          },
        ],
        options: {
          scope: "single",
          baseUrl,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          signal: preAbort.signal,
        },
      });
      assert.equal(callsAfterAbort, 0);
      assert.equal(preAbortSummary.counts.cancelled, 1);

      // Transport error against closed port -> status "error", CONNECTION_REFUSED
      const unusedPort = 59997;
      const errSummary = await harness.runner.runSuite({
        tests: [failTest],
        options: {
          scope: "single",
          baseUrl: `http://127.0.0.1:${unusedPort}`,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
        },
      });
      assert.equal(errSummary.results[0].status, "error");
      assert.equal(errSummary.results[0].transportErrorCode, "CONNECTION_REFUSED");

      // Manual history entry count remained untouched (1 entry) throughout all automated runs
      const historyAfter = await harness.historyService.loadHistory("/workspace/api");
      assert.equal(historyAfter.length, 1);
      assert.equal(historyAfter[0].id, "manual_1");
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });
});
