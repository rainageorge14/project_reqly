import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import * as crypto from "node:crypto";
import * as http from "node:http";
import * as https from "node:https";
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
import { SecurityScanRunner } from "../src/services/security-runner";
import { DiscoveredEndpoint } from "../src/types/api";
import { SecurityScanProgress } from "../src/types/security";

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
  async readJsonFile<T>(name: string): Promise<T | undefined> {
    const raw = this.files.get(name);
    return raw ? (JSON.parse(raw) as T) : undefined;
  }
  async writeJsonFile(name: string, data: unknown): Promise<void> {
    this.files.set(name, JSON.stringify(data));
  }
}

// Compact DER builder for ephemeral localhost HTTPS self-signed cert
function derLen(n: number): Buffer {
  if (n < 128) return Buffer.from([n]);
  const bytes: number[] = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}
function derSeq(...parts: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(parts));
}
function derSet(...parts: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(parts));
}
function derInt(n: number): Buffer {
  const bytes: number[] = [];
  let v = n;
  do {
    bytes.unshift(v & 0xff);
    v >>= 8;
  } while (v > 0);
  if (bytes[0] & 0x80) bytes.unshift(0);
  return derTag(0x02, Buffer.from(bytes));
}
function derOid(bytes: number[]): Buffer {
  return derTag(0x06, Buffer.from(bytes));
}
function derUtcTime(d: Date): Buffer {
  const pad = (n: number) => String(n).padStart(2, "0");
  const str =
    String(d.getUTCFullYear()).slice(-2) +
    pad(d.getUTCMonth() + 1) +
    pad(d.getUTCDate()) +
    pad(d.getUTCHours()) +
    pad(d.getUTCMinutes()) +
    pad(d.getUTCSeconds()) +
    "Z";
  return derTag(0x17, Buffer.from(str, "ascii"));
}
function createSelfSignedLocalhostCert(): { key: string; cert: string } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  const alg = derSeq(
    derOid([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]),
    derTag(0x05, Buffer.alloc(0))
  );
  const name = derSeq(
    derSet(derSeq(derOid([0x55, 0x04, 0x03]), derTag(0x0c, Buffer.from("localhost", "utf8"))))
  );
  const now = new Date();
  const later = new Date(now.getTime() + 24 * 60 * 60 * 1000);
  const san = derSeq(
    derOid([0x55, 0x1d, 0x11]),
    derTag(
      0x04,
      derSeq(
        derTag(0x82, Buffer.from("localhost", "ascii")),
        derTag(0x87, Buffer.from([127, 0, 0, 1]))
      )
    )
  );
  const tbs = derSeq(
    derTag(0xa0, derInt(2)),
    derInt(1),
    alg,
    name,
    derSeq(derUtcTime(now), derUtcTime(later)),
    name,
    spkiDer,
    derTag(0xa3, derSeq(san))
  );
  const sig = crypto.sign("sha256", tbs, privateKey);
  const certDer = derSeq(tbs, alg, derTag(0x03, Buffer.concat([Buffer.from([0]), sig])));
  const b64 = certDer.toString("base64").match(/.{1,64}/g)!.join("\n");
  return {
    key: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    cert: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`,
  };
}

function createHarness(options?: { trusted?: boolean; confirmResult?: boolean }) {
  let trusted = options?.trusted ?? true;
  const confirmations: string[] = [];
  const securityContext: ExecutionSecurityContext = {
    isWorkspaceTrusted: () => trusted,
    confirmStateChangingRequest: async (prompt) => {
      confirmations.push(`${prompt.method} ${prompt.sanitizedTarget}`);
      return options?.confirmResult ?? false;
    },
  };
  const secretStore = new InMemorySecretStore();
  const authResolver = new AuthResolver(secretStore, "/workspace/api");
  const historyService = new RequestHistoryService(new InMemoryHistoryBackend());
  const httpExecutor = new LoopbackHttpExecutor({
    securityContext,
    authResolver,
    historyService,
  });
  const runner = new SecurityScanRunner({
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

function buildEndpoints(spec: unknown): DiscoveredEndpoint[] {
  const parsed = parseOpenApiSpecificationContent({
    content: JSON.stringify(spec),
    sourceFile: "openapi.json",
    workspaceFolder: "/workspace/api",
    appRoot: "/workspace/api",
  });
  assert.equal(parsed.success, true);
  return parsed.output.endpoints;
}

describe("Security Scan Runner (Phase 3D)", () => {
  it("orchestrates end-to-end checks, reconciles counters without numeric score, preserves manual history, and honors credential origin isolation", async () => {
    const server = http.createServer((req, res) => {
      const url = new URL(req.url || "/", "http://127.0.0.1");
      if (url.pathname === "/api/secured") {
        if (req.headers.authorization === "Bearer valid-token") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Unauthorized" }));
        return;
      }
      if (url.pathname === "/api/open") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ open: true }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    try {
      const endpoints = buildEndpoints({
        openapi: "3.0.3",
        info: { title: "Local Test API", version: "1.0.0" },
        components: { securitySchemes: { bearerAuth: { type: "http", scheme: "bearer" } } },
        paths: {
          "/api/secured": {
            get: {
              security: [{ bearerAuth: [] }],
              parameters: [
                { name: "page", in: "query", required: true, schema: { type: "integer", minimum: 1, example: 1 } },
              ],
              responses: { "200": { description: "OK" }, "401": { description: "Unauth" } },
            },
          },
          "/api/open": {
            get: {
              responses: { "200": { description: "OK" } },
            },
          },
        },
      });

      const harness = createHarness();
      // Seed manual request first to ensure history preservation
      await harness.httpExecutor.execute({
        requestId: "manual_sec_0",
        workspaceId: "/workspace/api",
        config: {
          method: "GET",
          baseUrl,
          path: "/api/open",
          pathParams: {},
          queryParams: [],
          headers: [],
          body: "",
          bodyContentType: "none",
          auth: { type: "none" },
          timeoutMs: 3000,
        },
      });

      const targetOrigin = new URL(baseUrl).origin;
      await harness.authResolver.saveSecret("bearer-default", "valid-token", targetOrigin);

      const progressEvents: SecurityScanProgress[] = [];
      const summary = await harness.runner.runScan({
        endpoints,
        options: {
          scope: "workspace",
          baseUrl,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          configuredAuth: { type: "bearer", secretKeyId: "bearer-default" },
          onProgress: (p) => progressEvents.push(p),
        },
      });

      assert.equal(summary.status, "completed");
      // Confirm NO numeric security score or grade property exists on summary
      assert.equal("score" in summary, false);
      assert.equal("grade" in summary, false);

      const c = summary.counts;
      assert.equal(
        c.passed +
          c.findings +
          c.inconclusive +
          c.untested +
          c.skipped +
          c.notApplicable +
          c.cancelled +
          c.errors,
        c.planned
      );
      assert.equal(progressEvents[progressEvents.length - 1].status, "completed");

      // Manual history entry count remained 1
      const historyAfter = await harness.historyService.loadHistory("/workspace/api");
      assert.equal(historyAfter.length, 1);
      assert.equal(historyAfter[0].id, "manual_sec_0");
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it("requires native confirmation for mutating endpoints when enabled and dispatches zero sockets when declined", async () => {
    let postHits = 0;
    const server = http.createServer((req, res) => {
      if (req.method === "POST") postHits += 1;
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "bad input" }));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    try {
      const endpoints = buildEndpoints({
        openapi: "3.0.3",
        info: { title: "Mutate API", version: "1.0.0" },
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
                      properties: { sku: { type: "string", example: "SKU-1" } },
                    },
                  },
                },
              },
              responses: { "400": { description: "Bad" } },
            },
          },
        },
      });

      const declinedHarness = createHarness({ confirmResult: false });
      const declined = await declinedHarness.runner.runScan({
        endpoints,
        options: {
          scope: "endpoint",
          baseUrl,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          categories: ["input-validation"],
          allowMutatingMethods: true,
        },
      });
      assert.equal(postHits, 0);
      assert.equal(declined.counts.cancelled, 1);
      assert.ok(
        declined.diagnostics.some((d) => d.code === "MUTATING_CONFIRMATION_DECLINED")
      );

      const approvedHarness = createHarness({ confirmResult: true });
      const approved = await approvedHarness.runner.runScan({
        endpoints,
        options: {
          scope: "endpoint",
          baseUrl,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          categories: ["input-validation"],
          allowMutatingMethods: true,
        },
      });
      assert.equal(postHits, 1);
      assert.equal(approved.counts.passed, 1);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it("enforces HTTP request budget, concurrency <= 2, cancellation, loopback policy, and Workspace Trust revocation", async () => {
    let maxActive = 0;
    let active = 0;
    let totalCalls = 0;
    const abortCtrl = new AbortController();

    const server = http.createServer((_req, res) => {
      totalCalls += 1;
      active += 1;
      maxActive = Math.max(maxActive, active);
      setTimeout(() => {
        active -= 1;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end("{}");
      }, 30);
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    try {
      const paths: Record<string, unknown> = {};
      for (let i = 0; i < 6; i++) {
        paths[`/api/ep-${i}`] = { get: { responses: { "200": { description: "OK" } } } };
      }
      const endpoints = buildEndpoints({
        openapi: "3.0.3",
        info: { title: "Many", version: "1.0.0" },
        paths,
      });

      const harness = createHarness();
      const budgeted = await harness.runner.runScan({
        endpoints,
        options: {
          scope: "workspace",
          baseUrl,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          categories: ["headers.transport-and-cors" as never].length ? ["security-headers"] : undefined,
          maxHttpRequests: 2,
          readOnlyConcurrency: 8, // must clamp <= 2
        },
      });
      assert.equal(budgeted.status, "limit-reached");
      assert.equal(budgeted.budgetTruncated, true);
      assert.equal(budgeted.httpRequestsUsed, 2);
      assert.ok(maxActive <= 2);
      assert.ok(budgeted.diagnostics.some((d) => d.code === "SCAN_LIMIT_HTTP_BUDGET"));

      // Cancellation during run
      totalCalls = 0;
      setTimeout(() => abortCtrl.abort(), 20);
      const cancelled = await harness.runner.runScan({
        endpoints,
        options: {
          scope: "workspace",
          baseUrl,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          categories: ["security-headers"],
          signal: abortCtrl.signal,
        },
      });
      assert.equal(cancelled.status, "cancelled");
      assert.ok(totalCalls < 6);

      // Untrusted workspace & non-loopback rejection
      harness.setTrusted(false);
      const untrusted = await harness.runner.runScan({
        endpoints,
        options: {
          scope: "workspace",
          baseUrl,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
        },
      });
      assert.equal(untrusted.status, "failed");
      assert.equal(untrusted.httpRequestsUsed, 0);
      assert.ok(untrusted.diagnostics.some((d) => d.code === "WORKSPACE_UNTRUSTED"));

      harness.setTrusted(true);
      const nonLoopback = await harness.runner.runScan({
        endpoints,
        options: {
          scope: "workspace",
          baseUrl: "https://api.external.example.com",
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
        },
      });
      assert.equal(nonLoopback.status, "failed");
      assert.equal(nonLoopback.httpRequestsUsed, 0);
      assert.ok(nonLoopback.diagnostics.some((d) => d.code === "UNAPPROVED_ORIGIN"));
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it("handles HTTPS TLS verification failures conservatively without disabling certificate verification", async () => {
    const { key, cert } = createSelfSignedLocalhostCert();
    const srv = https.createServer({ key, cert }, (_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const httpsBase = `https://localhost:${(srv.address() as AddressInfo).port}`;

    try {
      const endpoints = buildEndpoints({
        openapi: "3.0.3",
        info: { title: "TLS API", version: "1.0.0" },
        paths: { "/api/tls": { get: { responses: { "200": { description: "OK" } } } } },
      });

      const harness = createHarness();
      // Without trustedCa -> TLS rejection observed as contextual low finding
      const untrustedTls = await harness.runner.runScan({
        endpoints,
        options: {
          scope: "endpoint",
          baseUrl: httpsBase,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          categories: ["tls-transport"],
        },
      });
      assert.equal(untrustedTls.counts.findings, 1);
      assert.equal(untrustedTls.findings[0].evidenceCode, "TLS_VERIFICATION_FAILED");
      assert.equal(untrustedTls.findings[0].severity, "low");

      // With trustedCa -> TLS verification passes cleanly
      const trustedTls = await harness.runner.runScan({
        endpoints,
        options: {
          scope: "endpoint",
          baseUrl: httpsBase,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          categories: ["tls-transport"],
          trustedCa: cert,
        },
      });
      assert.equal(trustedTls.counts.passed, 1);
      assert.equal(trustedTls.findings.length, 0);
    } finally {
      await new Promise<void>((r) => srv.close(() => r()));
    }
  });

  it("enforces aggregate scan timeout, pre-aborted cancellation (0 requests), and credential origin isolation across localhost ports", async () => {
    let callsPreAbort = 0;
    const seenHeadersOnOtherPort: Array<string | undefined> = [];

    const slowServer = http.createServer((req, res) => {
      if (req.url === "/api/pre-abort") {
        callsPreAbort += 1;
      }
      seenHeadersOnOtherPort.push(req.headers.authorization);
      setTimeout(() => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end("{}");
      }, 80);
    });
    await new Promise<void>((r) => slowServer.listen(0, "127.0.0.1", r));
    const portBBase = `http://127.0.0.1:${(slowServer.address() as AddressInfo).port}`;

    try {
      const endpoints = buildEndpoints({
        openapi: "3.0.3",
        info: { title: "Timeout & Origin Isolation", version: "1.0.0" },
        components: { securitySchemes: { bearerAuth: { type: "http", scheme: "bearer" } } },
        paths: {
          "/api/pre-abort": {
            get: {
              security: [{ bearerAuth: [] }],
              parameters: [
                { name: "p", in: "query", required: true, schema: { type: "integer", minimum: 1 } },
              ],
              responses: { "200": { description: "OK" } },
            },
          },
        },
      });

      const harness = createHarness();
      // Save secret bound ONLY to port 3000, NOT port B
      await harness.authResolver.saveSecret(
        "bearer-default",
        "port3000-only-secret",
        "http://127.0.0.1:3000"
      );

      // Pre-aborted signal dispatches zero requests
      const preAbort = new AbortController();
      preAbort.abort();
      const preAbortSummary = await harness.runner.runScan({
        endpoints,
        options: {
          scope: "workspace",
          baseUrl: portBBase,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          configuredAuth: { type: "bearer", secretKeyId: "bearer-default" },
          signal: preAbort.signal,
        },
      });
      assert.equal(callsPreAbort, 0);
      assert.equal(preAbortSummary.status, "cancelled");

      // Aggregate timeout triggers AGGREGATE_TIMEOUT_REACHED and never leaks port 3000 secret to port B
      const timeoutSummary = await harness.runner.runScan({
        endpoints,
        options: {
          scope: "workspace",
          baseUrl: portBBase,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          configuredAuth: { type: "bearer", secretKeyId: "bearer-default" },
          aggregateTimeoutMs: 25,
        },
      });
      assert.equal(timeoutSummary.status, "cancelled");
      assert.ok(
        timeoutSummary.diagnostics.some((d) => d.code === "AGGREGATE_TIMEOUT_REACHED")
      );
      assert.equal(
        seenHeadersOnOtherPort.some((h) => h === "Bearer port3000-only-secret"),
        false
      );
    } finally {
      await new Promise<void>((r) => slowServer.close(() => r()));
    }
  });

  it("reconciles every planned check outcome including skipped mutating checks and marks not-applicable non-conclusive", async () => {
    const server = http.createServer((req, res) => {
      if (req.url === "/api/profile") {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Unauthorized" }));
        return;
      }
      if (req.url === "/api/debug-error") {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "SimulatedError at handler (virtual:10:2)" }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    try {
      const endpoints = buildEndpoints({
        openapi: "3.0.3",
        info: { title: "Reconcile API", version: "1.0.0" },
        components: {
          securitySchemes: {
            bearerAuth: { type: "http", scheme: "bearer" },
          },
        },
        paths: {
          "/api/health": {
            get: { security: [], responses: { "200": { description: "OK" } } },
          },
          "/api/profile": {
            get: { security: [{ bearerAuth: [] }], responses: { "200": { description: "OK" } } },
          },
          "/api/debug-error": {
            get: { security: [], responses: { "200": { description: "OK" } } },
          },
          "/api/echo": {
            post: {
              security: [],
              requestBody: {
                required: true,
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      required: ["message"],
                      properties: { message: { type: "string", minLength: 1 } },
                    },
                    example: { message: "hello-reqly" },
                  },
                },
              },
              responses: { "200": { description: "OK" } },
            },
          },
        },
      });

      const harness = createHarness();
      const summary = await harness.runner.runScan({
        endpoints,
        options: {
          scope: "workspace",
          baseUrl,
          workspaceId: "/workspace/api",
          workspaceFolder: "/workspace/api",
          allowMutatingMethods: false,
        },
      });

      const c = summary.counts;
      const terminalSum =
        c.passed +
        c.checksWithFindings +
        c.inconclusive +
        c.untested +
        c.skipped +
        c.notApplicable +
        c.cancelled +
        c.errors;

      assert.equal(terminalSum, c.planned);
      assert.ok(c.skipped >= 3, "Expected excluded mutating checks to be counted in skipped");
      assert.equal(
        c.applicable,
        c.planned - c.notApplicable + (summary.counts.omittedDueToLimits > 0 ? 0 : 0)
      );

      // Every not-applicable result must have conclusive === false
      const naResults = summary.results.filter((r) => r.outcome === "not-applicable");
      assert.ok(naResults.length > 0);
      assert.equal(
        naResults.every((r) => r.conclusive === false),
        true
      );
      // Skipped mutating checks must NOT inflate conclusive coverage
      assert.ok(c.conclusive < c.applicable);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });
});
