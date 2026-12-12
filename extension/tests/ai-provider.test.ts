import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import * as http from "node:http";
import * as https from "node:https";
import {
  buildGroundedFailurePrompt,
  createConsentApprovalBinding,
  validateConsentApprovalBinding,
} from "../src/services/ai-prompt-builder";
import { buildSanitizedFailureDigest } from "../src/services/ai-redactor";
import {
  AI_GEMINI_SECRET_KEY,
  AiCredentialService,
  MAX_AI_API_KEY_LENGTH,
  normalizeGeminiModelId,
  validateAiApiKeyInput,
} from "../src/services/ai-credentials";
import {
  AiHttpsRequestExecutor,
  AiTransportRequestOptions,
  GEMINI_API_HOSTNAME,
  GEMINI_API_ORIGIN,
  GEMINI_API_PORT,
  GeminiAiProvider,
  MAX_AI_REQUEST_BYTES,
  MAX_AI_RESPONSE_BYTES,
  validateGeminiDestinationUrl,
} from "../src/services/ai-provider";
import { buildScopedSecretKey, CredentialPromptProvider, SecretStore } from "../src/services/auth-resolver";
import { SecretStorageService } from "../src/services/secret-storage";

class InMemorySecretStore implements SecretStore {
  public readonly map = new Map<string, string>();
  async getSecret(k: string): Promise<string | undefined> {
    return this.map.get(k);
  }
  async setSecret(k: string, v: string): Promise<void> {
    this.map.set(k, v);
  }
  async deleteSecret(k: string): Promise<void> {
    this.map.delete(k);
  }
}

describe("AI Credential Management & Namespace Isolation (Phase 4B)", () => {
  it("saves, retrieves, replaces, deletes, and isolates BYOK keys without network calls or raw leakage", async () => {
    const rawVscodeSecrets = new Map<string, string>();
    const secretStorageService = new SecretStorageService({
      get: async (k: string) => rawVscodeSecrets.get(k),
      store: async (k: string, v: string) => {
        rawVscodeSecrets.set(k, v);
      },
      delete: async (k: string) => {
        rawVscodeSecrets.delete(k);
      },
      onDidChange: () => ({ dispose() {} }),
    } as never);

    let invalidations = 0;
    const credService = new AiCredentialService(secretStorageService, () => {
      invalidations += 1;
    });

    // Provider does zero network requests on construction or credential updates
    let networkCalls = 0;
    const provider = new GeminiAiProvider({
      credentialService: credService,
      securityContext: { isWorkspaceTrusted: () => true },
      transportOverride: async () => {
        networkCalls += 1;
        return { statusCode: 200, headers: {}, bodyBuffer: Buffer.from("{}") };
      },
    });
    assert.ok(provider);

    await credService.saveApiKey("  AIzaDummyKey_1234567890  ");
    assert.equal(networkCalls, 0);
    assert.equal(await credService.hasApiKey("gemini"), true);
    assert.equal(await credService.getApiKey("gemini"), "AIzaDummyKey_1234567890");

    // Namespace qualified once ("reqly.ai.gemini.apiKey"), never duplicated, separate from target API creds
    assert.equal(rawVscodeSecrets.has(`reqly.${AI_GEMINI_SECRET_KEY}`), true);
    assert.equal(rawVscodeSecrets.has(`reqly.reqly.${AI_GEMINI_SECRET_KEY}`), false);
    const apiTargetKey = buildScopedSecretKey("file:///ws", "bearer-default", "http://localhost:4000");
    assert.notEqual(AI_GEMINI_SECRET_KEY, apiTargetKey);

    // Status object never exposes raw API key
    credService.markModelVerification("gemini", "verified", {
      verifiedAt: "2026-12-13T00:00:00Z",
    });
    const status = await credService.getProviderStatus("gemini");
    assert.equal(status.hasApiKey, true);
    assert.equal(status.modelStatus, "verified");
    assert.equal(JSON.stringify(status).includes("AIzaDummyKey"), false);

    // Replacing key invalidates existing model verification without making network requests
    await credService.saveApiKey("AIzaDummyKey_REPLACED_999");
    assert.equal(networkCalls, 0);
    assert.equal((await credService.getProviderStatus("gemini")).modelStatus, "unverified");
    assert.ok(invalidations >= 2);

    // Cancelled interactive prompt preserves existing key
    const cancelledPrompt: CredentialPromptProvider = {
      async promptForSecret() {
        return undefined;
      },
    };
    const cancelRes = await credService.configureApiKeyInteractive(cancelledPrompt, {
      mode: "replace",
    });
    assert.deepEqual(cancelRes, { status: "cancelled", preserved: true });
    assert.equal(await credService.getApiKey("gemini"), "AIzaDummyKey_REPLACED_999");

    // Empty / whitespace / control-char / oversized credentials are rejected and preserve existing key
    assert.equal(validateAiApiKeyInput("").valid, false);
    assert.equal(validateAiApiKeyInput("   \t\n  ").valid, false);
    assert.equal(validateAiApiKeyInput("key\nwith-newline").valid, false);
    assert.equal(validateAiApiKeyInput("a".repeat(MAX_AI_API_KEY_LENGTH + 1)).valid, false);

    const invalidInteractive: CredentialPromptProvider = {
      async promptForSecret() {
        return "   ";
      },
    };
    const invalidRes = await credService.configureApiKeyInteractive(invalidInteractive);
    assert.equal(invalidRes.status, "invalid");
    if (invalidRes.status === "invalid") {
      assert.equal(invalidRes.preserved, true);
    }
    assert.equal(await credService.getApiKey("gemini"), "AIzaDummyKey_REPLACED_999");

    // Delete clears key and invalidates verification
    credService.markModelVerification("gemini", "verified", {
      verifiedAt: "2026-12-13T00:00:00Z",
    });
    await credService.deleteApiKey("gemini");
    assert.equal(await credService.hasApiKey("gemini"), false);
    assert.equal((await credService.getProviderStatus("gemini")).modelStatus, "unverified");
  });

  it("Credential replacement invalidates consent revision", async () => {
    const store = new InMemorySecretStore();
    const credService = new AiCredentialService(store);
    await credService.saveApiKey("AIzaDummyKey_ORIGINAL_123456");

    const revBefore = credService.getCredentialRevision("gemini");
    const statusBefore = await credService.getProviderStatus("gemini");
    assert.equal(statusBefore.credentialRevision, revBefore);

    const digestRes = buildSanitizedFailureDigest({
      kind: "manual-response",
      snapshot: {
        snapshotId: "snap_consent_1",
        capturedAt: "2026-12-13T00:00:00Z",
        method: "GET",
        pathTemplate: "/api/items",
        status: 500,
        latencyMs: 12,
        sizeBytes: 64,
        truncated: false,
      },
    });
    assert.equal(digestRes.ok, true);
    if (!digestRes.ok) return;
    const promptRes = buildGroundedFailurePrompt(digestRes.digest);
    assert.equal(promptRes.ok, true);
    if (!promptRes.ok) return;

    const nowMs = Date.UTC(2026, 11, 13, 0, 0, 0);
    const bindingRes = createConsentApprovalBinding({
      promptPackage: promptRes.promptPackage,
      provider: "gemini",
      model: "gemini-2.5-flash",
      credentialRevision: revBefore,
      target: { targetKind: "manual-response", targetId: "snap_consent_1" },
      workspaceScope: "file:///workspace-a",
      nowMs,
      ttlMs: 120_000,
    });
    assert.equal(bindingRes.ok, true);
    if (!bindingRes.ok) return;

    // Replacing key (even via interactive prompt) rotates revision and invalidates old consent
    await credService.saveApiKey("AIzaDummyKey_NEW_999999");
    const revAfterSave = credService.getCredentialRevision("gemini");
    assert.notEqual(revAfterSave, revBefore);

    assert.equal(
      validateConsentApprovalBinding(bindingRes.binding, {
        digestFingerprint: promptRes.promptPackage.digestFingerprint,
        promptSchemaVersion: promptRes.promptPackage.promptSchemaVersion,
        provider: "gemini",
        model: "gemini-2.5-flash",
        credentialRevision: revAfterSave,
        target: { targetKind: "manual-response", targetId: "snap_consent_1" },
        workspaceScope: "file:///workspace-a",
        nowMs: nowMs + 1000,
      }).valid,
      false
    );

    // Changing model, target, workspace, or letting TTL expire also invalidates prior consent
    assert.equal(
      validateConsentApprovalBinding(bindingRes.binding, {
        digestFingerprint: promptRes.promptPackage.digestFingerprint,
        promptSchemaVersion: promptRes.promptPackage.promptSchemaVersion,
        provider: "gemini",
        model: "gemini-2.5-pro",
        credentialRevision: revBefore,
        target: { targetKind: "manual-response", targetId: "snap_consent_1" },
        workspaceScope: "file:///workspace-a",
        nowMs: nowMs + 1000,
      }).valid,
      false
    );
    assert.equal(
      validateConsentApprovalBinding(bindingRes.binding, {
        digestFingerprint: promptRes.promptPackage.digestFingerprint,
        promptSchemaVersion: promptRes.promptPackage.promptSchemaVersion,
        provider: "gemini",
        model: "gemini-2.5-flash",
        credentialRevision: revBefore,
        target: { targetKind: "manual-response", targetId: "snap_consent_2" },
        workspaceScope: "file:///workspace-a",
        nowMs: nowMs + 1000,
      }).valid,
      false
    );
    assert.equal(
      validateConsentApprovalBinding(bindingRes.binding, {
        digestFingerprint: promptRes.promptPackage.digestFingerprint,
        promptSchemaVersion: promptRes.promptPackage.promptSchemaVersion,
        provider: "gemini",
        model: "gemini-2.5-flash",
        credentialRevision: revBefore,
        target: { targetKind: "manual-response", targetId: "snap_consent_1" },
        workspaceScope: "file:///workspace-b",
        nowMs: nowMs + 1000,
      }).valid,
      false
    );
    assert.equal(
      validateConsentApprovalBinding(bindingRes.binding, {
        digestFingerprint: promptRes.promptPackage.digestFingerprint,
        promptSchemaVersion: promptRes.promptPackage.promptSchemaVersion,
        provider: "gemini",
        model: "gemini-2.5-flash",
        credentialRevision: revBefore,
        target: { targetKind: "manual-response", targetId: "snap_consent_1" },
        workspaceScope: "file:///workspace-a",
        nowMs: nowMs + 125_000,
      }).valid,
      false
    );
  });

  it("Credential deletion invalidates consent revision", async () => {
    const store = new InMemorySecretStore();
    const credService = new AiCredentialService(store);
    await credService.saveApiKey("AIzaDummyKey_FOR_DELETION_TEST");
    const revBeforeDelete = credService.getCredentialRevision("gemini");

    const digestRes = buildSanitizedFailureDigest({
      kind: "manual-response",
      snapshot: {
        snapshotId: "snap_del_1",
        capturedAt: "2026-12-13T00:00:00Z",
        method: "GET",
        pathTemplate: "/api/items",
        status: 500,
        latencyMs: 12,
        sizeBytes: 64,
        truncated: false,
      },
    });
    assert.equal(digestRes.ok, true);
    if (!digestRes.ok) return;
    const promptRes = buildGroundedFailurePrompt(digestRes.digest);
    assert.equal(promptRes.ok, true);
    if (!promptRes.ok) return;

    const nowMs = Date.UTC(2026, 11, 13, 0, 0, 0);
    const bindingRes = createConsentApprovalBinding({
      promptPackage: promptRes.promptPackage,
      provider: "gemini",
      model: "gemini-2.5-flash",
      credentialRevision: revBeforeDelete,
      target: { targetKind: "manual-response", targetId: "snap_del_1" },
      workspaceScope: "file:///workspace-a",
      nowMs,
    });
    assert.equal(bindingRes.ok, true);
    if (!bindingRes.ok) return;

    await credService.deleteApiKey("gemini");
    const revAfterDelete = credService.getCredentialRevision("gemini");
    assert.notEqual(revAfterDelete, revBeforeDelete);
    assert.equal(
      validateConsentApprovalBinding(bindingRes.binding, {
        digestFingerprint: promptRes.promptPackage.digestFingerprint,
        promptSchemaVersion: promptRes.promptPackage.promptSchemaVersion,
        provider: "gemini",
        model: "gemini-2.5-flash",
        credentialRevision: revAfterDelete,
        target: { targetKind: "manual-response", targetId: "snap_del_1" },
        workspaceScope: "file:///workspace-a",
        nowMs: nowMs + 1000,
      }).valid,
      false
    );
  });

  it("No raw credential or credential-derived hash in approval metadata", async () => {
    const store = new InMemorySecretStore();
    const credService = new AiCredentialService(store);
    const rawKey = "AIzaDummySecretKey_NEVER_HASH_OR_EXPOSE_7890";
    const keySha256 = createHash("sha256").update(rawKey).digest("hex");

    await credService.saveApiKey(rawKey);
    const rev1 = credService.getCredentialRevision("gemini");
    const status = await credService.getProviderStatus("gemini");

    // Re-saving the exact same credential still produces a distinct non-deterministic revision
    await credService.saveApiKey(rawKey);
    const rev2 = credService.getCredentialRevision("gemini");
    assert.notEqual(rev1, rev2);

    const metadataDump = JSON.stringify({ rev1, rev2, status });
    assert.equal(metadataDump.includes(rawKey), false);
    assert.equal(metadataDump.includes("AIzaDummySecretKey"), false);
    assert.equal(metadataDump.includes(keySha256), false);
    assert.equal(metadataDump.includes(keySha256.slice(0, 16)), false);
  });
});

describe("Gemini AI Provider Transport, Discovery & Errors (Phase 4B)", () => {
  it("enforces destination allowlist, strict model normalization, and rejects traversal/query smuggling", () => {
    assert.equal(
      validateGeminiDestinationUrl(`${GEMINI_API_ORIGIN}/v1beta/models/gemini-2.5-flash:generateContent`).valid,
      true
    );
    for (const badUrl of [
      "http://generativelanguage.googleapis.com/v1beta/models",
      "https://generativelanguage.googleapis.com:8443/v1beta/models",
      "https://generativelanguage.googleapis.com.evil.com/v1beta/models",
      "https://user:pass@generativelanguage.googleapis.com/v1beta/models",
      "https://generativelanguage.googleapis.com/v1beta/models?key=secret",
      "https://generativelanguage.googleapis.com/v1beta/models/../other",
      "https://generativelanguage.googleapis.com/v1beta/models/%2e%2e/secret",
      "https://generativelanguage.googleapis.com/v1beta/models#frag",
      "https://localhost:3000/api/health",
    ]) {
      assert.equal(
        validateGeminiDestinationUrl(badUrl).valid,
        false,
        `Expected ${badUrl} to be rejected`
      );
    }

    assert.deepEqual(normalizeGeminiModelId("models/gemini-2.5-flash"), {
      valid: true,
      modelId: "gemini-2.5-flash",
    });
    for (const badModel of [
      "",
      "../secret",
      "gemini/extra",
      "gemini?key=123",
      "gemini#frag",
      "gemini\\path",
      "gemini%2fbad",
    ]) {
      assert.equal(
        normalizeGeminiModelId(badModel).valid,
        false,
        `Expected invalid model "${badModel}" to be rejected`
      );
    }
  });

  it("uses fixed HTTPS destination, x-goog-api-key header, strict TLS options, and structured generation", async () => {
    const store = new InMemorySecretStore();
    const creds = new AiCredentialService(store);
    await creds.saveApiKey("AIzaTestSecretKey_ABC123");

    const capturedRequests: AiTransportRequestOptions[] = [];
    const mockTransport: AiHttpsRequestExecutor = async (opts, body) => {
      capturedRequests.push(opts);
      assert.equal(opts.protocol, "https:");
      assert.equal(opts.hostname, GEMINI_API_HOSTNAME);
      assert.equal(opts.port, GEMINI_API_PORT);
      assert.equal(opts.rejectUnauthorized, true);
      assert.equal(opts.servername, GEMINI_API_HOSTNAME);
      assert.equal(opts.agent, false);
      assert.equal(opts.headers["x-goog-api-key"], "AIzaTestSecretKey_ABC123");
      assert.equal(opts.path.includes("AIzaTestSecretKey"), false);
      assert.equal(opts.path.includes("key="), false);
      assert.ok(body && body.length > 0);

      return {
        statusCode: 200,
        headers: { "content-type": "application/json" },
        bodyBuffer: Buffer.from(
          JSON.stringify({
            candidates: [
              {
                finishReason: "STOP",
                content: { parts: [{ text: '{"summary":"ok"}' }] },
              },
            ],
            usageMetadata: { promptTokenCount: 10, candidatesTokenCount: 5, totalTokenCount: 15 },
          })
        ),
      };
    };

    const provider = new GeminiAiProvider({
      credentialService: creds,
      securityContext: { isWorkspaceTrusted: () => true },
      transportOverride: mockTransport,
    });

    const genRes = await provider.generateContent({
      model: "models/gemini-2.5-flash",
      systemInstruction: "Diagnose failures.",
      prompt: "Endpoint GET /api/health failed with 500.",
      responseMimeType: "application/json",
    });

    assert.equal(genRes.ok, true);
    if (genRes.ok) {
      assert.equal(genRes.response.model, "gemini-2.5-flash");
      assert.equal(genRes.response.text, '{"summary":"ok"}');
      assert.equal(genRes.response.usageMetadata?.totalTokenCount, 15);
    }
    assert.equal(capturedRequests.length, 1);
    assert.equal(capturedRequests[0].path, "/v1beta/models/gemini-2.5-flash:generateContent");
  });

  it("enforces response size, header count, encoding, redirect blocking, cancellation, and timeout cleanup via native request wrapper", async () => {
    const store = new InMemorySecretStore();
    const creds = new AiCredentialService(store);
    await creds.saveApiKey("AIzaNativeStreamKey_001");

    // Helper building mock https.request ClientRequest + IncomingMessage streams
    const buildMockHttps = (
      behavior: (req: EventEmitter & { destroy: () => void; write: () => void; end: () => void }, cb: (res: http.IncomingMessage) => void) => void
    ): typeof https.request => {
      return ((_opts: unknown, cb: (res: http.IncomingMessage) => void) => {
        const req = new EventEmitter() as EventEmitter & {
          destroyed: boolean;
          destroy: () => void;
          write: () => void;
          end: () => void;
        };
        req.destroyed = false;
        req.destroy = () => {
          req.destroyed = true;
        };
        req.write = () => {};
        req.end = () => behavior(req, cb);
        return req as unknown as http.ClientRequest;
      }) as unknown as typeof https.request;
    };

    const trustedContext = { isWorkspaceTrusted: () => true };

    // 1. Redirect 302 rejected cleanly
    let destroyedOnRedirect = false;
    const redirectProvider = new GeminiAiProvider({
      credentialService: creds,
      securityContext: trustedContext,
      httpsRequestOverride: buildMockHttps((_req, cb) => {
        const res = new EventEmitter() as http.IncomingMessage;
        res.statusCode = 302;
        res.headers = { location: "https://evil.example/steal-key" };
        res.destroy = () => {
          destroyedOnRedirect = true;
          return res;
        };
        cb(res);
      }),
    });
    const r302 = await redirectProvider.verifyModel("gemini-2.5-flash");
    assert.equal(r302.status, "unverified");
    assert.equal(r302.error?.code, "AI_PROVIDER_UNAVAILABLE");
    assert.equal(destroyedOnRedirect, true);

    // 2. Unsupported content-encoding rejected
    const gzipProvider = new GeminiAiProvider({
      credentialService: creds,
      securityContext: trustedContext,
      httpsRequestOverride: buildMockHttps((_req, cb) => {
        const res = new EventEmitter() as http.IncomingMessage;
        res.statusCode = 200;
        res.headers = { "content-encoding": "gzip" };
        res.destroy = () => res;
        cb(res);
      }),
    });
    const rGzip = await gzipProvider.generateContent({
      model: "gemini-2.5-flash",
      systemInstruction: "sys",
      prompt: "test",
    });
    assert.equal(rGzip.ok, false);
    if (!rGzip.ok) assert.equal(rGzip.error.code, "AI_MALFORMED_RESPONSE");

    // 3. Oversized response (> 512 KiB) aborted cleanly
    const hugeProvider = new GeminiAiProvider({
      credentialService: creds,
      securityContext: trustedContext,
      httpsRequestOverride: buildMockHttps((_req, cb) => {
        const res = new EventEmitter() as http.IncomingMessage;
        res.statusCode = 200;
        res.headers = { "content-type": "application/json" };
        res.destroy = () => res;
        cb(res);
        res.emit("data", Buffer.alloc(MAX_AI_RESPONSE_BYTES + 64, "a"));
      }),
    });
    const rHuge = await hugeProvider.generateContent({
      model: "gemini-2.5-flash",
      systemInstruction: "sys",
      prompt: "test",
    });
    assert.equal(rHuge.ok, false);
    if (!rHuge.ok) assert.equal(rHuge.error.code, "AI_RESPONSE_TOO_LARGE");

    // 4. Too many response headers (> 64) rejected cleanly
    const manyHeadersProvider = new GeminiAiProvider({
      credentialService: creds,
      securityContext: trustedContext,
      httpsRequestOverride: buildMockHttps((_req, cb) => {
        const headers: Record<string, string> = {};
        for (let i = 0; i < 70; i++) headers[`x-h-${i}`] = "1";
        const res = new EventEmitter() as http.IncomingMessage;
        res.statusCode = 200;
        res.headers = headers;
        res.destroy = () => res;
        cb(res);
      }),
    });
    const rHeaders = await manyHeadersProvider.listModels();
    assert.equal(rHeaders.ok, false);
    if (!rHeaders.ok) assert.equal(rHeaders.error.code, "AI_MALFORMED_RESPONSE");

    // 5. Cancellation before & during dispatch + timeout cleanup
    let destroyedDuringCancel = false;
    const hangingProvider = new GeminiAiProvider({
      credentialService: creds,
      securityContext: trustedContext,
      httpsRequestOverride: buildMockHttps((req) => {
        const origDestroy = req.destroy;
        req.destroy = () => {
          destroyedDuringCancel = true;
          origDestroy();
        };
      }),
    });

    const preAborted = new AbortController();
    preAborted.abort();
    const rPreCancel = await hangingProvider.listModels({ signal: preAborted.signal });
    assert.equal(rPreCancel.ok, false);
    if (!rPreCancel.ok) assert.equal(rPreCancel.error.code, "AI_CANCELLED");

    const activeAbort = new AbortController();
    setTimeout(() => activeAbort.abort(), 20);
    const rMidCancel = await hangingProvider.listModels({ signal: activeAbort.signal });
    assert.equal(rMidCancel.ok, false);
    if (!rMidCancel.ok) assert.equal(rMidCancel.error.code, "AI_CANCELLED");
    assert.equal(destroyedDuringCancel, true);

    const rTimeout = await hangingProvider.listModels({ timeoutMs: 30 });
    assert.equal(rTimeout.ok, false);
    if (!rTimeout.ok) assert.equal(rTimeout.error.code, "AI_TIMEOUT");

    // 6. Oversized request payload blocked before dispatch
    const rHugeReq = await hangingProvider.generateContent({
      model: "gemini-2.5-flash",
      systemInstruction: "sys",
      prompt: "x".repeat(25_000),
    });
    assert.equal(rHugeReq.ok, false);
    if (!rHugeReq.ok) assert.equal(rHugeReq.error.code, "AI_MALFORMED_RESPONSE");
    assert.ok(MAX_AI_REQUEST_BYTES > 0);
  });

  it("discovers models safely across bounded pages, filters capabilities, and never auto-switches selected model", async () => {
    const store = new InMemorySecretStore();
    const creds = new AiCredentialService(store);
    await creds.saveApiKey("AIzaModelsKey_001");
    creds.setSelectedModel("gemini", "gemini-2.5-flash");

    let pageCalls = 0;
    const provider = new GeminiAiProvider({
      credentialService: creds,
      securityContext: { isWorkspaceTrusted: () => true },
      transportOverride: async (opts) => {
        pageCalls += 1;
        if (opts.path.includes("pageToken=tok2")) {
          return {
            statusCode: 200,
            headers: {},
            bodyBuffer: Buffer.from(
              JSON.stringify({
                models: [
                  {
                    name: "models/gemini-2.5-pro",
                    displayName: "Gemini 2.5 Pro",
                    supportedGenerationMethods: ["generateContent"],
                  },
                  {
                    name: "models/../traversal-attempt",
                    supportedGenerationMethods: ["generateContent"],
                  },
                ],
                nextPageToken: "tok2", // circular token must terminate cleanly
              })
            ),
          };
        }
        if (opts.path === "/v1beta/models/text-embedding-004") {
          return {
            statusCode: 200,
            headers: {},
            bodyBuffer: Buffer.from(
              JSON.stringify({
                name: "models/text-embedding-004",
                supportedGenerationMethods: ["embedContent"],
              })
            ),
          };
        }
        return {
          statusCode: 200,
          headers: {},
          bodyBuffer: Buffer.from(
            JSON.stringify({
              models: [
                {
                  name: "models/gemini-2.5-flash",
                  displayName: "Gemini 2.5 Flash",
                  supportedGenerationMethods: ["generateContent"],
                  inputTokenLimit: 1000000,
                },
                {
                  name: "models/text-embedding-004",
                  displayName: "Embedding",
                  supportedGenerationMethods: ["embedContent"],
                },
              ],
              nextPageToken: "tok2",
            })
          ),
        };
      },
    });

    const listRes = await provider.listModels();
    assert.equal(listRes.ok, true);
    assert.equal(pageCalls, 2);
    if (listRes.ok) {
      assert.deepEqual(
        listRes.models.map((m) => m.id),
        ["gemini-2.5-flash", "gemini-2.5-pro"]
      );
      assert.equal(listRes.models[0].metadataVerifiedOnly, true);
    }

    // Verifying another model does NOT switch the user's selected model
    const embedVer = await provider.verifyModel("text-embedding-004");
    assert.equal(embedVer.status, "invalid");
    assert.equal(embedVer.error?.code, "AI_MODEL_UNSUPPORTED");
    assert.equal(creds.getSelectedModel("gemini"), "gemini-2.5-flash");
  });

  it("classifies missing keys, HTTP 400/401/403/404/429/503, TLS/network failures, and redacts sensitive messages", async () => {
    const store = new InMemorySecretStore();
    const creds = new AiCredentialService(store);

    // Missing securityContext must fail closed (never silently authorize external requests)
    const missingContext = new GeminiAiProvider({ credentialService: creds });
    const rMissingCtx = await missingContext.listModels();
    assert.equal(rMissingCtx.ok, false);
    if (!rMissingCtx.ok) assert.equal(rMissingCtx.error.code, "AI_ACCESS_DENIED");

    // Untrusted workspace blocked
    const untrusted = new GeminiAiProvider({
      credentialService: creds,
      securityContext: { isWorkspaceTrusted: () => false },
    });
    const rUntrusted = await untrusted.listModels();
    assert.equal(rUntrusted.ok, false);
    if (!rUntrusted.ok) assert.equal(rUntrusted.error.code, "AI_ACCESS_DENIED");

    // Missing key
    const baseProvider = new GeminiAiProvider({
      credentialService: creds,
      securityContext: { isWorkspaceTrusted: () => true },
    });
    const rMissing = await baseProvider.listModels();
    assert.equal(rMissing.ok, false);
    if (!rMissing.ok) assert.equal(rMissing.error.code, "AI_KEY_MISSING");

    const secretToken = "AIzaSuperSecretLeakedInProviderMsg_9999";
    await creds.saveApiKey(secretToken);

    const runErrorCase = async (
      statusCode: number,
      body: unknown,
      headers: Record<string, string> = {}
    ) => {
      const p = new GeminiAiProvider({
        credentialService: creds,
        securityContext: { isWorkspaceTrusted: () => true },
        transportOverride: async () => ({
          statusCode,
          headers,
          bodyBuffer: Buffer.from(typeof body === "string" ? body : JSON.stringify(body)),
        }),
      });
      const res = await p.generateContent({
        model: "gemini-2.5-flash",
        systemInstruction: "sys",
        prompt: "hi",
      });
      assert.equal(res.ok, false);
      if (!res.ok) {
        assert.equal(res.error.message.includes(secretToken), false);
        return res.error;
      }
      throw new Error("unreachable");
    };

    const e400Key = await runErrorCase(400, {
      error: { details: [{ reason: "API_KEY_INVALID" }], message: `Bad key ${secretToken}` },
    });
    assert.equal(e400Key.code, "AI_KEY_INVALID");

    const e401 = await runErrorCase(401, { error: { message: "Unauthorized" } });
    assert.equal(e401.code, "AI_KEY_INVALID");

    // Generic 403 -> AI_ACCESS_DENIED (NOT blanket AI_KEY_INVALID)
    const e403Access = await runErrorCase(403, { error: { message: "Generative Language API disabled for project" } });
    assert.equal(e403Access.code, "AI_ACCESS_DENIED");

    // Explicit invalid-key 403 -> AI_KEY_INVALID
    const e403Invalid = await runErrorCase(403, { error: { details: [{ reason: "API_KEY_INVALID" }] } });
    assert.equal(e403Invalid.code, "AI_KEY_INVALID");

    const e404 = await runErrorCase(404, { error: { message: "Model not found" } });
    assert.equal(e404.code, "AI_MODEL_UNSUPPORTED");

    // 429 transient rate limit vs quota exhausted + Retry-After
    const e429Rate = await runErrorCase(
      429,
      { error: { status: "RESOURCE_EXHAUSTED", details: [{ reason: "RATE_LIMIT_EXCEEDED" }], message: "Too many requests" } },
      { "retry-after": "12" }
    );
    assert.equal(e429Rate.code, "AI_RATE_LIMITED");
    assert.equal(e429Rate.retryAfterSeconds, 12);
    assert.equal(e429Rate.retryable, true);

    const e429Quota = await runErrorCase(429, {
      error: { status: "RESOURCE_EXHAUSTED", message: "You exceeded your current quota, limit: 0." },
    });
    assert.equal(e429Quota.code, "AI_QUOTA_EXHAUSTED");
    assert.equal(e429Quota.retryable, false);

    const e503 = await runErrorCase(503, { error: { message: "Service overloaded" } });
    assert.equal(e503.code, "AI_PROVIDER_UNAVAILABLE");
    assert.equal(e503.retryable, true);

    const eMalformed = await runErrorCase(200, "{not-valid-json");
    assert.equal(eMalformed.code, "AI_MALFORMED_RESPONSE");

    // TLS error & DNS network failure
    const tlsProvider = new GeminiAiProvider({
      credentialService: creds,
      securityContext: { isWorkspaceTrusted: () => true },
      transportOverride: async () => {
        const e = new Error("bad cert") as Error & { code?: string };
        e.code = "UNABLE_TO_VERIFY_LEAF_SIGNATURE";
        throw e;
      },
    });
    const rTls = await tlsProvider.listModels();
    assert.equal(rTls.ok, false);
    if (!rTls.ok) {
      assert.equal(rTls.error.code, "AI_NETWORK_ERROR");
      assert.equal(rTls.error.retryable, false);
    }

    const netProvider = new GeminiAiProvider({
      credentialService: creds,
      securityContext: { isWorkspaceTrusted: () => true },
      transportOverride: async () => {
        const e = new Error(`connect ENOTFOUND ${secretToken}`) as Error & { code?: string };
        e.code = "ENOTFOUND";
        throw e;
      },
    });
    const rNet = await netProvider.listModels();
    assert.equal(rNet.ok, false);
    if (!rNet.ok) {
      assert.equal(rNet.error.code, "AI_NETWORK_ERROR");
      assert.equal(rNet.error.retryable, true);
      assert.equal(rNet.error.message.includes(secretToken), false);
    }
  });
});
