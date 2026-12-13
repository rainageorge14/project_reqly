import assert from "node:assert";
import { EventEmitter } from "node:events";
import type * as http from "node:http";
import type * as https from "node:https";
import { randomBytes } from "node:crypto";
import { NextRequest } from "next/server";
import {
  DEFAULT_REQUEST_TIMEOUT_MS,
  MAX_RESPONSE_SIZE_BYTES,
  validateTargetUrl,
  validateRedirectUrlSyntax,
  evaluateHttpMethodPolicy,
  sanitizeErrorMessage,
  sanitizeUrlForDisplay,
} from "../lib/api-testing/security";
import {
  decryptHeadersForServerExecution,
  decryptQueryParamsForServerExecution,
  decryptTargetCredential,
  encryptSensitiveHeadersForStorage,
  encryptSensitiveQueryParamsForStorage,
  encryptTargetCredential,
  isEncryptedCredentialEnvelope,
  maskHeadersForClient,
  maskQueryParamsForClient,
  mergeHeadersPreservingMasked,
  mergeQueryParamsPreservingMasked,
} from "../lib/api-testing/credential-crypto";
import {
  executeSafeOutboundHttp,
  OutboundRequestFactory,
  resolveAndValidateHostname,
} from "../lib/api-testing/outbound-http";
import { executeSingleTestCase } from "../lib/api-testing/executor";
import { checkErrorDisclosure } from "../lib/security/security-checks";
import { migrateTestCaseRecordCredentials } from "../lib/services/credential-migration";
import { enrichTestCase } from "../lib/services/test-case";
import { convertRunExportToCsv } from "../lib/services/report-export";
import { computeTestRunComparison } from "../lib/services/test-run-comparison";
import { sanitizeFailuresForAi } from "../lib/ai/failure-analysis-redactor";
import {
  resolveSessionSecretKey,
  verifySessionJwt,
} from "../lib/session-jwt";
import { createSessionToken, verifySessionToken } from "../lib/auth";
import { proxy } from "../proxy";

function createMockRequestFactory(
  handler: (
    protocol: "http:" | "https:",
    options: http.RequestOptions & https.RequestOptions,
    emitResponse: (res: {
      statusCode: number;
      headers: Record<string, string>;
      chunks?: Buffer[];
      delayChunkMs?: number;
      neverEnd?: boolean;
    }) => void,
    req: EventEmitter & { destroyed: boolean }
  ) => void
): {
  factory: OutboundRequestFactory;
  capturedOptions: Array<http.RequestOptions & https.RequestOptions>;
} {
  const capturedOptions: Array<http.RequestOptions & https.RequestOptions> = [];

  const factory: OutboundRequestFactory = (protocol, options, callback) => {
    capturedOptions.push(options);
    const req = new EventEmitter() as http.ClientRequest & {
      destroyed: boolean;
      ended: boolean;
    };
    req.destroyed = false;
    req.write = () => true;
    req.destroy = ((err?: Error) => {
      req.destroyed = true;
      if (err) {
        queueMicrotask(() => req.emit("error", err));
      }
      return req;
    }) as typeof req.destroy;
    req.end = (() => {
      handler(
        protocol,
        options,
        (spec) => {
          const res = new EventEmitter() as http.IncomingMessage & {
            destroyed: boolean;
          };
          res.statusCode = spec.statusCode;
          res.headers = spec.headers;
          res.destroyed = false;
          res.destroy = (() => {
            res.destroyed = true;
            return res;
          }) as typeof res.destroy;

          callback(res);

          if (!spec.neverEnd) {
            const chunks = spec.chunks ?? [];
            const delay = spec.delayChunkMs ?? 0;
            if (delay > 0) {
              setTimeout(() => {
                if (res.destroyed || req.destroyed) return;
                for (const c of chunks) {
                  if (res.destroyed || req.destroyed) return;
                  res.emit("data", c);
                }
                if (!res.destroyed && !req.destroyed) res.emit("end");
              }, delay);
            } else {
              queueMicrotask(() => {
                for (const c of chunks) {
                  if (res.destroyed || req.destroyed) return;
                  res.emit("data", c);
                }
                if (!res.destroyed && !req.destroyed) res.emit("end");
              });
            }
          }
        },
        req
      );
      return req;
    }) as typeof req.end;

    return req;
  };

  return { factory, capturedOptions };
}

export async function runOutboundSecurityTests(): Promise<void> {
  console.log("==================================================");
  console.log("RUNNING OUTBOUND REQUEST SECURITY SUITE (TASK 2)");
  console.log("==================================================");

  let passed = 0;
  let failed = 0;

  async function test(name: string, fn: () => Promise<void> | void) {
    try {
      await fn();
      console.log(`✔ [PASS] ${name}`);
      passed++;
    } catch (err) {
      console.error(`✖ [FAIL] ${name}`);
      console.error("  Error:", err);
      failed++;
    }
  }

  await test(
    "1. SSRF blocks RFC1918 private IPv4 ranges (10/8, 172.16/12, 192.168/16), CGNAT, and reserved CIDRs",
    () => {
      for (const blocked of [
        "http://10.0.0.1/admin",
        "http://172.16.0.10/internal",
        "http://172.31.255.1/internal",
        "http://192.168.1.1/router",
        "http://100.64.0.1/cgnat",
        "http://0.0.0.0/zero",
        "http://224.0.0.1/multicast",
        "http://255.255.255.255/broadcast",
      ]) {
        assert.strictEqual(
          validateTargetUrl(blocked).valid,
          false,
          `Expected ${blocked} to be blocked`
        );
      }
      assert.strictEqual(validateTargetUrl("https://172.32.0.1/public").valid, true);
    }
  );

  await test(
    "2. SSRF blocks localhost, all 127.0.0.0/8 loopbacks, internal aliases, and IPv6 loopback/unspecified",
    () => {
      for (const blocked of [
        "http://localhost:3000/api",
        "http://api.localhost/test",
        "http://127.0.0.1:8080/health",
        "http://127.10.20.30/loop",
        "http://[::1]:3000/api",
        "http://[::]/unspecified",
        "http://redis.local/keys",
        "http://internal-service/v1",
      ]) {
        assert.strictEqual(
          validateTargetUrl(blocked).valid,
          false,
          `Expected ${blocked} to be blocked`
        );
      }
    }
  );

  await test(
    "3. SSRF blocks IPv4-mapped IPv6 addresses (::ffff:127.0.0.1, hex mapped, metadata) and IPv6 ULA",
    () => {
      for (const blocked of [
        "http://[::ffff:127.0.0.1]/admin",
        "http://[::ffff:7f00:1]/admin",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[::ffff:10.0.0.5]/internal",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[fc00::1]/private-ula",
      ]) {
        assert.strictEqual(
          validateTargetUrl(blocked).valid,
          false,
          `Expected ${blocked} to be blocked`
        );
      }
    }
  );

  await test(
    "4. SSRF rejects unsupported protocols and embedded URL username/password credentials",
    () => {
      assert.strictEqual(validateTargetUrl("gopher://example.com").valid, false);
      assert.strictEqual(validateTargetUrl("file:///etc/shadow").valid, false);
      assert.strictEqual(
        validateTargetUrl("https://admin:supersecret@api.example.com/v1").valid,
        false
      );
      assert.strictEqual(
        validateTargetUrl("https://tokenonly@api.example.com/v1").valid,
        false
      );
    }
  );

  await test(
    "5. DNS resolution validation rejects hostnames resolving to private, loopback, metadata, or mixed internal A records",
    async () => {
      await assert.rejects(
        () =>
          resolveAndValidateHostname("rebind.attacker.example", async () => [
            { address: "127.0.0.1", family: 4 },
          ]),
        /forbidden|loopback/i
      );

      await assert.rejects(
        () =>
          resolveAndValidateHostname("multi-record.attacker.example", async () => [
            { address: "93.184.216.34", family: 4 },
            { address: "169.254.169.254", family: 4 },
          ]),
        /cloud metadata|forbidden/i
      );

      await assert.rejects(
        () =>
          resolveAndValidateHostname("v6-mapped.attacker.example", async () => [
            { address: "::ffff:10.0.0.1", family: 6 },
          ]),
        /Mapped IPv4|private/i
      );
    }
  );

  await test(
    "6. Outbound client pins TCP connection to single validated IP (anti-DNS-rebinding) with original Host and SNI",
    async () => {
      let lookupCalls = 0;
      const { factory, capturedOptions } = createMockRequestFactory(
        (_proto, _opts, emitResponse) => {
          emitResponse({
            statusCode: 200,
            headers: { "content-type": "application/json" },
            chunks: [Buffer.from('{"ok":true}')],
          });
        }
      );

      const response = await executeSafeOutboundHttp({
        url: "https://api.example.com/v1/status",
        method: "GET",
        lookupFn: async () => {
          lookupCalls += 1;
          return [{ address: "93.184.216.34", family: 4 }];
        },
        requestFactory: factory,
      });

      assert.strictEqual(lookupCalls, 1);
      assert.strictEqual(response.status, 200);
      assert.strictEqual(response.resolvedIp, "93.184.216.34");
      assert.strictEqual(capturedOptions.length, 1);
      assert.strictEqual(capturedOptions[0].host, "93.184.216.34");
      assert.strictEqual(capturedOptions[0].servername, "api.example.com");
      assert.strictEqual(capturedOptions[0].rejectUnauthorized, true);
      assert.strictEqual(
        (capturedOptions[0].headers as Record<string, string> | undefined)?.["Host"],
        "api.example.com"
      );
    }
  );

  await test(
    "7. Redirect protection blocks automatic redirects and rejects unsafe internal/downgrade redirect targets",
    async () => {
      // Syntax validation rejects unsafe redirect targets
      assert.strictEqual(
        validateRedirectUrlSyntax(
          "https://api.example.com/login",
          "http://169.254.169.254/latest/meta-data/"
        ).valid,
        false
      );
      assert.strictEqual(
        validateRedirectUrlSyntax(
          "https://api.example.com/login",
          "http://api.example.com/insecure-downgrade"
        ).valid,
        false
      );

      // Under "validate-and-follow", a 302 to 127.0.0.1 is blocked without connecting to 127.0.0.1
      const { factory, capturedOptions } = createMockRequestFactory(
        (_proto, _opts, emitResponse) => {
          emitResponse({
            statusCode: 302,
            headers: { location: "http://127.0.0.1:8080/internal-admin" },
          });
        }
      );

      await assert.rejects(
        () =>
          executeSafeOutboundHttp({
            url: "https://api.example.com/bounce",
            method: "GET",
            redirectPolicy: "validate-and-follow",
            lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
            requestFactory: factory,
          }),
        /Unsafe redirect destination blocked|downgraded|loopback/i
      );
      assert.strictEqual(capturedOptions.length, 1);
    }
  );

  await test(
    "8. Destructive request protection blocks DELETE, PUT, and PATCH by default at policy and executor levels",
    async () => {
      for (const method of ["DELETE", "PUT", "PATCH"]) {
        const policy = evaluateHttpMethodPolicy(method);
        assert.strictEqual(policy.allowed, false);
        assert.strictEqual(policy.code, "DESTRUCTIVE_METHOD_BLOCKED");

        let socketCalled = false;
        const { factory } = createMockRequestFactory(() => {
          socketCalled = true;
        });

        const res = await executeSingleTestCase(
          "https://api.example.com",
          {
            id: `tc-${method}`,
            projectId: "proj-1",
            name: `Destructive ${method}`,
            method: method as "DELETE" | "PUT" | "PATCH",
            endpoint: "/v1/items/1",
            category: "Functional",
            source: "MANUAL",
            expectedStatus: 200,
            description: "",
            expectedBehavior: "",
            reasoning: "",
            headers: {},
            requestBody: null,
            queryParams: {},
            createdAt: new Date().toISOString(),
          },
          {
            lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
            requestFactory: factory,
          }
        );

        assert.strictEqual(socketCalled, false);
        assert.strictEqual(res.status, "ERROR");
        assert.strictEqual(res.error?.includes("blocked by default"), true);
      }
    }
  );

  await test(
    "9. Destructive methods succeed only when explicit server-side user confirmation is supplied; POST is classified state-changing",
    async () => {
      assert.strictEqual(
        evaluateHttpMethodPolicy("DELETE", {
          allowDestructiveMethods: true,
          explicitUserConfirmation: false,
        }).allowed,
        false
      );
      assert.strictEqual(
        evaluateHttpMethodPolicy("DELETE", {
          allowDestructiveMethods: true,
          explicitUserConfirmation: true,
        }).allowed,
        true
      );
      assert.strictEqual(evaluateHttpMethodPolicy("POST").stateChanging, true);
      assert.strictEqual(
        evaluateHttpMethodPolicy("POST", { allowStateChangingPosts: false }).allowed,
        false
      );

      const { factory } = createMockRequestFactory((_proto, _opts, emitResponse) => {
        emitResponse({ statusCode: 204, headers: {} });
      });

      const allowedRes = await executeSingleTestCase(
        "https://api.example.com",
        {
          id: "tc-del-ok",
          projectId: "proj-1",
          name: "Authorized DELETE",
          method: "DELETE",
          endpoint: "/v1/items/42",
          category: "Functional",
          source: "MANUAL",
          expectedStatus: 204,
          description: "",
          expectedBehavior: "",
          reasoning: "",
          headers: {},
          requestBody: null,
          queryParams: {},
          createdAt: new Date().toISOString(),
        },
        {
          authorization: {
            allowDestructiveMethods: true,
            explicitUserConfirmation: true,
          },
          lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
          requestFactory: factory,
        }
      );

      assert.strictEqual(allowedRes.status, "PASSED");
      assert.strictEqual(allowedRes.actualStatus, 204);
    }
  );

  await test(
    "10. AES-256-GCM credential encryption protects stored tokens, rejects tampering, masks browser output, supports legacy records, and scrubs errors",
    () => {
      const testKey = Buffer.alloc(32, 0x4b);
      const rawToken = "Bearer super-secret-target-token-xyz";

      const stored = encryptSensitiveHeadersForStorage(
        {
          Authorization: rawToken,
          Accept: "application/json",
        },
        "proj-abc",
        testKey
      );

      assert.strictEqual(isEncryptedCredentialEnvelope(stored.Authorization), true);
      assert.strictEqual(stored.Accept, "application/json");
      assert.strictEqual(JSON.stringify(stored).includes("super-secret-target-token"), false);

      // Browser-facing view masks both encrypted and plaintext sensitive headers
      const clientMasked = maskHeadersForClient(stored);
      assert.strictEqual(clientMasked.Authorization, "[REDACTED]");
      assert.strictEqual(clientMasked.Accept, "application/json");

      // Server execution decrypts cleanly with matching project context
      const forServer = decryptHeadersForServerExecution(stored, "proj-abc", testKey);
      assert.strictEqual(forServer.headers.Authorization, rawToken);
      assert.strictEqual(forServer.secretsToScrub.includes(rawToken), true);

      // Tampering or cross-project AAD mismatch fails authentication
      const env = encryptTargetCredential(rawToken, {
        aadContext: "proj-abc:authorization",
        encryptionKeyOverride: testKey,
      });
      assert.throws(() =>
        decryptTargetCredential(env, {
          aadContext: "proj-other:authorization",
          encryptionKeyOverride: testKey,
        })
      );
      const tampered = {
        ...env,
        ciphertext: Buffer.from("tampered-bytes").toString("base64"),
      };
      assert.throws(() =>
        decryptTargetCredential(tampered, {
          aadContext: "proj-abc:authorization",
          encryptionKeyOverride: testKey,
        })
      );

      // Safe backward compatibility for legacy stored plaintext credentials
      const legacy = decryptHeadersForServerExecution(
        { "X-API-Key": "legacy-plaintext-key-999" },
        "proj-abc",
        testKey
      );
      assert.strictEqual(legacy.headers["X-API-Key"], "legacy-plaintext-key-999");
      assert.strictEqual(
        legacy.secretsToScrub.includes("legacy-plaintext-key-999"),
        true
      );
      assert.strictEqual(
        maskHeadersForClient({ "X-API-Key": "legacy-plaintext-key-999" })["X-API-Key"],
        "[REDACTED]"
      );

      // Secret scrubbing prevents leaks into errors or test results
      const cleanErr = sanitizeErrorMessage(
        new Error(`Upstream error echoing ${rawToken}`),
        forServer.secretsToScrub
      );
      assert.strictEqual(cleanErr.includes("super-secret-target-token"), false);
      assert.strictEqual(cleanErr.includes("[REDACTED]"), true);
    }
  );

  await test(
    "11. Request timeout aborts stalled socket and cleans up without leaking credentials",
    async () => {
      assert.strictEqual(DEFAULT_REQUEST_TIMEOUT_MS, 10_000);
      const secret = "sk-live-timeout-secret-42";
      const { factory } = createMockRequestFactory((_proto, _opts, emitResponse) => {
        emitResponse({
          statusCode: 200,
          headers: {},
          neverEnd: true,
        });
      });

      const res = await executeSingleTestCase(
        "https://api.example.com",
        {
          id: "tc-timeout",
          projectId: "proj-1",
          name: "Timeout Test",
          method: "GET",
          endpoint: "/slow",
          category: "Functional",
          source: "MANUAL",
          expectedStatus: 200,
          description: "",
          expectedBehavior: "",
          reasoning: "",
          headers: { Authorization: `Bearer ${secret}` },
          secretsToScrub: [secret],
          requestBody: null,
          queryParams: {},
          createdAt: new Date().toISOString(),
        } as Parameters<typeof executeSingleTestCase>[1],
        {
          timeoutMs: 60,
          lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
          requestFactory: factory,
        }
      );

      assert.strictEqual(res.status, "ERROR");
      assert.strictEqual(res.error?.toLowerCase().includes("timed out"), true);
      assert.strictEqual(res.error?.includes(secret), false);
    }
  );

  await test(
    "12. Streaming response size limit aborts chunked payloads exceeding MAX_RESPONSE_SIZE_BYTES (1 MB)",
    async () => {
      assert.strictEqual(MAX_RESPONSE_SIZE_BYTES, 1024 * 1024);
      const chunk = Buffer.alloc(300 * 1024, "a"); // 4 * 300 KB = 1.2 MB > 1 MB
      const { factory } = createMockRequestFactory((_proto, _opts, emitResponse) => {
        emitResponse({
          statusCode: 200,
          headers: { "transfer-encoding": "chunked" },
          chunks: [chunk, chunk, chunk, chunk],
        });
      });

      await assert.rejects(
        () =>
          executeSafeOutboundHttp({
            url: "https://api.example.com/huge-stream",
            method: "GET",
            lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
            requestFactory: factory,
          }),
        /exceeded maximum allowed size/i
      );
    }
  );

  await test(
    "13. Security scan active probes safely skip destructive DELETE/PUT/PATCH methods by default",
    async () => {
      const result = await checkErrorDisclosure("https://api.example.com", {
        method: "DELETE",
        path: "/v1/account",
        tags: [],
        parameters: [],
        responses: [],
      });
      assert.strictEqual(result.status, "INCONCLUSIVE");
    }
  );

  await test(
    "14. Sensitive query parameter tokens are encrypted at rest, masked for clients, and decrypted server-side",
    () => {
      const testKey = Buffer.alloc(32, 0x5c);
      const rawQuerySecret = "qk_live_query_secret_987654";
      const storedParams = encryptSensitiveQueryParamsForStorage(
        { api_key: rawQuerySecret, page: "2" },
        "proj-qp",
        testKey
      );

      assert.strictEqual(isEncryptedCredentialEnvelope(storedParams.api_key), true);
      assert.strictEqual(storedParams.page, "2");
      assert.strictEqual(JSON.stringify(storedParams).includes(rawQuerySecret), false);

      const clientMasked = maskQueryParamsForClient(storedParams);
      assert.strictEqual(clientMasked.api_key, "[REDACTED]");
      assert.strictEqual(clientMasked.page, "2");

      const serverDecrypted = decryptQueryParamsForServerExecution(
        storedParams,
        "proj-qp",
        testKey
      );
      assert.strictEqual(serverDecrypted.queryParams.api_key, rawQuerySecret);
      assert.strictEqual(serverDecrypted.secretsToScrub.includes(rawQuerySecret), true);
    }
  );

  await test(
    "15. Updating a test case with [REDACTED] headers or queryParams preserves existing encrypted credentials",
    () => {
      const testKey = Buffer.alloc(32, 0x7e);
      const originalToken = "Bearer sk_real_persisted_credential_1234";
      const originalApiKey = "ak_real_query_secret_5678";

      const existingHeaders = encryptSensitiveHeadersForStorage(
        { Authorization: originalToken, "X-Trace": "v1" },
        "proj-update",
        testKey
      );
      const existingQueryParams = encryptSensitiveQueryParamsForStorage(
        { token: originalApiKey, filter: "active" },
        "proj-update",
        testKey
      );

      // Client edits unrelated header & queryParam and sends back masked `[REDACTED]` placeholders
      const mergedHeaders = mergeHeadersPreservingMasked(
        existingHeaders,
        { Authorization: "[REDACTED]", "X-Trace": "v2" },
        "proj-update",
        testKey
      );
      const mergedQueryParams = mergeQueryParamsPreservingMasked(
        existingQueryParams,
        { token: "[REDACTED]", filter: "archived" },
        "proj-update",
        testKey
      );

      assert.strictEqual(isEncryptedCredentialEnvelope(mergedHeaders.Authorization), true);
      assert.strictEqual(isEncryptedCredentialEnvelope(mergedQueryParams.token), true);

      const decryptedH = decryptHeadersForServerExecution(mergedHeaders, "proj-update", testKey);
      const decryptedQ = decryptQueryParamsForServerExecution(
        mergedQueryParams,
        "proj-update",
        testKey
      );
      assert.strictEqual(decryptedH.headers.Authorization, originalToken);
      assert.strictEqual(decryptedH.headers["X-Trace"], "v2");
      assert.strictEqual(decryptedQ.queryParams.token, originalApiKey);
      assert.strictEqual(decryptedQ.queryParams.filter, "archived");
    }
  );

  await test(
    "16. Fail-closed legacy credential migration encrypts plaintext records when key is set and throws when missing",
    () => {
      const env = process.env as Record<string, string | undefined>;
      const prevKey = env.TARGET_CREDENTIAL_ENCRYPTION_KEY;
      const legacyRecord = {
        id: "tc-legacy-1",
        projectId: "proj-legacy",
        headers: {
          Authorization: "Bearer legacy-plaintext-token-001",
          "Content-Type": "application/json",
        },
        body: {
          queryParams: {
            api_key: "legacy-plaintext-qp-key-002",
            limit: "10",
          },
        },
      };

      try {
        delete env.TARGET_CREDENTIAL_ENCRYPTION_KEY;
        assert.throws(
          () => migrateTestCaseRecordCredentials(legacyRecord),
          /Fail-closed migration aborted/i
        );

        env.TARGET_CREDENTIAL_ENCRYPTION_KEY = randomBytes(32).toString("hex");
        const migrated = migrateTestCaseRecordCredentials(legacyRecord);
        assert.strictEqual(migrated.changed, true);
        assert.strictEqual(migrated.headersMigratedCount, 1);
        assert.strictEqual(migrated.queryParamsMigratedCount, 1);
        assert.strictEqual(
          isEncryptedCredentialEnvelope(migrated.nextHeaders.Authorization),
          true
        );
        assert.strictEqual(
          isEncryptedCredentialEnvelope(
            (migrated.nextBody.queryParams as Record<string, unknown>).api_key
          ),
          true
        );
        assert.strictEqual(
          JSON.stringify(migrated.nextHeaders).includes("legacy-plaintext-token-001"),
          false
        );

        // Idempotent second pass makes no changes
        const secondPass = migrateTestCaseRecordCredentials({
          id: legacyRecord.id,
          projectId: legacyRecord.projectId,
          headers: migrated.nextHeaders,
          body: migrated.nextBody,
        });
        assert.strictEqual(secondPass.changed, false);
      } finally {
        if (prevKey === undefined) delete env.TARGET_CREDENTIAL_ENCRYPTION_KEY;
        else env.TARGET_CREDENTIAL_ENCRYPTION_KEY = prevKey;
      }
    }
  );

  await test(
    "17. Browser views, exports, comparisons, and AI failure redactor never expose target credentials",
    () => {
      const secretHeader = "Bearer live-leak-test-token-7777";
      const secretQuery = "qp_secret_token_8888";
      const storedHeaders = encryptSensitiveHeadersForStorage(
        { Authorization: secretHeader, Accept: "application/json" },
        "proj-exp"
      );
      const storedQuery = encryptSensitiveQueryParamsForStorage(
        { api_key: secretQuery, page: "1" },
        "proj-exp"
      );

      // Browser TestCase projection (`enrichTestCase`)
      const clientView = enrichTestCase({
        id: "tc-exp-1",
        projectId: "proj-exp",
        name: "Auth Check",
        method: "GET",
        endpoint: "/v1/orders",
        category: "Authentication",
        expectedStatus: 200,
        source: "MANUAL",
        headers: storedHeaders,
        body: { queryParams: storedQuery, requestBody: { apiKey: secretHeader } },
        createdAt: new Date(),
      });
      const clientJson = JSON.stringify(clientView);
      assert.strictEqual(clientJson.includes(secretHeader), false);
      assert.strictEqual(clientJson.includes(secretQuery), false);
      assert.strictEqual(clientJson.includes("aes-256-gcm-v1"), false);
      assert.strictEqual(clientView.headers.Authorization, "[REDACTED]");
      assert.strictEqual(clientView.queryParams.api_key, "[REDACTED]");

      // AI redactor scrubs encrypted envelopes, sensitive fields, URL params, and error Bearer tokens
      const aiSafe = sanitizeFailuresForAi([
        {
          testCaseId: "tc-exp-1",
          name: "Auth Check",
          method: "GET",
          endpoint: `/v1/orders?token=${secretQuery}`,
          expectedStatus: 200,
          actualStatus: 500,
          category: "Authentication",
          responseTimeMs: 42,
          error: `Upstream rejected ${secretHeader} at ?api_key=${secretQuery}`,
          headers: maskHeadersForClient(storedHeaders),
          queryParams: maskQueryParamsForClient(storedQuery),
          requestBody: { access_token: secretHeader, note: "benign" },
        },
      ]);
      const aiJson = JSON.stringify(aiSafe);
      assert.strictEqual(aiJson.includes(secretHeader), false);
      assert.strictEqual(aiJson.includes(secretQuery), false);

      // Run CSV export & run comparison scrub URL/endpoint/error tokens
      const csv = convertRunExportToCsv({
        reportMetadata: {
          generatedAt: new Date().toISOString(),
          generator: "Reqly",
          version: "2.0",
          disclaimer: "Test",
        },
        project: {
          id: "proj-exp",
          name: "Demo",
          baseUrl: sanitizeUrlForDisplay(`https://user:${secretHeader}@api.example.com?api_key=${secretQuery}`),
        },
        testRun: {
          id: "run-1",
          createdAt: new Date().toISOString(),
          startedAt: null,
          completedAt: null,
          status: "COMPLETED",
          totalTests: 1,
          passed: 0,
          failed: 1,
          warnings: 0,
          durationMs: 10,
        },
        results: [
          {
            id: "r1",
            testCaseName: "Auth Check",
            method: "GET",
            endpoint: "/v1/orders",
            expectedStatus: 200,
            actualStatus: 500,
            status: "FAILED",
            responseTimeMs: 10,
            error: sanitizeErrorMessage(new Error(`Rejected ${secretHeader}`)),
          },
        ],
        securitySnapshot: null,
        aiDiagnosticAnalysis: null,
      });
      assert.strictEqual(csv.includes(secretHeader), false);
      assert.strictEqual(csv.includes(secretQuery), false);

      const comparison = computeTestRunComparison(
        {
          id: "run-a",
          projectId: "proj-exp",
          status: "COMPLETED",
          totalTests: 1,
          passed: 1,
          failed: 0,
          warnings: 0,
          durationMs: 10,
          startedAt: null,
          completedAt: null,
          createdAt: new Date().toISOString(),
          results: [
            {
              id: "r1",
              runId: "run-a",
              testCaseId: "tc-1",
              testCaseName: "Auth",
              method: "GET",
              endpoint: "/v1/orders",
              expectedStatus: 200,
              status: "PASSED",
              actualStatus: 200,
              responseTime: 10,
              error: null,
              createdAt: new Date().toISOString(),
            },
          ],
        },
        {
          id: "run-b",
          projectId: "proj-exp",
          status: "COMPLETED",
          totalTests: 1,
          passed: 0,
          failed: 1,
          warnings: 0,
          durationMs: 10,
          startedAt: null,
          completedAt: null,
          createdAt: new Date().toISOString(),
          results: [
            {
              id: "r2",
              runId: "run-b",
              testCaseId: "tc-1",
              testCaseName: "Auth",
              method: "GET",
              endpoint: "/v1/orders",
              expectedStatus: 200,
              status: "FAILED",
              actualStatus: 401,
              responseTime: 12,
              error: sanitizeErrorMessage(new Error(`Invalid ${secretHeader}`)),
              createdAt: new Date().toISOString(),
            },
          ],
        }
      );
      assert.strictEqual(JSON.stringify(comparison).includes(secretHeader), false);
    }
  );

  await test(
    "18. Cross-origin redirects reject authenticated requests, never bypass destructive policy, and share timeout budget",
    async () => {
      // A) Cross-origin redirect with Authorization / Cookie / X-API-Key is rejected before contacting second origin
      const { factory: crossOriginFactory, capturedOptions } = createMockRequestFactory(
        (_proto, _opts, emitResponse) => {
          emitResponse({
            statusCode: 302,
            headers: { location: "https://evil-other-origin.example.com/steal" },
          });
        }
      );

      await assert.rejects(
        () =>
          executeSafeOutboundHttp({
            url: "https://api.example.com/auth-endpoint",
            method: "GET",
            headers: {
              Authorization: "Bearer super-secret-redirect-token",
              Cookie: "session=secret-cookie-val",
              "X-API-Key": "secret-api-key",
            },
            redirectPolicy: "validate-and-follow",
            lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
            requestFactory: crossOriginFactory,
          }),
        /Cross-origin redirect rejected/i
      );
      assert.strictEqual(capturedOptions.length, 1);

      // B) Destructive method cannot replay across a redirect
      const { factory: destructiveRedirectFactory } = createMockRequestFactory(
        (_proto, _opts, emitResponse) => {
          emitResponse({
            statusCode: 307,
            headers: { location: "https://api.example.com/v2/delete-target" },
          });
        }
      );

      await assert.rejects(
        () =>
          executeSafeOutboundHttp({
            url: "https://api.example.com/v1/delete-target",
            method: "DELETE",
            authorization: {
              allowDestructiveMethods: true,
              explicitUserConfirmation: true,
            },
            redirectPolicy: "validate-and-follow",
            lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
            requestFactory: destructiveRedirectFactory,
          }),
        /Redirect blocked for destructive HTTP method DELETE/i
      );

      // C) Overall timeout budget is shared across redirect hops (cannot reset per hop)
      let hop = 0;
      const { factory: slowRedirectFactory } = createMockRequestFactory(
        (_proto, _opts, emitResponse) => {
          hop += 1;
          if (hop === 1) {
            setTimeout(() => {
              emitResponse({
                statusCode: 302,
                headers: { location: "https://api.example.com/step-2" },
              });
            }, 60);
          } else {
            emitResponse({
              statusCode: 200,
              headers: {},
              neverEnd: true,
            });
          }
        }
      );

      const started = Date.now();
      await assert.rejects(
        () =>
          executeSafeOutboundHttp({
            url: "https://api.example.com/step-1",
            method: "GET",
            timeoutMs: 110,
            redirectPolicy: "validate-and-follow",
            lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
            requestFactory: slowRedirectFactory,
          }),
        /timed out/i
      );
      const elapsed = Date.now() - started;
      assert.strictEqual(elapsed < 190, true, `Expected combined timeout budget (~110ms), took ${elapsed}ms`);
    }
  );

  await test(
    "19. JWT signing and verification fail closed without production SESSION_SECRET and enforce valid numeric exp claims",
    async () => {
      const env = process.env as Record<string, string | undefined>;
      const prevNodeEnv = env.NODE_ENV;
      const prevSecret = env.SESSION_SECRET;

      try {
        env.NODE_ENV = "production";
        delete env.SESSION_SECRET;

        assert.throws(
          () => resolveSessionSecretKey(),
          /SESSION_SECRET.*production/i
        );
        await assert.rejects(() =>
          createSessionToken({ id: "u1", email: "a@b.com", name: "User" })
        );

        // Predictable legacy fallback secret must also fail closed in production
        env.SESSION_SECRET = "reqly-fallback-secret-key-that-is-at-least-32-chars-long";
        assert.throws(() => resolveSessionSecretKey(), /Insecure default/i);

        // Configure strong production secret (>= 32 chars)
        const strongSecret = randomBytes(32).toString("hex");
        env.SESSION_SECRET = strongSecret;

        const validToken = await createSessionToken({
          id: "user-123",
          email: "sec@reqly.dev",
          name: "Verifier",
        });
        const verified = await verifySessionToken(validToken);
        assert.strictEqual(verified?.id, "user-123");

        // Verify proxy middleware allows valid cookie and blocks missing/tampered cookie
        const authedReq = new NextRequest("https://reqly.app/dashboard", {
          headers: { cookie: `reqly_session=${validToken}` },
        });
        const authedRes = await proxy(authedReq);
        assert.strictEqual(authedRes.status, 200);

        // Helper to mint arbitrary HS256 payload for negative expiration tests
        const mintRaw = async (payloadObj: Record<string, unknown>) => {
          const b64u = (obj: unknown) =>
            Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
          const unsigned = `${b64u({ alg: "HS256", typ: "JWT" })}.${b64u(payloadObj)}`;
          const key = await crypto.subtle.importKey(
            "raw",
            new TextEncoder().encode(strongSecret),
            { name: "HMAC", hash: "SHA-256" },
            false,
            ["sign"]
          );
          const sig = await crypto.subtle.sign(
            "HMAC",
            key,
            new TextEncoder().encode(unsigned)
          );
          return `${unsigned}.${Buffer.from(sig).toString("base64url")}`;
        };

        // Missing `exp`, `exp: 0`, string `exp`, and expired `exp` must ALL fail in both verifiers
        const badTokens = await Promise.all([
          mintRaw({ id: "user-123", email: "sec@reqly.dev" }),
          mintRaw({ id: "user-123", email: "sec@reqly.dev", exp: 0 }),
          mintRaw({ id: "user-123", email: "sec@reqly.dev", exp: "9999999999" }),
          mintRaw({
            id: "user-123",
            email: "sec@reqly.dev",
            exp: Math.floor(Date.now() / 1000) - 60,
          }),
        ]);

        for (const badToken of badTokens) {
          assert.strictEqual(await verifySessionToken(badToken), null);
          assert.strictEqual(await verifySessionJwt(badToken), null);
          const badReq = new NextRequest("https://reqly.app/dashboard", {
            headers: { cookie: `reqly_session=${badToken}` },
          });
          const badRes = await proxy(badReq);
          assert.strictEqual(badRes.status, 307);
          assert.strictEqual(badRes.headers.get("location")?.includes("/login"), true);
        }

        // Remove SESSION_SECRET -> existing valid token must now fail closed in both verifiers and proxy
        delete env.SESSION_SECRET;
        assert.strictEqual(await verifySessionToken(validToken), null);
        const failClosedRes = await proxy(authedReq);
        assert.strictEqual(failClosedRes.status, 307);
      } finally {
        if (prevNodeEnv === undefined) delete env.NODE_ENV;
        else env.NODE_ENV = prevNodeEnv;
        if (prevSecret === undefined) delete env.SESSION_SECRET;
        else env.SESSION_SECRET = prevSecret;
      }
    }
  );

  console.log("==================================================");
  console.log(`TOTAL: ${passed + failed} | PASSED: ${passed} | FAILED: ${failed}`);
  console.log("==================================================");

  if (failed > 0) {
    process.exit(1);
  }
}

if (process.argv[1]?.endsWith("outbound-security.test.ts")) {
  runOutboundSecurityTests().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
