import test from "node:test";
import assert from "node:assert/strict";
import {
  PROTOCOL_LIMITS,
  validateWebviewToHostMessage,
} from "../src/types/messages";
import { RequestConfiguration } from "../src/types/api";

function makeValidConfig(
  overrides: Partial<RequestConfiguration> = {}
): RequestConfiguration {
  return {
    endpointId: "GET:/api/health:nextjs-app-router",
    method: "GET",
    baseUrl: "http://localhost:3000",
    path: "/api/health",
    pathParams: {},
    queryParams: [{ key: "verbose", value: "true", enabled: true }],
    headers: [{ key: "Accept", value: "application/json", enabled: true }],
    body: "",
    bodyContentType: "none",
    auth: { type: "none" },
    timeoutMs: 10000,
    ...overrides,
  };
}

test("Message Protocol — accepts all valid WebviewToHostMessage variants", () => {
  const validMessages: unknown[] = [
    { type: "ready" },
    { type: "openDashboardPanel" },
    { type: "scanWorkspace" },
    { type: "cancelScan" },
    { type: "importOpenApi" },
    { type: "loadHistory" },
    { type: "clearHistory" },
    { type: "updateBaseUrl", payload: { baseUrl: "http://localhost:3000" } },
    { type: "selectEndpoint", payload: { endpointId: "GET:/api/users:openapi" } },
    { type: "updateRequestConfig", payload: { config: makeValidConfig() } },
    {
      type: "saveAuthSecret",
      payload: {
        scopeKey: "default-bearer",
        authType: "bearer",
      },
    },
    {
      type: "saveAuthSecret",
      payload: {
        scopeKey: "default-apikey",
        authType: "apiKey",
        headerName: "X-API-Key",
        location: "header",
      },
    },
    {
      type: "saveAuthSecret",
      payload: {
        scopeKey: "default-basic",
        authType: "basic",
        username: "dev",
      },
    },
    { type: "clearAuthSecret", payload: { scopeKey: "default-bearer" } },
    {
      type: "executeRequest",
      payload: {
        requestId: "req-01",
        config: makeValidConfig({
          method: "POST",
          body: '{"hello":"world"}',
          bodyContentType: "application/json",
          auth: { type: "bearer", secretKeyId: "default-bearer" },
        }),
      },
    },
    { type: "cancelRequest", payload: { requestId: "req-01" } },
  ];

  for (const raw of validMessages) {
    const res = validateWebviewToHostMessage(raw);
    assert.equal(
      res.valid,
      true,
      `Expected valid message for ${JSON.stringify(raw)}, got: ${res.valid ? "" : res.reason}`
    );
  }
});

test("Message Protocol — rejects unknown message types and malformed roots", () => {
  for (const raw of [
    null,
    undefined,
    "ready",
    123,
    [],
    {},
    { type: "" },
    { type: "runArbitraryCommand" },
    { type: "readEnvLocal" },
  ]) {
    const res = validateWebviewToHostMessage(raw);
    assert.equal(res.valid, false);
  }
});

test("Message Protocol — rejects missing required fields", () => {
  for (const raw of [
    { type: "updateBaseUrl" },
    { type: "updateBaseUrl", payload: {} },
    { type: "updateBaseUrl", payload: { baseUrl: "   " } },
    { type: "selectEndpoint", payload: {} },
    { type: "executeRequest", payload: { requestId: "req-1" } },
    { type: "cancelRequest", payload: {} },
    { type: "saveAuthSecret", payload: { scopeKey: "k", authType: "apiKey" } },
    {
      type: "saveAuthSecret",
      payload: { scopeKey: "k", authType: "basic" },
    },
  ]) {
    const res = validateWebviewToHostMessage(raw);
    assert.equal(res.valid, false, `Expected failure for ${JSON.stringify(raw)}`);
  }
});

test("Message Protocol — rejects invalid HTTP methods", () => {
  for (const method of ["TRACE", "CONNECT", "PROPFIND", "get", "", "GET POST"]) {
    const res = validateWebviewToHostMessage({
      type: "executeRequest",
      payload: {
        requestId: "req-1",
        config: makeValidConfig({ method: method as never }),
      },
    });
    assert.equal(res.valid, false, `Expected rejection for method ${method}`);
  }
});

test("Message Protocol — rejects invalid or raw-secret authentication configurations", () => {
  const invalidAuths: unknown[] = [
    { type: "oauth2" },
    { type: "bearer" },
    { type: "bearer", secretKeyId: "valid", token: "raw-secret-leaked" },
    { type: "basic", username: "dev", secretKeyId: "valid", password: "raw" },
    { type: "apiKey", headerName: "Bad Header!", location: "header", secretKeyId: "k" },
    { type: "apiKey", headerName: "X-Key", location: "cookie", secretKeyId: "k" },
    { type: "basic", username: "", secretKeyId: "k" },
  ];

  for (const auth of invalidAuths) {
    const res = validateWebviewToHostMessage({
      type: "updateRequestConfig",
      payload: {
        config: makeValidConfig({ auth: auth as never }),
      },
    });
    assert.equal(res.valid, false, `Expected rejection for auth ${JSON.stringify(auth)}`);
  }
});

test("Message Protocol — rejects oversized payloads and invalid timeout values", () => {
  // Oversized body (> 1 MB)
  assert.equal(
    validateWebviewToHostMessage({
      type: "executeRequest",
      payload: {
        requestId: "req-1",
        config: makeValidConfig({
          body: "a".repeat(PROTOCOL_LIMITS.MAX_BODY_LENGTH + 1),
        }),
      },
    }).valid,
    false
  );

  // Too many headers (> 100)
  assert.equal(
    validateWebviewToHostMessage({
      type: "updateRequestConfig",
      payload: {
        config: makeValidConfig({
          headers: Array.from({ length: PROTOCOL_LIMITS.MAX_PARAM_ENTRIES + 1 }, () => ({
            key: "X-Test",
            value: "1",
            enabled: true,
          })),
        }),
      },
    }).valid,
    false
  );

  // Invalid timeout values
  for (const timeoutMs of [0, 50, 30_001, 1000.5, NaN, Infinity, -100, "5000"]) {
    const res = validateWebviewToHostMessage({
      type: "executeRequest",
      payload: {
        requestId: "req-1",
        config: makeValidConfig({ timeoutMs: timeoutMs as never }),
      },
    });
    assert.equal(res.valid, false, `Expected rejection for timeout ${String(timeoutMs)}`);
  }
});

test("Message Protocol — rejects malformed nested structures and invalid request identifiers", () => {
  // Malformed nested queryParams
  assert.equal(
    validateWebviewToHostMessage({
      type: "updateRequestConfig",
      payload: {
        config: makeValidConfig({
          queryParams: [{ key: "k", value: "v", enabled: "yes" as never }],
        }),
      },
    }).valid,
    false
  );

  // Invalid request identifiers
  for (const badId of ["", "req 1", "../escape", "<script>", "a".repeat(129)]) {
    const res = validateWebviewToHostMessage({
      type: "cancelRequest",
      payload: { requestId: badId },
    });
    assert.equal(res.valid, false, `Expected rejection for bad requestId ${badId}`);
  }
});

test("Message Protocol — rejects raw credentials in saveAuthSecret payloads", () => {
  for (const field of ["value", "secret", "token", "password", "apiKey"] as const) {
    const res = validateWebviewToHostMessage({
      type: "saveAuthSecret",
      payload: {
        scopeKey: "default-bearer",
        authType: "bearer",
        [field]: "raw-secret-from-webview",
      },
    });
    assert.equal(
      res.valid,
      false,
      `Expected saveAuthSecret with raw field "${field}" to be rejected`
    );
  }
});

test("Message Protocol (Phase 3F) — accepts valid testing, security, and navigation messages", () => {
  const validMessages = [
    { type: "requestCurrentState" },
    { type: "openTestsView" },
    { type: "openSecurityView" },
    { type: "setDashboardSection", payload: { section: "automated-tests" } },
    { type: "setDashboardSection", payload: { section: "security" } },
    {
      type: "selectHistoricalRun",
      payload: { kind: "test", runId: "run-123" },
    },
    {
      type: "generateTests",
      payload: { scope: "endpoint", endpointIds: ["ep_1"] },
    },
    {
      type: "configureTestInputs",
      payload: {
        endpointId: "ep_1",
        inputs: { id: "item-42", page: "1" },
        regenerate: true,
      },
    },
    {
      type: "runTests",
      payload: {
        scope: "selected",
        testIds: ["tc-1", "tc-2"],
        allowMutatingMethods: false,
        maxLatencyMs: 2500,
      },
    },
    { type: "cancelTestRun" },
    { type: "loadTestResults" },
    { type: "loadTestHistory" },
    { type: "clearTestHistory" },
    {
      type: "runSecurityScan",
      payload: {
        scope: "workspace",
        categories: ["authentication", "security-headers"],
        allowMutatingMethods: false,
      },
    },
    { type: "cancelSecurityScan" },
    { type: "loadSecuritySummary" },
    { type: "loadSecurityHistory" },
    { type: "loadSecurityFindings", payload: { scanId: "scan-1" } },
    { type: "clearSecurityHistory" },
    {
      type: "setEndpointSecurityPolicy",
      payload: { endpointId: "ep_1", authPolicy: "required", sensitive: true },
    },
  ];

  for (const msg of validMessages) {
    const res = validateWebviewToHostMessage(msg);
    assert.equal(
      res.valid,
      true,
      `Expected ${msg.type} to be valid: ${res.valid ? "" : res.reason}`
    );
  }
});

test("Message Protocol (Phase 3F) — rejects malformed payloads, extra fields, oversized lists, and secret input keys", () => {
  const invalidMessages: unknown[] = [
    { type: "setDashboardSection", payload: { section: "invalid-tab" } },
    {
      type: "setDashboardSection",
      payload: { section: "security", unexpected: true },
    },
    {
      type: "runTests",
      payload: {
        scope: "workspace",
        assertions: [{ type: "status-in", expectedStatuses: [200] }],
      },
    },
    {
      type: "runTests",
      payload: {
        scope: "selected",
        testIds: Array.from({ length: 201 }, (_, i) => `tc-${i}`),
      },
    },
    {
      type: "runTests",
      payload: { scope: "workspace", maxLatencyMs: 5 },
    },
    {
      type: "runSecurityScan",
      payload: { scope: "workspace", categories: ["unknown-category"] },
    },
    {
      type: "runSecurityScan",
      payload: { scope: "workspace", findings: [] },
    },
    {
      type: "configureTestInputs",
      payload: { endpointId: "ep_1", inputs: { bearerToken: "abc" } },
    },
    {
      type: "configureTestInputs",
      payload: { endpointId: "ep_1", inputs: { password: "secret" } },
    },
    {
      type: "setEndpointSecurityPolicy",
      payload: { endpointId: "ep_1", authPolicy: "bypass" },
    },
  ];

  for (const msg of invalidMessages) {
    const res = validateWebviewToHostMessage(msg);
    assert.equal(res.valid, false, `Expected invalid Phase 3F message to be rejected`);
  }
});
