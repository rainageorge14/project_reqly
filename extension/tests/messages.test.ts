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
