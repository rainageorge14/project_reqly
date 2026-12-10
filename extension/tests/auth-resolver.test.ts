import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import {
  AuthResolver,
  SecretStore,
  sanitizeErrorMessage,
} from "../src/services/auth-resolver";

function createMemorySecretStore(): SecretStore & { keys(): string[] } {
  const map = new Map<string, string>();
  return {
    async getSecret(key) {
      return map.get(key);
    },
    async setSecret(key, value) {
      map.set(key, value);
    },
    async deleteSecret(key) {
      map.delete(key);
    },
    keys() {
      return Array.from(map.keys());
    },
  };
}

describe("Authentication Resolver", () => {
  it("resolves Bearer, Basic, Header API Key, and Query API Key from workspace-scoped storage", async () => {
    const store = createMemorySecretStore();
    const resolver = new AuthResolver(store, "/workspaces/proj-a");

    await resolver.saveSecret("tok", "super-secret-jwt-123");
    await resolver.saveSecret("pw", "pass-word-456");
    await resolver.saveSecret("key", "api-key-789");

    const bearer = await resolver.resolve({
      auth: { type: "bearer", secretKeyId: "tok" },
      customHeaders: [],
      customQueryParams: [],
    });
    assert.equal(bearer.ok, true);
    if (bearer.ok) {
      assert.deepEqual(bearer.auth.header, {
        name: "Authorization",
        value: "Bearer super-secret-jwt-123",
      });
    }

    const basic = await resolver.resolve({
      auth: { type: "basic", username: "admin", secretKeyId: "pw" },
      customHeaders: [],
      customQueryParams: [],
    });
    assert.equal(basic.ok, true);
    if (basic.ok) {
      const expectedB64 = Buffer.from("admin:pass-word-456", "utf8").toString("base64");
      assert.deepEqual(basic.auth.header, {
        name: "Authorization",
        value: `Basic ${expectedB64}`,
      });
    }

    const headerKey = await resolver.resolve({
      auth: {
        type: "apiKey",
        headerName: "X-API-Key",
        location: "header",
        secretKeyId: "key",
      },
      customHeaders: [],
      customQueryParams: [],
    });
    assert.equal(headerKey.ok, true);
    if (headerKey.ok) {
      assert.deepEqual(headerKey.auth.header, {
        name: "X-API-Key",
        value: "api-key-789",
      });
    }

    const queryKey = await resolver.resolve({
      auth: {
        type: "apiKey",
        headerName: "api_key",
        location: "query",
        secretKeyId: "key",
      },
      customHeaders: [],
      customQueryParams: [],
    });
    assert.equal(queryKey.ok, true);
    if (queryKey.ok) {
      assert.deepEqual(queryKey.auth.queryParam, {
        name: "api_key",
        value: "api-key-789",
      });
    }
  });

  it("isolates credentials per workspace and returns structured error when missing", async () => {
    const store = createMemorySecretStore();
    const wsA = new AuthResolver(store, "/workspaces/proj-a");
    const wsB = new AuthResolver(store, "/workspaces/proj-b");

    await wsA.saveSecret("tok", "secret-only-in-a");

    const fromB = await wsB.resolve({
      auth: { type: "bearer", secretKeyId: "tok" },
      customHeaders: [],
      customQueryParams: [],
    });
    assert.equal(fromB.ok, false);
    if (!fromB.ok) {
      assert.equal(fromB.code, "MISSING_CREDENTIALS");
    }

    // Explicit cross-workspace key attempt must be rejected
    const keyInA = store.keys()[0];
    const crossWsAttempt = await wsB.resolve({
      auth: { type: "bearer", secretKeyId: keyInA },
      customHeaders: [],
      customQueryParams: [],
    });
    assert.equal(crossWsAttempt.ok, false);
    if (!crossWsAttempt.ok) {
      assert.equal(crossWsAttempt.code, "INVALID_REQUEST");
    }
  });

  it("rejects conflicting custom auth headers or query params", async () => {
    const store = createMemorySecretStore();
    const resolver = new AuthResolver(store, "/workspaces/proj-a");
    await resolver.saveSecret("tok", "abc");

    const conflictBearer = await resolver.resolve({
      auth: { type: "bearer", secretKeyId: "tok" },
      customHeaders: [{ key: "authorization", value: "Bearer custom" }],
      customQueryParams: [],
    });
    assert.equal(conflictBearer.ok, false);
    if (!conflictBearer.ok) assert.equal(conflictBearer.code, "INVALID_REQUEST");

    const conflictApiHeader = await resolver.resolve({
      auth: {
        type: "apiKey",
        headerName: "X-API-Key",
        location: "header",
        secretKeyId: "tok",
      },
      customHeaders: [{ key: "x-api-key", value: "manual" }],
      customQueryParams: [],
    });
    assert.equal(conflictApiHeader.ok, false);

    const conflictApiQuery = await resolver.resolve({
      auth: {
        type: "apiKey",
        headerName: "token",
        location: "query",
        secretKeyId: "tok",
      },
      customHeaders: [],
      customQueryParams: [{ key: "token", value: "manual" }],
    });
    assert.equal(conflictApiQuery.ok, false);
  });

  it("redacts sensitive credentials, URL userinfo, and query secrets from error messages", () => {
    const raw =
      "Failed calling http://alice:topsecret@localhost:3000/api?api_key=mykey123 using Bearer jwt-999 and my-raw-secret";
    const cleaned = sanitizeErrorMessage(raw, ["my-raw-secret"]);

    assert.equal(cleaned.includes("topsecret"), false);
    assert.equal(cleaned.includes("mykey123"), false);
    assert.equal(cleaned.includes("jwt-999"), false);
    assert.equal(cleaned.includes("my-raw-secret"), false);
    assert.ok(cleaned.includes("[REDACTED]"));
  });
});
