import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import { RequestConfiguration } from "../src/types/api";
import { buildLoopbackHttpRequest } from "../src/services/request-builder";

function baseConfig(overrides?: Partial<RequestConfiguration>): RequestConfiguration {
  return {
    method: "GET",
    baseUrl: "http://localhost:3000",
    path: "/api/users",
    pathParams: {},
    queryParams: [],
    headers: [],
    body: "",
    bodyContentType: "none",
    auth: { type: "none" },
    timeoutMs: 10_000,
    ...overrides,
  };
}

describe("Request Builder", () => {
  it("builds valid GET requests with encoded normal path params and enabled query params", () => {
    const res = buildLoopbackHttpRequest(
      baseConfig({
        path: "/api/users/{userId}/posts",
        pathParams: { userId: "alice smith" },
        queryParams: [
          { key: "filter", value: "a&b=c", enabled: true },
          { key: "disabled", value: "skip-me", enabled: false },
        ],
        headers: [
          { key: "X-Custom", value: "ok", enabled: true },
          { key: "X-Skip", value: "no", enabled: false },
        ],
      })
    );

    assert.equal(res.ok, true);
    if (!res.ok) return;
    assert.equal(
      res.request.normalizedUrl,
      "http://localhost:3000/api/users/alice%20smith/posts?filter=a%26b%3Dc"
    );
    assert.equal(res.request.sanitizedTemplateUrl, "http://localhost:3000/api/users/{userId}/posts");
    assert.deepEqual(res.request.headersRecord, { "X-Custom": "ok" });
  });

  it("handles catch-all and optional catch-all path parameters independently", () => {
    const catchAll = buildLoopbackHttpRequest(
      baseConfig({
        path: "/api/files/{...slug}",
        pathParams: { slug: "folder one/file name.txt" },
      })
    );
    assert.equal(catchAll.ok, true);
    if (catchAll.ok) {
      assert.equal(
        catchAll.request.normalizedUrl,
        "http://localhost:3000/api/files/folder%20one/file%20name.txt"
      );
    }

    const optPresent = buildLoopbackHttpRequest(
      baseConfig({
        path: "/api/docs/{...slug?}",
        pathParams: { slug: "v1/intro guide" },
      })
    );
    assert.equal(optPresent.ok, true);
    if (optPresent.ok) {
      assert.equal(
        optPresent.request.normalizedUrl,
        "http://localhost:3000/api/docs/v1/intro%20guide"
      );
    }

    const optOmitted = buildLoopbackHttpRequest(
      baseConfig({
        path: "/api/docs/{...slug?}",
        pathParams: {},
      })
    );
    assert.equal(optOmitted.ok, true);
    if (optOmitted.ok) {
      assert.equal(optOmitted.request.normalizedUrl, "http://localhost:3000/api/docs");
    }
  });

  it("rejects missing required path parameters, unresolved placeholders, and traversal", () => {
    const missingNormal = buildLoopbackHttpRequest(
      baseConfig({ path: "/api/users/{id}", pathParams: {} })
    );
    assert.equal(missingNormal.ok, false);
    if (!missingNormal.ok) assert.equal(missingNormal.code, "INVALID_REQUEST");

    const missingCatchAll = buildLoopbackHttpRequest(
      baseConfig({ path: "/api/files/{...slug}", pathParams: { slug: "" } })
    );
    assert.equal(missingCatchAll.ok, false);

    const unresolved = buildLoopbackHttpRequest(
      baseConfig({ path: "/api/users/{id", pathParams: {} })
    );
    assert.equal(unresolved.ok, false);

    const traversalParam = buildLoopbackHttpRequest(
      baseConfig({ path: "/api/users/{id}", pathParams: { id: ".." } })
    );
    assert.equal(traversalParam.ok, false);

    const traversalCatchAll = buildLoopbackHttpRequest(
      baseConfig({ path: "/api/files/{...slug}", pathParams: { slug: "a/../secret" } })
    );
    assert.equal(traversalCatchAll.ok, false);
  });

  it("rejects origin overrides and non-loopback destinations", () => {
    const protocolRelative = buildLoopbackHttpRequest(
      baseConfig({ path: "//evil.example.com/steal" })
    );
    assert.equal(protocolRelative.ok, false);
    if (!protocolRelative.ok) assert.equal(protocolRelative.code, "POLICY_VIOLATION");

    const fullUrlPath = buildLoopbackHttpRequest(
      baseConfig({ path: "https://169.254.169.254/latest/meta-data" })
    );
    assert.equal(fullUrlPath.ok, false);
    if (!fullUrlPath.ok) assert.equal(fullUrlPath.code, "POLICY_VIOLATION");

    const nonLoopbackBase = buildLoopbackHttpRequest(
      baseConfig({ baseUrl: "https://api.example.com" })
    );
    assert.equal(nonLoopbackBase.ok, false);
    if (!nonLoopbackBase.ok) assert.equal(nonLoopbackBase.code, "POLICY_VIOLATION");
  });

  it("rejects header CRLF injection, invalid names, and restricted transport headers", () => {
    const crlfValue = buildLoopbackHttpRequest(
      baseConfig({
        headers: [{ key: "X-Test", value: "foo\r\nX-Injected: bar", enabled: true }],
      })
    );
    assert.equal(crlfValue.ok, false);
    if (!crlfValue.ok) assert.equal(crlfValue.code, "INVALID_REQUEST");

    const invalidName = buildLoopbackHttpRequest(
      baseConfig({
        headers: [{ key: "Bad Header", value: "val", enabled: true }],
      })
    );
    assert.equal(invalidName.ok, false);

    for (const restricted of [
      "Host",
      "Content-Length",
      "Transfer-Encoding",
      "Connection",
      "Upgrade",
      "Proxy-Authorization",
      "Accept-Encoding",
    ]) {
      const blocked = buildLoopbackHttpRequest(
        baseConfig({
          headers: [{ key: restricted, value: "custom", enabled: true }],
        })
      );
      assert.equal(blocked.ok, false, `Expected ${restricted} to be rejected`);
      if (!blocked.ok) assert.equal(blocked.code, "POLICY_VIOLATION");
    }

    const dupAuth = buildLoopbackHttpRequest(
      baseConfig({
        headers: [
          { key: "Authorization", value: "Bearer one", enabled: true },
          { key: "authorization", value: "Bearer two", enabled: true },
        ],
      })
    );
    assert.equal(dupAuth.ok, false);
  });

  it("validates JSON bodies, rejects GET/HEAD bodies, and enforces 1 MiB body limit", () => {
    const badJson = buildLoopbackHttpRequest(
      baseConfig({
        method: "POST",
        bodyContentType: "application/json",
        body: "{ bad json",
      })
    );
    assert.equal(badJson.ok, false);
    if (!badJson.ok) assert.equal(badJson.code, "INVALID_REQUEST");

    const getWithBody = buildLoopbackHttpRequest(
      baseConfig({
        method: "GET",
        bodyContentType: "text/plain",
        body: "hello",
      })
    );
    assert.equal(getWithBody.ok, false);

    const headWithBodyType = buildLoopbackHttpRequest(
      baseConfig({
        method: "HEAD",
        bodyContentType: "application/json",
        body: "",
      })
    );
    assert.equal(headWithBodyType.ok, false);

    const oversized = buildLoopbackHttpRequest(
      baseConfig({
        method: "POST",
        bodyContentType: "text/plain",
        body: "x".repeat(1_048_577),
      })
    );
    assert.equal(oversized.ok, false);
    if (!oversized.ok) assert.equal(oversized.code, "INVALID_REQUEST");

    const validPost = buildLoopbackHttpRequest(
      baseConfig({
        method: "POST",
        bodyContentType: "application/json",
        body: '{"ok":true}',
      })
    );
    assert.equal(validPost.ok, true);
    if (validPost.ok) {
      assert.equal(validPost.request.headersRecord["Content-Type"], "application/json");
      assert.equal(validPost.request.bodyBuffer?.toString("utf8"), '{"ok":true}');
    }
  });
});
