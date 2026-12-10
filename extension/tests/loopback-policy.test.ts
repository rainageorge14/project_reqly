import test from "node:test";
import assert from "node:assert/strict";
import {
  composeAndValidateLoopbackRequestUrl,
  DEFAULT_LOCAL_BASE_URL,
  LOOPBACK_TRANSPORT_REQUIREMENTS,
  resolveOpenApiServerUrl,
  validateLoopbackBaseUrl,
  validateLoopbackUrl,
} from "../src/services/loopback-policy";

test("Loopback Policy — accepts valid localhost, IPv4, and IPv6 loopback URLs", () => {
  assert.equal(DEFAULT_LOCAL_BASE_URL, "http://localhost:3000");

  for (const url of [
    "http://localhost",
    "http://localhost:3000",
    "https://localhost:8443",
    "http://127.0.0.1",
    "http://127.0.0.1:8080",
    "http://[::1]",
    "http://[::1]:4000",
    "https://[::1]:8443",
    "http://localhost:1",
    "http://localhost:65535",
  ]) {
    const res = validateLoopbackBaseUrl(url);
    assert.equal(res.valid, true, `Expected valid for ${url}, got: ${res.error}`);
  }
});

test("Loopback Policy — rejects invalid and out-of-range ports", () => {
  for (const url of [
    "http://localhost:0",
    "http://localhost:65536",
    "http://localhost:99999",
    "http://localhost:",
    "http://localhost:abc",
    "http://localhost:3000:4000",
    "http://[::1]:",
    "http://[::1]:70000",
  ]) {
    const res = validateLoopbackBaseUrl(url);
    assert.equal(res.valid, false, `Expected rejection for ${url}`);
  }
});

test("Loopback Policy — rejects external domains, private LAN, cloud metadata, and link-local", () => {
  for (const url of [
    "https://api.example.com",
    "http://google.com:3000",
    "http://10.0.0.1:3000",
    "http://192.168.1.50:3000",
    "http://172.16.0.1:3000",
    "http://172.31.255.254:3000",
    "http://169.254.169.254/latest/meta-data/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://instance-data/latest/meta-data/",
    "http://100.100.100.200/latest/meta-data/",
    "http://169.254.1.1:3000",
    "http://[fe80::1]:3000",
    "http://[fd00::1]:3000",
  ]) {
    const res = validateLoopbackUrl(url, { allowQueryAndHash: true });
    assert.equal(res.valid, false, `Expected rejection for ${url}`);
  }
});

test("Loopback Policy — rejects unsupported protocols and embedded credentials", () => {
  for (const url of [
    "file:///etc/passwd",
    "ftp://localhost:21/files",
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "ws://localhost:3000",
    "http://user:pass@localhost:3000",
    "http://admin@127.0.0.1:3000",
    "http://:secret@[::1]:3000",
  ]) {
    const res = validateLoopbackUrl(url, { allowQueryAndHash: true });
    assert.equal(res.valid, false, `Expected rejection for ${url}`);
  }
});

test("Loopback Policy — rejects deceptive hostnames, trailing dots, and alternative/encoded IPs", () => {
  for (const url of [
    "http://localhost.evil.com:3000",
    "http://evil-localhost:3000",
    "http://127.0.0.1.nip.io:3000",
    "http://localhost.:3000",
    "http://0x7f000001:3000",
    "http://2130706433:3000",
    "http://0177.0.0.1:3000",
    "http://127.1:3000",
    "http://127.0.0.2:3000",
    "http://0.0.0.0:3000",
    "http://[::ffff:127.0.0.1]:3000",
    "http://[0:0:0:0:0:0:0:1]:3000",
    "http://%6c%6f%63%61%6c%68%6f%73%74:3000",
    "http://127.0.0.1%2e:3000",
  ]) {
    const res = validateLoopbackBaseUrl(url);
    assert.equal(res.valid, false, `Expected rejection for deceptive/alt host ${url}`);
  }
});

test("Loopback Policy — rejects malformed URLs, control chars, and base URL query/fragments", () => {
  for (const url of [
    "",
    "   ",
    "not-a-url",
    "http://",
    "http://[::1",
    "http://localhost:3000\n",
    "http://localhost:3000?token=abc",
    "http://localhost:3000#frag",
  ]) {
    const res = validateLoopbackBaseUrl(url);
    assert.equal(res.valid, false, `Expected rejection for malformed base URL ${JSON.stringify(url)}`);
  }
});

test("Loopback Policy — rejects absolute, protocol-relative, and encoded path overrides", () => {
  for (const endpointPath of [
    "https://evil.com/steal",
    "http://169.254.169.254/latest/meta-data/",
    "http:evil.com",
    "javascript:alert(1)",
    "//evil.com/steal",
    "///@evil.com\\steal",
    "/%2f/evil.com",
    "%2f%2fevil.com",
    "/api\\..\\evil",
    "/api/test\n",
  ]) {
    const res = composeAndValidateLoopbackRequestUrl({
      baseUrl: "http://localhost:3000",
      endpointPath,
    });
    assert.equal(
      res.valid,
      false,
      `Expected override rejection for endpointPath ${JSON.stringify(endpointPath)}`
    );
  }
});

test("Loopback Policy — safely composes encoded path params and query params on loopback origin", () => {
  const res = composeAndValidateLoopbackRequestUrl({
    baseUrl: "http://localhost:3000",
    endpointPath: "/api/users/{id}/items",
    pathParams: { id: "42/../../admin?x=1" },
    queryParams: [
      { key: "active", value: "true", enabled: true },
      { key: "ignored", value: "yes", enabled: false },
    ],
  });

  assert.equal(res.valid, true);
  assert.equal(
    res.normalizedUrl,
    "http://localhost:3000/api/users/42%2F..%2F..%2Fadmin%3Fx%3D1/items?active=true"
  );
});

test("Loopback Policy — OpenAPI server URLs never automatically override to external destinations", () => {
  const external = resolveOpenApiServerUrl([
    { url: "https://api.production.example.com/v1" },
  ]);
  assert.equal(external.overridden, false);
  assert.equal(external.baseUrl, DEFAULT_LOCAL_BASE_URL);
  assert.equal(external.rejectedServerUrl, "https://api.production.example.com/v1");

  const local = resolveOpenApiServerUrl([{ url: "http://127.0.0.1:4000/" }]);
  assert.equal(local.overridden, true);
  assert.equal(local.baseUrl, "http://127.0.0.1:4000");
});

test("Loopback Policy — transport contract enforces manual redirects, strict TLS, and IP pinning", () => {
  assert.equal(LOOPBACK_TRANSPORT_REQUIREMENTS.redirectMode, "manual");
  assert.equal(LOOPBACK_TRANSPORT_REQUIREMENTS.rejectUnauthorized, true);
  assert.equal(LOOPBACK_TRANSPORT_REQUIREMENTS.forwardCredentialsOnRedirect, false);
  assert.equal(LOOPBACK_TRANSPORT_REQUIREMENTS.revalidateTrustAndPolicyAtDispatch, true);
  assert.deepEqual(
    Array.from(LOOPBACK_TRANSPORT_REQUIREMENTS.pinResolutionToLoopbackIps).sort(),
    ["127.0.0.1", "::1"]
  );
});
