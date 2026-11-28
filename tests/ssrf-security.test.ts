import assert from "assert";
import { validateTargetUrl } from "../lib/api-testing/security";

export function runSsrfSecurityTests() {
  console.log("==================================================");
  console.log("RUNNING SSRF & PROTOCOL SECURITY SUITE");
  console.log("==================================================");

  let passed = 0;
  let failed = 0;

  function test(name: string, fn: () => void) {
    try {
      fn();
      console.log(`✔ [PASS] ${name}`);
      passed++;
    } catch (err) {
      console.error(`✖ [FAIL] ${name}`);
      console.error("  Error:", err);
      failed++;
    }
  }

  // 1. Valid URLs pass
  test("1. Valid public HTTP and HTTPS URLs pass verification", () => {
    assert.strictEqual(validateTargetUrl("https://api.example.com/v1").valid, true);
    assert.strictEqual(validateTargetUrl("http://api.example.com/health").valid, true);
    assert.strictEqual(validateTargetUrl("https://sub.domain.co.uk:8443/pets").valid, true);
  });

  // 2. Cloud metadata IP blocked
  test("2. Blocks AWS/GCP/Azure instance metadata IP (169.254.169.254)", () => {
    const res = validateTargetUrl("http://169.254.169.254/latest/meta-data/");
    assert.strictEqual(res.valid, false);
    assert.strictEqual(res.error?.includes("cloud metadata"), true);
  });

  // 3. Google Cloud metadata host blocked
  test("3. Blocks Google Cloud metadata hostname (metadata.google.internal)", () => {
    const res = validateTargetUrl("http://metadata.google.internal/computeMetadata/v1/");
    assert.strictEqual(res.valid, false);
    assert.strictEqual(res.error?.includes("cloud metadata"), true);
  });

  // 4. EC2 metadata alias blocked
  test("4. Blocks EC2 instance-data hostname alias", () => {
    const res = validateTargetUrl("http://instance-data/latest/meta-data/");
    assert.strictEqual(res.valid, false);
    assert.strictEqual(res.error?.includes("cloud metadata"), true);
  });

  // 5. Alibaba metadata blocked
  test("5. Blocks Alibaba Cloud metadata IP (100.100.100.200)", () => {
    const res = validateTargetUrl("http://100.100.100.200/latest/meta-data/");
    assert.strictEqual(res.valid, false);
    assert.strictEqual(res.error?.includes("cloud metadata"), true);
  });

  // 6. Link-local IPv4 range blocked
  test("6. Blocks IPv4 link-local range (169.254.x.x)", () => {
    const res = validateTargetUrl("http://169.254.1.1/secret");
    assert.strictEqual(res.valid, false);
    assert.strictEqual(res.error?.includes("link-local"), true);
  });

  // 7. Link-local IPv6 blocked
  test("7. Blocks IPv6 link-local addresses (fe80::...)", () => {
    const res = validateTargetUrl("http://[fe80::1]/service");
    assert.strictEqual(res.valid, false);
    assert.strictEqual(res.error?.includes("link-local"), true);
  });

  // 8. Dangerous protocols blocked
  test("8. Blocks non-HTTP protocols (file, ftp, javascript, data)", () => {
    assert.strictEqual(validateTargetUrl("file:///etc/passwd").valid, false);
    assert.strictEqual(validateTargetUrl("ftp://files.example.com").valid, false);
    assert.strictEqual(validateTargetUrl("javascript:alert(1)").valid, false);
    assert.strictEqual(validateTargetUrl("data:text/html,<html>").valid, false);
  });

  // 9. Malformed URLs rejected
  test("9. Rejects invalid and empty URL formats", () => {
    assert.strictEqual(validateTargetUrl("").valid, false);
    assert.strictEqual(validateTargetUrl("   ").valid, false);
    assert.strictEqual(validateTargetUrl("not-a-valid-url").valid, false);
  });

  console.log("==================================================");
  console.log(`TOTAL: ${passed + failed} | PASSED: ${passed} | FAILED: ${failed}`);
  console.log("==================================================");

  if (failed > 0) {
    process.exit(1);
  }
}

if (process.argv[1]?.endsWith("ssrf-security.test.ts")) {
  runSsrfSecurityTests();
}
