import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import {
  AuthenticationConfiguration,
  DiscoveredEndpoint,
  RequestHistoryEntry,
} from "../src/types/api";

test("Data Boundaries — persistent auth configuration stores only secretKeyId references", () => {
  const bearer: AuthenticationConfiguration = {
    type: "bearer",
    secretKeyId: "reqly.workspace1.bearer",
  };
  const apiKey: AuthenticationConfiguration = {
    type: "apiKey",
    headerName: "X-API-Key",
    location: "header",
    secretKeyId: "reqly.workspace1.apikey",
  };

  assert.equal("token" in bearer, false);
  assert.equal("value" in apiKey, false);
  assert.equal(bearer.secretKeyId, "reqly.workspace1.bearer");
});

test("Data Boundaries — endpoint identity preserves workspace, specId, multiple sources, and runtimeVerified=false", () => {
  const endpoint: DiscoveredEndpoint = {
    id: "workspace-a::spec-1::GET::/api/users/{slug}",
    workspaceFolder: "workspace-a",
    specId: "spec-1",
    method: "GET",
    path: "/api/users/{slug}",
    primarySource: "openapi",
    confidence: "confirmed",
    runtimeVerified: false,
    sources: [
      {
        source: "openapi",
        confidence: "confirmed",
        workspaceFolder: "workspace-a",
        specId: "spec-1",
        specTitle: "Users API",
        sourceFile: "openapi.yaml",
      },
      {
        source: "nextjs-app-router",
        confidence: "inferred",
        workspaceFolder: "workspace-a",
        sourceFile: "src/app/api/users/[...slug]/route.ts",
        lineNumber: 12,
      },
    ],
    tags: ["users"],
    parameters: [
      {
        name: "slug",
        location: "path",
        required: true,
        pathKind: "catch-all",
        enabled: true,
        value: "",
      },
    ],
  };

  assert.equal(endpoint.runtimeVerified, false);
  assert.equal(endpoint.sources.length, 2);
  assert.equal(endpoint.sources[0].confidence, "confirmed");
  assert.equal(endpoint.sources[1].confidence, "inferred");
  assert.equal(endpoint.parameters[0].pathKind, "catch-all");
});

test("Data Boundaries — sanitized RequestHistoryEntry omits raw bodies and tracks redaction summary", () => {
  const entry: RequestHistoryEntry = {
    id: "hist-1",
    timestamp: "2026-12-10T00:00:00.000Z",
    method: "POST",
    url: "http://localhost:3000/api/auth/login",
    status: 200,
    statusText: "OK",
    latencyMs: 42,
    sizeBytes: 128,
    redactedSummary: {
      hadAuth: true,
      headersRedacted: 1,
      queryParamsRedacted: 0,
      bodyOmitted: true,
    },
  };

  assert.equal(entry.redactedSummary.bodyOmitted, true);
  assert.equal("body" in entry, false);
  assert.equal("headers" in entry, false);
});

test("Data Boundaries — shared Phase 2A modules contain zero prohibited runtime imports", () => {
  const extensionRoot = path.resolve(__dirname, "..");
  // Resolve relative to reqly/extension whether run from source or temp bundle
  const candidates = [
    path.join(extensionRoot, "src", "types", "api.ts"),
    path.join(extensionRoot, "src", "types", "messages.ts"),
    path.join(extensionRoot, "src", "services", "loopback-policy.ts"),
  ];

  // When run from temp dir, fallback to cwd
  const files = candidates.every((p) => fs.existsSync(p))
    ? candidates
    : [
        path.join(process.cwd(), "src", "types", "api.ts"),
        path.join(process.cwd(), "src", "types", "messages.ts"),
        path.join(process.cwd(), "src", "services", "loopback-policy.ts"),
      ];

  const prohibited = [
    /from\s+["']vscode["']/,
    /from\s+["']@prisma\/client["']/,
    /from\s+["']next\//,
    /from\s+["']pg["']/,
    /from\s+["']@google\/generative-ai["']/,
    /from\s+["']react["']/,
    /from\s+["']node:/,
  ];

  for (const file of files) {
    assert.equal(fs.existsSync(file), true, `Missing source file ${file}`);
    const content = fs.readFileSync(file, "utf8");
    for (const pattern of prohibited) {
      assert.equal(
        pattern.test(content),
        false,
        `Prohibited dependency ${pattern} found in ${file}`
      );
    }
  }
});
