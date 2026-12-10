import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  discoverWorkspaceApis,
  importManualOpenApiSpecification,
} from "../src/services/discovery-service";
import {
  DiscoveryFileSystem,
  nodeDiscoveryFileSystem,
} from "../src/services/discovery-fs";

function makeTempWorkspace(files: Record<string, string>): {
  root: string;
  cleanup: () => void;
} {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "reqly-discovery-"));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
  return {
    root,
    cleanup: () => fs.rmSync(root, { recursive: true, force: true }),
  };
}

describe("Workspace Discovery Orchestrator", () => {
  it("handles empty workspaces and missing workspace folders cleanly", async () => {
    const empty = await discoverWorkspaceApis({ workspaces: [] });
    assert.equal(empty.status, "completed");
    assert.equal(empty.scannedFiles, 0);
    assert.equal(empty.endpoints.length, 0);

    const missing = await discoverWorkspaceApis({
      workspaces: [{ name: "missing", rootPath: path.join(os.tmpdir(), "nonexistent-reqly-xyz") }],
    });
    assert.equal(missing.status, "completed");
    assert.equal(missing.endpoints.length, 0);
    assert.ok(missing.diagnostics.some((d) => d.code === "UNREADABLE_FILE"));
  });

  it("refuses automatic discovery in untrusted workspaces and skips remote/virtual schemes", async () => {
    const untrusted = await discoverWorkspaceApis({
      workspaces: [{ name: "ws", rootPath: os.tmpdir() }],
      workspaceTrusted: false,
    });
    assert.equal(untrusted.status, "failed");
    assert.equal(untrusted.endpoints.length, 0);

    const virtualWs = await discoverWorkspaceApis({
      workspaces: [{ name: "remote", rootPath: "/virtual", scheme: "vscode-vfs" }],
      workspaceTrusted: true,
    });
    assert.equal(virtualWs.status, "completed");
    assert.equal(virtualWs.endpoints.length, 0);
    assert.ok(virtualWs.diagnostics.some((d) => d.message.includes("vscode-vfs")));
  });

  it("isolates endpoints across multiple workspace folders and multiple applications", async () => {
    const ws1 = makeTempWorkspace({
      "apps/web/app/api/users/route.ts": "export async function GET() {}",
      "apps/admin/app/api/users/route.ts": "export async function GET() {}",
      "services/billing/openapi.yaml": `
openapi: "3.0.0"
info: { title: Billing, version: "1.0" }
paths:
  /api/users:
    get:
      responses: { "200": { description: ok } }
`,
    });
    const ws2 = makeTempWorkspace({
      "app/api/users/route.ts": "export async function GET() {}",
    });

    try {
      const res = await discoverWorkspaceApis({
        workspaces: [
          { name: "monorepo", rootPath: ws1.root },
          { name: "standalone", rootPath: ws2.root },
        ],
      });

      assert.equal(res.status, "completed");
      // 4 distinct GET /api/users across 3 apps in ws1 + 1 app in ws2 must NEVER merge
      assert.equal(res.endpoints.length, 4);
      const ids = new Set(res.endpoints.map((e) => e.id));
      assert.equal(ids.size, 4);
    } finally {
      ws1.cleanup();
      ws2.cleanup();
    }
  });

  it("merges OpenAPI and Next.js metadata within the same app root and preserves conflicts", async () => {
    const ws = makeTempWorkspace({
      "openapi.json": JSON.stringify({
        openapi: "3.0.3",
        info: { title: "App Spec", version: "1.0.0" },
        paths: {
          "/api/users/{userId}": {
            get: {
              summary: "Fetch user by ID",
              parameters: [
                {
                  name: "userId",
                  in: "path",
                  required: true,
                  schema: { type: "string" },
                },
              ],
              responses: { "200": { description: "User" } },
            },
          },
        },
      }),
      "app/api/users/[id]/route.ts": `
export async function GET() {}
export async function DELETE() {}
`,
    });

    try {
      const res = await discoverWorkspaceApis({
        workspaces: [{ name: "app", rootPath: ws.root }],
      });

      assert.equal(res.status, "completed");
      assert.equal(res.endpoints.length, 2);

      const getEp = res.endpoints.find((e) => e.method === "GET")!;
      assert.equal(getEp.primarySource, "openapi");
      assert.equal(getEp.confidence, "confirmed");
      assert.equal(getEp.summary, "Fetch user by ID");
      assert.equal(getEp.sources.length, 2);
      assert.ok(getEp.sources.some((s) => s.source === "openapi"));
      assert.ok(getEp.sources.some((s) => s.source === "nextjs-app-router"));
      // Preserves conflicting path param name ({userId} vs [id])
      assert.ok(getEp.warnings?.some((w) => w.includes("mismatch")));

      const delEp = res.endpoints.find((e) => e.method === "DELETE")!;
      assert.equal(delEp.primarySource, "nextjs-app-router");
      assert.equal(delEp.confidence, "inferred");
    } finally {
      ws.cleanup();
    }
  });

  it("keeps conflicting OpenAPI specs separate and reports duplicate Next.js route conflicts", async () => {
    const ws = makeTempWorkspace({
      "openapi.json": JSON.stringify({
        openapi: "3.0.0",
        info: { title: "Spec One", version: "1.0" },
        paths: { "/api/ping": { get: { responses: { "200": { description: "one" } } } } },
      }),
      "openapi.yaml": `
openapi: "3.0.0"
info: { title: Spec Two, version: "2.0" }
paths:
  /api/ping:
    get:
      responses: { "200": { description: two } }
`,
      "app/api/(v1)/items/route.ts": "export async function GET() {}",
      "app/api/(v2)/items/route.ts": "export async function GET() {}",
    });

    try {
      const res = await discoverWorkspaceApis({
        workspaces: [{ name: "app", rootPath: ws.root }],
      });

      assert.equal(res.status, "completed");
      const pingEndpoints = res.endpoints.filter((e) => e.path === "/api/ping");
      assert.equal(pingEndpoints.length, 2);
      assert.notEqual(pingEndpoints[0].specId, pingEndpoints[1].specId);
      assert.ok(
        pingEndpoints[0].warnings?.some((w) => w.includes("Conflicting OpenAPI"))
      );

      const itemsEndpoints = res.endpoints.filter((e) => e.path === "/api/items");
      assert.equal(itemsEndpoints.length, 1);
      assert.equal(itemsEndpoints[0].sources.length, 2);
      assert.ok(
        res.diagnostics.some((d) =>
          d.message.includes("Duplicate Next.js App Router handler")
        )
      );
    } finally {
      ws.cleanup();
    }
  });

  it("ignores excluded directories like node_modules, .next, dist, and .git", async () => {
    const ws = makeTempWorkspace({
      "node_modules/pkg/openapi.json": JSON.stringify({
        openapi: "3.0.0",
        info: { title: "Ignored", version: "1.0" },
        paths: { "/ignored": { get: { responses: { "200": { description: "x" } } } } },
      }),
      ".next/server/app/api/hidden/route.js": "export async function GET() {}",
      "dist/app/api/distroute/route.js": "export async function GET() {}",
      ".git/hooks/openapi.yaml": "openapi: '3.0.0'",
      "app/api/real/route.ts": "export async function GET() {}",
    });

    try {
      const res = await discoverWorkspaceApis({
        workspaces: [{ name: "app", rootPath: ws.root }],
      });

      assert.equal(res.status, "completed");
      assert.equal(res.endpoints.length, 1);
      assert.equal(res.endpoints[0].path, "/api/real");
    } finally {
      ws.cleanup();
    }
  });

  it("enforces file count, endpoint count, byte budget limits, and reports truncation diagnostics", async () => {
    const ws = makeTempWorkspace({
      "app/api/a/route.ts": "export async function GET() {}\nexport async function POST() {}",
      "app/api/b/route.ts": "export async function GET() {}\nexport async function POST() {}",
      "app/api/c/route.ts": "export async function GET() {}\nexport async function POST() {}",
      "app/api/d/route.ts": "export async function GET() {}",
    });

    try {
      const fileLimitRes = await discoverWorkspaceApis({
        workspaces: [{ name: "app", rootPath: ws.root }],
        limits: { maxCandidateFiles: 2 },
      });
      assert.equal(fileLimitRes.scannedFiles, 2);
      assert.ok(
        fileLimitRes.diagnostics.some((d) => d.code === "SCAN_LIMIT_REACHED")
      );

      const endpointLimitRes = await discoverWorkspaceApis({
        workspaces: [{ name: "app", rootPath: ws.root }],
        limits: { maxEndpoints: 3 },
      });
      assert.ok(
        endpointLimitRes.diagnostics.some((d) => d.code === "SCAN_LIMIT_REACHED")
      );
      assert.ok(endpointLimitRes.endpoints.length <= 3);

      const byteLimitRes = await discoverWorkspaceApis({
        workspaces: [{ name: "app", rootPath: ws.root }],
        limits: { maxTotalScanBytes: 40 },
      });
      assert.ok(
        byteLimitRes.diagnostics.some((d) => d.code === "SCAN_LIMIT_REACHED")
      );
    } finally {
      ws.cleanup();
    }
  });

  it("supports cancellation before and during workspace scans", async () => {
    const ws = makeTempWorkspace({
      "app/api/one/route.ts": "export async function GET() {}",
      "app/api/two/route.ts": "export async function GET() {}",
    });

    try {
      const preCancelled = await discoverWorkspaceApis({
        workspaces: [{ name: "app", rootPath: ws.root }],
        cancellationToken: { isCancellationRequested: true },
      });
      assert.equal(preCancelled.status, "cancelled");
      assert.equal(preCancelled.endpoints.length, 0);

      let cancelled = false;
      const midCancelled = await discoverWorkspaceApis({
        workspaces: [{ name: "app", rootPath: ws.root }],
        cancellationToken: {
          get isCancellationRequested() {
            return cancelled;
          },
        },
        onProgress() {
          cancelled = true;
        },
      });
      assert.equal(midCancelled.status, "cancelled");
    } finally {
      ws.cleanup();
    }
  });

  it("handles unreadable files and prevents symlink escapes outside the workspace root", async () => {
    const wsRoot = path.resolve(os.tmpdir(), "reqly-symlink-ws");
    const outsideTarget = path.resolve(os.tmpdir(), "outside-secret-openapi.yaml");

    let readOutsideCalled = false;
    const mockFs: DiscoveryFileSystem = {
      async lstat(targetPath) {
        if (targetPath === wsRoot) {
          return { size: 0, isFile: false, isDirectory: true, isSymbolicLink: false };
        }
        if (targetPath === path.join(wsRoot, "escape-openapi.yaml")) {
          return { size: 100, isFile: false, isDirectory: false, isSymbolicLink: true };
        }
        if (targetPath === path.join(wsRoot, "broken-openapi.json")) {
          return { size: 50, isFile: true, isDirectory: false, isSymbolicLink: false };
        }
        return { size: 10, isFile: true, isDirectory: false, isSymbolicLink: false };
      },
      async realpath(targetPath) {
        if (targetPath === path.join(wsRoot, "escape-openapi.yaml")) {
          return outsideTarget;
        }
        return targetPath;
      },
      async readdir() {
        return [
          {
            name: "broken-openapi.json",
            isFile: true,
            isDirectory: false,
            isSymbolicLink: false,
          },
          {
            name: "escape-openapi.yaml",
            isFile: false,
            isDirectory: false,
            isSymbolicLink: true,
          },
        ];
      },
      async readTextFileBounded(filePath) {
        if (filePath.includes("escape-openapi")) {
          readOutsideCalled = true;
        }
        throw new Error("EACCES: permission denied");
      },
    };

    const res = await discoverWorkspaceApis({
      workspaces: [{ name: "ws", rootPath: wsRoot }],
      fs: mockFs,
    });

    assert.equal(readOutsideCalled, false);
    assert.equal(res.status, "completed");
    assert.ok(
      res.diagnostics.some((d) => d.code === "SYMLINK_OUTSIDE_WORKSPACE")
    );
    assert.ok(res.diagnostics.some((d) => d.code === "UNREADABLE_FILE"));

    // Also test manual OpenAPI import rejecting path outside workspace
    const manualRes = await importManualOpenApiSpecification({
      filePath: path.join(wsRoot, "escape-openapi.yaml"),
      workspaceFolder: "ws",
      workspaceRootPath: wsRoot,
      fs: mockFs,
    });
    assert.equal(manualRes.success, false);
    if (!manualRes.success) {
      assert.equal(manualRes.diagnostics[0].code, "SYMLINK_OUTSIDE_WORKSPACE");
    }

    // Sanity check nodeDiscoveryFileSystem still exists cleanly
    assert.equal(typeof nodeDiscoveryFileSystem.readTextFileBounded, "function");
  });
});
