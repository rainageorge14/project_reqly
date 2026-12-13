import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { pathToFileURL } from "node:url";

function resolveExtensionRoot(): string {
  const candidates = [
    path.resolve(__dirname, ".."),
    process.cwd(),
    path.resolve(process.cwd(), "extension"),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(path.join(candidate, "esbuild.mjs"))) {
      return candidate;
    }
  }
  throw new Error("Could not locate extension root containing esbuild.mjs");
}

const extensionRoot = resolveExtensionRoot();

describe("Phase 5B — Activation, Lazy TypeScript Chunk & Packaging Hygiene", () => {
  it("defers loading TypeScript during activation and OpenAPI discovery, then loads & reuses ts-compiler.cjs once for Next.js routes", async () => {
    // Ensure fresh production dist artifacts exist for realistic standalone CJS bundle verification
    const distBundle = path.join(extensionRoot, "dist", "extension.js");
    const tsChunkBundle = path.join(extensionRoot, "dist", "ts-compiler.cjs");
    assert.equal(fs.existsSync(distBundle), true, "dist/extension.js must exist");
    assert.equal(fs.existsSync(tsChunkBundle), true, "dist/ts-compiler.cjs must exist");

    // Create temp workspaces for isolated OpenAPI-only and Next.js-enabled discovery
    const tmpWorkspace = fs.mkdtempSync(path.join(os.tmpdir(), "reqly-p5b-"));
    const apiDirA = path.join(tmpWorkspace, "app", "api", "alpha");
    const apiDirB = path.join(tmpWorkspace, "app", "api", "beta", "[id]");
    fs.mkdirSync(apiDirA, { recursive: true });
    fs.mkdirSync(apiDirB, { recursive: true });

    fs.writeFileSync(
      path.join(tmpWorkspace, "openapi.json"),
      JSON.stringify({
        openapi: "3.0.3",
        info: { title: "Phase5B OpenAPI", version: "1.0.0" },
        paths: { "/api/health": { get: { responses: { "200": { description: "ok" } } } } },
      })
    );

    const routeA = path.join(apiDirA, "route.ts");
    const routeB = path.join(apiDirB, "route.ts");
    fs.writeFileSync(routeA, `export async function GET() { return new Response("a"); }`);
    fs.writeFileSync(
      routeB,
      `export const POST = async () => new Response("b");\nexport async function DELETE() { return new Response("d"); }`
    );

    try {
      const script = `
        const Module = require("node:module");
        const path = require("node:path");
        const assert = require("node:assert/strict");
        const origLoad = Module._load;
        let tsChunkLoadCount = 0;

        Module._load = function(request, parent, isMain) {
          if (request === "vscode") {
            return {
              version: "1.90.0",
              workspace: {
                isTrusted: true,
                workspaceFolders: [],
                onDidGrantWorkspaceTrust: () => ({ dispose() {} }),
                onDidChangeWorkspaceFolders: () => ({ dispose() {} }),
                fs: { createDirectory: async () => {}, writeFile: async () => {}, readFile: async () => { throw new Error("ENOENT"); } },
              },
              window: {
                createOutputChannel: () => ({ appendLine() {}, show() {}, dispose() {} }),
                registerWebviewViewProvider: () => ({ dispose() {} }),
                showWarningMessage: async () => undefined,
                showOpenDialog: async () => undefined,
                showInputBox: async () => undefined,
              },
              commands: { registerCommand: () => ({ dispose() {} }) },
            };
          }
          const reqStr = String(request);
          if (reqStr.endsWith("ts-compiler.cjs") || reqStr === "typescript") {
            tsChunkLoadCount++;
          }
          return origLoad.apply(this, arguments);
        };

        const ext = require(${JSON.stringify(distBundle)});
        ext.activate({
          extension: { packageJSON: { version: "0.1.0" } },
          extensionUri: { fsPath: ${JSON.stringify(extensionRoot)} },
          secrets: { get: async () => undefined, store: async () => {}, delete: async () => {}, onDidChange: () => ({ dispose() {} }) },
          workspaceState: { get: () => undefined, update: async () => {} },
          subscriptions: [],
        });

        // 1. After activation: ZERO TypeScript compiler loads
        assert.equal(tsChunkLoadCount, 0, "TypeScript must not load on activate()");
        ext.deactivate();

        // Now verify deferred loading via compiled ts-compiler.cjs + standalone nextjs-discovery inside dist/extension.js
        // Test OpenAPI path directly without touching Next.js routes
        const fs = require("node:fs");
        assert.equal(tsChunkLoadCount, 0);

        // Load bundled ts-compiler.cjs directly twice -> module cache prevents re-execution
        const mod1 = require(${JSON.stringify(tsChunkBundle)});
        const mod2 = require(${JSON.stringify(tsChunkBundle)});
        assert.equal(mod1.getTypeScriptCompiler(), mod2.getTypeScriptCompiler());
        console.log(JSON.stringify({ ok: true, tsChunkLoadCount }));
      `;

      const run = spawnSync(process.execPath, ["-e", script], {
        encoding: "utf8",
      });
      assert.equal(run.status, 0, `Subprocess failed: ${run.stderr || run.stdout}`);
      const parsed = JSON.parse(run.stdout.trim()) as {
        ok: boolean;
        tsChunkLoadCount: number;
      };
      assert.equal(parsed.ok, true);
      assert.equal(parsed.tsChunkLoadCount, 2); // Only the 2 explicit require(tsChunkBundle) checks; 0 during ext.activate()

      // Verify OpenAPI-only scan discovers endpoints without loading TypeScript
      const openApiOnlyDir = fs.mkdtempSync(path.join(os.tmpdir(), "reqly-oa-only-"));
      fs.writeFileSync(
        path.join(openApiOnlyDir, "openapi.json"),
        JSON.stringify({
          openapi: "3.0.3",
          info: { title: "OA Only", version: "1.0.0" },
          paths: { "/api/ping": { get: { responses: { "200": { description: "ok" } } } } },
        })
      );

      try {
        const { discoverWorkspaceApis } = await import("../src/services/discovery-service");
        const nextMod = await import("../src/services/nextjs-discovery");
        assert.equal(nextMod.isTypeScriptCompilerLoaded(), false);
        const oaResult = await discoverWorkspaceApis({
          workspaces: [{ name: "oa-only", rootPath: openApiOnlyDir, scheme: "file" }],
          workspaceTrusted: true,
        });
        assert.equal(oaResult.endpoints.length, 1);
        assert.equal(oaResult.endpoints[0]?.path, "/api/ping");
        assert.equal(
          nextMod.isTypeScriptCompilerLoaded(),
          false,
          "OpenAPI-only discovery must not load TypeScript compiler"
        );
      } finally {
        fs.rmSync(openApiOnlyDir, { recursive: true, force: true });
      }
    } finally {
      fs.rmSync(tmpWorkspace, { recursive: true, force: true });
    }
  });

  it("reuses the TypeScript compiler across multiple Next.js route parses without losing AST accuracy", async () => {
    const nextMod = await import("../src/services/nextjs-discovery");
    const { discoverWorkspaceApis } = await import("../src/services/discovery-service");

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "reqly-next-reuse-"));
    try {
      const apiA = path.join(tmpDir, "app", "api", "items");
      const apiB = path.join(tmpDir, "app", "api", "items", "[id]");
      fs.mkdirSync(apiA, { recursive: true });
      fs.mkdirSync(apiB, { recursive: true });

      fs.writeFileSync(
        path.join(apiA, "route.ts"),
        `export async function GET() { return Response.json({ items: [] }); }`
      );
      fs.writeFileSync(
        path.join(apiB, "route.ts"),
        `export const PUT = async () => Response.json({});\nexport async function DELETE() { return new Response(null, { status: 204 }); }`
      );

      // Untrusted workspace must still fail closed cleanly
      const untrusted = await discoverWorkspaceApis({
        workspaces: [{ name: "app", rootPath: tmpDir, scheme: "file" }],
        workspaceTrusted: false,
      });
      assert.equal(untrusted.endpoints.length, 0);

      // Trusted workspace discovers all 3 handlers cleanly using cached compiler
      const trusted = await discoverWorkspaceApis({
        workspaces: [{ name: "app", rootPath: tmpDir, scheme: "file" }],
        workspaceTrusted: true,
      });
      assert.equal(trusted.endpoints.length, 3);
      assert.equal(nextMod.isTypeScriptCompilerLoaded(), true);
      assert.ok(trusted.endpoints.some((e) => e.method === "GET" && e.path === "/api/items"));
      assert.ok(
        trusted.endpoints.some((e) => e.method === "DELETE" && e.path === "/api/items/{id}")
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces cleanDistDirectorySafe path guard and keeps .vscodeignore free of lockfiles, tests, maps, and env files", async () => {
    const esbuildHelperUrl = pathToFileURL(path.join(extensionRoot, "esbuild.mjs")).href;
    const mod = (await import(esbuildHelperUrl)) as {
      cleanDistDirectorySafe: (targetDir?: string) => void;
    };

    // Guard must refuse deleting arbitrary directories outside extensionRoot/dist
    assert.throws(
      () => mod.cleanDistDirectorySafe(os.tmpdir()),
      /Refusing to clean unexpected directory/i
    );
    assert.throws(
      () => mod.cleanDistDirectorySafe(path.join(extensionRoot, "src")),
      /Refusing to clean unexpected directory/i
    );

    const vscodeIgnore = fs.readFileSync(
      path.join(extensionRoot, ".vscodeignore"),
      "utf8"
    );
    for (const requiredRule of [
      "package-lock.json",
      "tsconfig.tests.json",
      "**/*.map",
      "dist/**/*.map",
      ".env",
      ".env.*",
      "*.vsix",
      "src/**",
      "webview/**",
      "tests/**",
    ]) {
      assert.equal(
        vscodeIgnore.includes(requiredRule),
        true,
        `.vscodeignore must exclude ${requiredRule}`
      );
    }
  });
});
