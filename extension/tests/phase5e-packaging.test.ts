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
    if (
      fs.existsSync(path.join(candidate, "package.json")) &&
      fs.existsSync(path.join(candidate, ".vscodeignore"))
    ) {
      return candidate;
    }
  }
  throw new Error("Could not locate extension root.");
}

const extensionRoot = resolveExtensionRoot();

describe("Phase 5E — VSIX Packaging Configuration, Exclusions & Archive Validation", () => {
  it("keeps production dist artifacts complete with zero source maps and valid non-recursive scripts", () => {
    const pkg = JSON.parse(
      fs.readFileSync(path.join(extensionRoot, "package.json"), "utf8")
    ) as {
      scripts?: Record<string, string>;
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };

    assert.equal(
      pkg.scripts?.package,
      "npm run typecheck && node esbuild.mjs --production"
    );
    assert.equal(pkg.scripts?.["vscode:prepublish"], "npm run package");
    assert.equal(pkg.scripts?.["vsix:list"], "vsce ls --no-dependencies");
    assert.equal(pkg.scripts?.["vsix:pack"], "node scripts/package-vsix.mjs");
    assert.equal(pkg.scripts?.["vsix:validate"], "node scripts/validate-vsix.mjs");

    // Ensure vscode:prepublish never calls vsix:pack or vsce package recursively
    assert.ok(!/vsce|vsix:pack/.test(pkg.scripts?.package ?? ""));
    assert.ok(!/vsce|vsix:pack/.test(pkg.scripts?.["vscode:prepublish"] ?? ""));
    assert.ok(typeof pkg.devDependencies?.["@vscode/vsce"] === "string");

    const distDir = path.join(extensionRoot, "dist");
    const distFiles = fs.readdirSync(distDir).sort();
    for (const required of [
      "extension.js",
      "styles.css",
      "ts-compiler.cjs",
      "webview.js",
    ]) {
      assert.equal(distFiles.includes(required), true, `Missing dist/${required}`);
    }
    assert.deepEqual(
      distFiles.filter((f) => f.endsWith(".map")),
      [],
      "Production dist/ must not retain .map files"
    );
  });

  it("enforces complete .vscodeignore, .gitignore, and predicted vsce ls inventory exclusions", () => {
    const vscodeIgnore = fs.readFileSync(
      path.join(extensionRoot, ".vscodeignore"),
      "utf8"
    );
    for (const rule of [
      "node_modules/**",
      "src/**",
      "webview/**",
      "tests/**",
      "scripts/**",
      "artifacts/**",
      "package-lock.json",
      "**/*.map",
      "dist/**/*.map",
      ".env",
      ".env.*",
      "*.vsix",
      "**/*.vsix",
    ]) {
      assert.equal(vscodeIgnore.includes(rule), true, `.vscodeignore missing ${rule}`);
    }

    const gitIgnore = fs.readFileSync(
      path.join(extensionRoot, ".gitignore"),
      "utf8"
    );
    assert.ok(gitIgnore.includes("artifacts/"));
    assert.ok(gitIgnore.includes("*.vsix"));

    const vsceEntrypoint = path.join(
      extensionRoot,
      "node_modules",
      "@vscode",
      "vsce",
      "vsce"
    );
    const lsRun = spawnSync(process.execPath, [vsceEntrypoint, "ls", "--no-dependencies"], {
      cwd: extensionRoot,
      encoding: "utf8",
    });
    assert.equal(lsRun.status, 0, `vsce ls failed: ${lsRun.stderr || lsRun.stdout}`);

    const listed = lsRun.stdout
      .split(/\r?\n/)
      .map((l) => l.trim().replace(/\\/g, "/"))
      .filter(Boolean);

    for (const expectedFile of [
      "package.json",
      "README.md",
      "CHANGELOG.md",
      "docs/INSTALLATION.md",
      "docs/PRIVACY.md",
      "docs/SECURITY.md",
      "docs/TROUBLESHOOTING.md",
      "media/reqly-icon.png",
      "media/reqly-activity.svg",
      "dist/extension.js",
      "dist/ts-compiler.cjs",
      "dist/webview.js",
      "dist/styles.css",
    ]) {
      assert.equal(
        listed.includes(expectedFile),
        true,
        `Predicted VSIX inventory missing ${expectedFile}`
      );
    }

    for (const entry of listed) {
      assert.ok(
        !/^(node_modules|src|webview|tests|scripts|artifacts|\.vscode|\.vscode-test)\//.test(
          entry
        ),
        `Excluded directory leaked into VSIX inventory: ${entry}`
      );
      assert.ok(!entry.endsWith(".map"), `Source map leaked: ${entry}`);
      assert.ok(!entry.endsWith(".vsix"), `Existing VSIX leaked: ${entry}`);
      assert.ok(!/^package-lock\.json$/i.test(entry), `Lockfile leaked: ${entry}`);
      assert.ok(!/^\.env/i.test(entry), `Env file leaked: ${entry}`);
    }
  });

  it("validates generated VSIX archive integrity and runs isolated extracted runtime smoke test", async () => {
    const validatorUrl = pathToFileURL(
      path.join(extensionRoot, "scripts", "validate-vsix.mjs")
    ).href;
    const mod = (await import(validatorUrl)) as {
      readAndVerifyVsixArchive: (vsixPath: string) => Array<{
        name: string;
        data: Buffer;
        uncompressedSize: number;
      }>;
      validateVsixArchive: (vsixPath?: string) => {
        vsixPath: string;
        sizeBytes: number;
        sha256: string;
        entryCount: number;
        entries: Array<{ name: string; uncompressedSize: number }>;
      };
    };

    const vsixPath = path.join(extensionRoot, "artifacts", "reqly-0.1.0.vsix");
    assert.equal(
      fs.existsSync(vsixPath),
      true,
      "Generated artifacts/reqly-0.1.0.vsix must exist for validation"
    );

    const summary = mod.validateVsixArchive(vsixPath);
    assert.ok(summary.sizeBytes > 0);
    assert.equal(summary.sha256.length, 64);
    assert.ok(summary.entries.some((e) => e.name === "extension/dist/ts-compiler.cjs"));
    assert.ok(summary.entries.some((e) => e.name === "extension/docs/PRIVACY.md"));

    // Extract actual VSIX archive into isolated temp dir and run standalone activation + discovery smoke check
    const extractDir = fs.mkdtempSync(path.join(os.tmpdir(), "reqly-vsix-smoke-"));
    try {
      const archiveEntries = mod.readAndVerifyVsixArchive(vsixPath);
      for (const entry of archiveEntries) {
        const dest = path.join(extractDir, ...entry.name.split("/"));
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.writeFileSync(dest, entry.data);
      }

      const extDir = path.join(extractDir, "extension");
      const entryFile = path.join(extDir, "dist", "extension.js");
      assert.equal(fs.existsSync(entryFile), true);
      assert.equal(fs.existsSync(path.join(extDir, "dist", "webview.js")), true);
      assert.equal(fs.existsSync(path.join(extDir, "dist", "styles.css")), true);
      assert.equal(fs.existsSync(path.join(extDir, "node_modules")), false);

      const oaWs = path.join(extractDir, "ws-openapi");
      const nextWs = path.join(extractDir, "ws-next");
      fs.mkdirSync(oaWs, { recursive: true });
      fs.mkdirSync(path.join(nextWs, "app", "api", "hello"), { recursive: true });
      fs.mkdirSync(path.join(nextWs, "app", "api", "items", "[id]"), { recursive: true });
      fs.writeFileSync(
        path.join(oaWs, "openapi.json"),
        JSON.stringify({
          openapi: "3.0.3",
          info: { title: "Extracted VSIX OA", version: "1.0.0" },
          paths: { "/api/oa-ping": { get: { responses: { "200": { description: "ok" } } } } },
        })
      );
      fs.writeFileSync(
        path.join(nextWs, "app", "api", "hello", "route.ts"),
        `export async function GET() { return Response.json({ ok: true }); }`
      );
      fs.writeFileSync(
        path.join(nextWs, "app", "api", "items", "[id]", "route.ts"),
        `export async function POST() { return Response.json({ created: true }); }`
      );

      const repoRootLower = path.resolve(extensionRoot, "..").toLowerCase();
      const smokeScript = `
        const Module = require("node:module");
        const assert = require("node:assert/strict");
        const path = require("node:path");
        const extDir = ${JSON.stringify(extDir)};
        const oaWs = ${JSON.stringify(oaWs)};
        const nextWs = ${JSON.stringify(nextWs)};
        const blockedRepoPrefix = ${JSON.stringify(repoRootLower)};
        const origLoad = Module._load;
        let tsChunkLoads = 0;
        let currentWorkspace = [{ name: "oa", uri: { fsPath: oaWs, scheme: "file", toString: () => "file://" + oaWs } }];
        let viewProvider = null;
        let folderListener = null;

        Module._load = function(request, parent, isMain) {
          const reqStr = String(request);
          if (reqStr === "vscode") {
            return {
              version: "1.90.0",
              Uri: {
                joinPath: (base, ...segs) => ({ fsPath: path.join(base.fsPath, ...segs), scheme: "file", toString: () => path.join(base.fsPath, ...segs) }),
              },
              ViewColumn: { One: 1 },
              workspace: {
                isTrusted: true,
                get workspaceFolders() { return currentWorkspace; },
                onDidGrantWorkspaceTrust: () => ({ dispose() {} }),
                onDidChangeWorkspaceFolders: (cb) => { folderListener = cb; return { dispose() {} }; },
                fs: {
                  createDirectory: async () => {},
                  writeFile: async () => {},
                  readFile: async () => { throw new Error("ENOENT"); },
                },
              },
              window: {
                createOutputChannel: () => ({ appendLine() {}, show() {}, dispose() {} }),
                registerWebviewViewProvider: (_id, prov) => { viewProvider = prov; return { dispose() {} }; },
                createWebviewPanel: () => ({ webview: {}, onDidDispose: () => ({ dispose() {} }), dispose() {} }),
                showWarningMessage: async () => undefined,
                showErrorMessage: async () => undefined,
                showOpenDialog: async () => undefined,
                showInputBox: async () => undefined,
              },
              commands: { registerCommand: () => ({ dispose() {} }) },
            };
          }
          if (reqStr === "typescript" || reqStr === "yaml" || reqStr === "react" || reqStr === "react-dom") {
            throw new Error("Blocked external npm dependency resolution: " + reqStr);
          }
          if (reqStr.toLowerCase().includes(blockedRepoPrefix)) {
            throw new Error("Blocked repository resolution: " + reqStr);
          }
          if (reqStr.endsWith("ts-compiler.cjs")) {
            tsChunkLoads++;
          }
          const loaded = origLoad.apply(this, arguments);
          if (parent && parent.filename && parent.filename.toLowerCase().startsWith(blockedRepoPrefix)) {
            throw new Error("Loaded parent inside original repo: " + parent.filename);
          }
          return loaded;
        };

        const ext = require(path.join(extDir, "dist", "extension.js"));
        ext.activate({
          extension: { packageJSON: { version: "0.1.0" } },
          extensionUri: { fsPath: extDir },
          secrets: { get: async () => undefined, store: async () => {}, delete: async () => {}, onDidChange: () => ({ dispose() {} }) },
          workspaceState: { get: () => undefined, update: async () => {} },
          subscriptions: [],
        });

        // Assert zero TS loads right after activate()
        assert.equal(tsChunkLoads, 0, "activate() must not load ts-compiler.cjs");

        let receiveHandler = null;
        const postedMessages = [];
        const fakeWebview = {
          options: {},
          html: "",
          cspSource: "vscode-webview://reqly-test",
          asWebviewUri: (u) => ({ toString: () => "vscode-webview://" + u.fsPath.replace(/\\\\/g, "/") }),
          postMessage: async (m) => { postedMessages.push(m); return true; },
          onDidReceiveMessage: (fn) => { receiveHandler = fn; return { dispose() {} }; },
        };
        viewProvider.resolveWebviewView({ webview: fakeWebview, onDidDispose: () => ({ dispose() {} }) });
        assert.ok(fakeWebview.html.includes("webview.js"));
        assert.ok(fakeWebview.html.includes("styles.css"));

        async function waitForScanResult(afterIndex) {
          for (let i = 0; i < 100; i++) {
            const found = postedMessages.slice(afterIndex).find((m) => m.type === "scanCompleted" || m.type === "scanError");
            if (found) return found;
            await new Promise((r) => setTimeout(r, 15));
          }
          throw new Error("Timed out waiting for scanCompleted message");
        }

        (async () => {
          const beforeOa = postedMessages.length;
          receiveHandler({ type: "scanWorkspace" });
          const oaDone = await waitForScanResult(beforeOa);
          assert.equal(oaDone.type, "scanCompleted", JSON.stringify(oaDone));
          // OpenAPI-only scan must leave tsChunkLoads === 0
          assert.equal(tsChunkLoads, 0, "OpenAPI-only discovery must not load ts-compiler.cjs");
          assert.ok(oaDone.payload.result.endpoints.some((e) => e.path === "/api/oa-ping"));

          // Switch workspace to Next.js routes -> loads ts-compiler.cjs once
          currentWorkspace = [{ name: "next", uri: { fsPath: nextWs, scheme: "file", toString: () => "file://" + nextWs } }];
          folderListener();
          await new Promise((r) => setTimeout(r, 30));

          const beforeNext1 = postedMessages.length;
          receiveHandler({ type: "scanWorkspace" });
          const nextDone1 = await waitForScanResult(beforeNext1);
          assert.equal(nextDone1.type, "scanCompleted", JSON.stringify(nextDone1));
          assert.equal(tsChunkLoads, 1, "First Next.js discovery must load ts-compiler.cjs exactly once");
          assert.ok(nextDone1.payload.result.endpoints.some((e) => e.method === "GET" && e.path === "/api/hello"));
          assert.ok(nextDone1.payload.result.endpoints.some((e) => e.method === "POST" && e.path === "/api/items/{id}"));

          // Repeat Next.js scan -> reuses cached compiler (tsChunkLoads still 1)
          const beforeNext2 = postedMessages.length;
          receiveHandler({ type: "scanWorkspace" });
          const nextDone2 = await waitForScanResult(beforeNext2);
          assert.equal(nextDone2.type, "scanCompleted", JSON.stringify(nextDone2));
          assert.equal(tsChunkLoads, 1, "Subsequent Next.js discovery must reuse loaded compiler");

          ext.deactivate();
          console.log(JSON.stringify({ ok: true, tsChunkLoads, oaEndpoints: oaDone.payload.result.endpoints.length, nextEndpoints: nextDone1.payload.result.endpoints.length }));
        })().catch((err) => { console.error(err); process.exit(1); });
      `;

      const smokeEnv = { ...process.env };
      delete smokeEnv.DATABASE_URL;
      delete smokeEnv.AI_API_KEY;
      const run = spawnSync(process.execPath, ["-e", smokeScript], {
        cwd: extractDir,
        encoding: "utf8",
        env: smokeEnv,
      });
      assert.equal(run.status, 0, `Extracted VSIX smoke test failed: ${run.stderr || run.stdout}`);
      const out = JSON.parse(run.stdout.trim()) as {
        ok: boolean;
        tsChunkLoads: number;
        oaEndpoints: number;
        nextEndpoints: number;
      };
      assert.equal(out.ok, true);
      assert.equal(out.tsChunkLoads, 1);
      assert.equal(out.oaEndpoints, 1);
      assert.equal(out.nextEndpoints, 2);
    } finally {
      fs.rmSync(extractDir, { recursive: true, force: true });
    }

    // Corrupt non-existent path fails cleanly
    assert.throws(
      () => mod.validateVsixArchive(path.join(os.tmpdir(), "missing-reqly.vsix")),
      /not found/i
    );
  });
});
