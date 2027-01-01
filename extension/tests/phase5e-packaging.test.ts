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
      "LICENSE",
      "THIRD_PARTY_NOTICES.txt",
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

    const vsixPath = path.join(
      extensionRoot,
      "artifacts",
      "marketplace-candidate",
      "reqly-studio-0.1.1.vsix"
    );
    assert.equal(
      fs.existsSync(vsixPath),
      true,
      "Generated artifacts/marketplace-candidate/reqly-studio-0.1.1.vsix must exist for validation"
    );

    const summary = mod.validateVsixArchive(vsixPath);
    assert.ok(summary.sizeBytes > 0);
    assert.equal(summary.sha256.length, 64);
    assert.ok(summary.entries.some((e) => e.name === "extension/dist/ts-compiler.cjs"));
    assert.ok(summary.entries.some((e) => e.name === "extension/docs/PRIVACY.md"));
    assert.ok(
      summary.entries.some(
        (e) =>
          e.name.toLowerCase() === "extension/license.txt" ||
          e.name.toLowerCase() === "extension/license"
      )
    );
    assert.ok(
      summary.entries.some(
        (e) => e.name.toLowerCase() === "extension/third_party_notices.txt"
      )
    );

    // Extract actual VSIX archive into isolated temp dir and run standalone activation + discovery smoke check
    const extractDir = fs.mkdtempSync(path.join(os.tmpdir(), "reqly-vsix-smoke-"));
    try {
      const archiveEntries = mod.readAndVerifyVsixArchive(vsixPath);
      for (const entry of archiveEntries) {
        const dest = path.join(extractDir, ...entry.name.split("/"));
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.writeFileSync(dest, entry.data);
      }

      // Verify all non-HTTP relative links inside extracted VSIX docs resolve cleanly without broken ../LICENSE links
      const exactEntries = new Set(archiveEntries.map((e) => e.name));
      const lowerEntries = new Set(archiveEntries.map((e) => e.name.toLowerCase()));
      const linkRx = /!?\[[^\]]*\]\(([^)]+)\)/g;
      for (const entry of archiveEntries) {
        if (!entry.name.startsWith("extension/docs/") || !entry.name.endsWith(".md")) {
          continue;
        }
        const docText = entry.data.toString("utf8");
        assert.equal(
          docText.includes("](../LICENSE)"),
          false,
          `${entry.name} must not contain broken relative ../LICENSE link inside VSIX`
        );
        let match: RegExpExecArray | null;
        while ((match = linkRx.exec(docText)) !== null) {
          const target = match[1].split("#")[0].trim();
          if (!target || /^https?:\/\//i.test(target)) continue;
          const resolved = path.posix.normalize(
            path.posix.join(path.posix.dirname(entry.name), target)
          );
          if (target === "../README.md") {
            assert.equal(
              lowerEntries.has(resolved.toLowerCase()),
              true,
              `${entry.name} target ${target} missing even case-insensitively (${resolved})`
            );
          } else {
            assert.equal(
              exactEntries.has(resolved),
              true,
              `${entry.name} relative link target ${target} does not match exact VSIX entry ${resolved}`
            );
          }
        }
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
          extension: { packageJSON: { version: "0.1.1" } },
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

  it("enforces safe artifact paths, overwrite protection, missing-legal rejection, and preserves reviewed artifacts", async () => {
    const crypto = await import("node:crypto");
    const zlib = await import("node:zlib");
    const packUrl = pathToFileURL(
      path.join(extensionRoot, "scripts", "package-vsix.mjs")
    ).href;
    const validatorUrl = pathToFileURL(
      path.join(extensionRoot, "scripts", "validate-vsix.mjs")
    ).href;

    const packMod = (await import(packUrl)) as {
      resolveSafeArtifactOutputPath: (rawOut?: string, root?: string) => string;
      assertPackagingLegalPrerequisites: (root?: string) => void;
      ensureArtifactDestinationDoesNotOverwrite: (
        dest: string,
        allowOverwrite?: boolean
      ) => void;
    };
    const valMod = (await import(validatorUrl)) as {
      validateVsixArchive: (vsixPath: string) => unknown;
    };

    // 1. Unsafe / traversal / drive-relative / UNC / ADS / non-vsix / protected artifact output paths rejected
    assert.throws(() => packMod.resolveSafeArtifactOutputPath("", extensionRoot), /empty path/i);
    assert.throws(
      () => packMod.resolveSafeArtifactOutputPath("artifacts/bad\0.vsix", extensionRoot),
      /control characters/i
    );
    assert.throws(
      () => packMod.resolveSafeArtifactOutputPath("C:bad.vsix", extensionRoot),
      /drive-relative/i
    );
    assert.throws(
      () => packMod.resolveSafeArtifactOutputPath("\\\\server\\share\\bad.vsix", extensionRoot),
      /UNC or device paths/i
    );
    assert.throws(
      () => packMod.resolveSafeArtifactOutputPath("//server/share/bad.vsix", extensionRoot),
      /UNC or device paths/i
    );
    assert.throws(
      () => packMod.resolveSafeArtifactOutputPath("artifacts/bad.vsix:ads", extensionRoot),
      /segment|vsix/i
    );
    assert.throws(
      () => packMod.resolveSafeArtifactOutputPath("artifacts/bad.vsix.", extensionRoot),
      /segment|vsix/i
    );
    assert.throws(
      () => packMod.resolveSafeArtifactOutputPath("../outside.vsix", extensionRoot),
      /inside extension\/artifacts/i
    );
    assert.throws(
      () => packMod.resolveSafeArtifactOutputPath("artifacts/../outside.vsix", extensionRoot),
      /inside extension\/artifacts/i
    );
    assert.throws(
      () => packMod.resolveSafeArtifactOutputPath("src/bad.vsix", extensionRoot),
      /inside extension\/artifacts/i
    );
    assert.throws(
      () => packMod.resolveSafeArtifactOutputPath("artifacts/bad.txt", extensionRoot),
      /\.vsix/i
    );
    assert.throws(
      () => packMod.resolveSafeArtifactOutputPath("artifacts/reqly-0.1.0.vsix", extensionRoot),
      /protected previously reviewed artifact/i
    );
    assert.throws(
      () => packMod.resolveSafeArtifactOutputPath("artifacts/REQLY-0.1.0.VSIX", extensionRoot),
      /protected previously reviewed artifact/i
    );
    assert.throws(
      () =>
        packMod.resolveSafeArtifactOutputPath(
          "artifacts/reqly-0.1.0-theme-refinement.vsix",
          extensionRoot
        ),
      /protected previously reviewed artifact/i
    );
    assert.throws(
      () =>
        packMod.resolveSafeArtifactOutputPath(
          "artifacts/release-candidate/reqly-0.1.0.vsix",
          extensionRoot
        ),
      /protected previously reviewed artifact/i
    );
    for (const protectedRel of [
      "artifacts/final-review/reqly-0.1.0.vsix",
      "artifacts/docs-link-hotfix/reqly-0.1.0.vsix",
      "artifacts/public-release/reqly-0.1.0.vsix",
    ]) {
      assert.throws(
        () => packMod.resolveSafeArtifactOutputPath(protectedRel, extensionRoot),
        /protected previously reviewed artifact/i
      );
    }

    // 2. Existing artifact overwrite prevented unless explicitly overridden, plus symlink/junction & dir containment
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "reqly-pack-guard-"));
    try {
      const existingDummy = path.join(tmpDir, "existing.vsix");
      fs.writeFileSync(existingDummy, "dummy");
      assert.throws(
        () => packMod.ensureArtifactDestinationDoesNotOverwrite(existingDummy, false),
        /Refusing to overwrite existing VSIX artifact/i
      );
      assert.throws(
        () =>
          packMod.ensureArtifactDestinationDoesNotOverwrite(
            path.join(extensionRoot, "artifacts", "reqly-0.1.0.vsix"),
            true
          ),
        /protected previously reviewed artifact/i
      );

      // Isolated fake extension root for symlink / junction / directory / dangling target negative tests
      const fakeRoot = path.join(tmpDir, "fake-ext");
      const externalDir = path.join(tmpDir, "external-target");
      const fakeArtifacts = path.join(fakeRoot, "artifacts");
      fs.mkdirSync(fakeArtifacts, { recursive: true });
      fs.mkdirSync(externalDir, { recursive: true });

      const existingDirTarget = path.join(fakeArtifacts, "dir.vsix");
      fs.mkdirSync(existingDirTarget, { recursive: true });
      assert.throws(
        () => packMod.resolveSafeArtifactOutputPath("artifacts/dir.vsix", fakeRoot),
        /cannot be a symlink, junction, or directory/i
      );

      const linkType = process.platform === "win32" ? "junction" : "dir";
      const escapedParentLink = path.join(fakeArtifacts, "escape-link");
      fs.symlinkSync(externalDir, escapedParentLink, linkType);
      assert.throws(
        () => packMod.resolveSafeArtifactOutputPath("artifacts/escape-link/out.vsix", fakeRoot),
        /symlinks, junctions, and non-directories are not allowed/i
      );

      const linkedRoot = path.join(tmpDir, "linked-artifacts-ext");
      fs.mkdirSync(linkedRoot, { recursive: true });
      fs.symlinkSync(externalDir, path.join(linkedRoot, "artifacts"), linkType);
      assert.throws(
        () => packMod.resolveSafeArtifactOutputPath("artifacts/sub/out.vsix", linkedRoot),
        /must be a real directory, not a symlink or junction/i
      );

      // Dangling file symlink detection (when OS allows file symlinks)
      const danglingTarget = path.join(fakeArtifacts, "dangling.vsix");
      let fileSymlinkCreated = false;
      try {
        fs.symlinkSync(path.join(externalDir, "nonexistent.vsix"), danglingTarget, "file");
        fileSymlinkCreated = true;
      } catch {
        // Windows without Developer Mode / elevated privilege may forbid file symlinks cleanly
      }
      if (fileSymlinkCreated) {
        assert.throws(
          () => packMod.resolveSafeArtifactOutputPath("artifacts/dangling.vsix", fakeRoot),
          /symlink, junction, or directory/i
        );
      }

      // 3. Missing LICENSE / THIRD_PARTY_NOTICES.txt pre-pack rejection
      fs.writeFileSync(path.join(tmpDir, "THIRD_PARTY_NOTICES.txt"), "ok");
      assert.throws(
        () => packMod.assertPackagingLegalPrerequisites(tmpDir),
        /Missing required legal file.*LICENSE/i
      );
      fs.writeFileSync(path.join(tmpDir, "LICENSE"), "MIT License");
      fs.rmSync(path.join(tmpDir, "THIRD_PARTY_NOTICES.txt"));
      assert.throws(
        () => packMod.assertPackagingLegalPrerequisites(tmpDir),
        /Missing required legal file.*THIRD_PARTY_NOTICES\.txt/i
      );

      // 4. Synthetic VSIX archives missing LICENSE or THIRD_PARTY_NOTICES.txt or containing forbidden entries fail validation
      const writeStoredZip = (zipPath: string, entries: Array<{ name: string; data: Buffer }>) => {
        const localParts: Buffer[] = [];
        const centralParts: Buffer[] = [];
        let offset = 0;

        for (const e of entries) {
          const nameBuf = Buffer.from(e.name, "utf8");
          const crc = zlib.crc32(e.data) >>> 0;
          const local = Buffer.alloc(30 + nameBuf.length);
          local.writeUInt32LE(0x04034b50, 0);
          local.writeUInt16LE(20, 4);
          local.writeUInt16LE(0, 6);
          local.writeUInt16LE(0, 8);
          local.writeUInt16LE(0, 10);
          local.writeUInt16LE(0, 12);
          local.writeUInt32LE(crc, 14);
          local.writeUInt32LE(e.data.length, 18);
          local.writeUInt32LE(e.data.length, 22);
          local.writeUInt16LE(nameBuf.length, 26);
          local.writeUInt16LE(0, 28);
          nameBuf.copy(local, 30);

          const central = Buffer.alloc(46 + nameBuf.length);
          central.writeUInt32LE(0x02014b50, 0);
          central.writeUInt16LE(20, 4);
          central.writeUInt16LE(20, 6);
          central.writeUInt16LE(0, 8);
          central.writeUInt16LE(0, 10);
          central.writeUInt16LE(0, 12);
          central.writeUInt16LE(0, 14);
          central.writeUInt32LE(crc, 16);
          central.writeUInt32LE(e.data.length, 20);
          central.writeUInt32LE(e.data.length, 24);
          central.writeUInt16LE(nameBuf.length, 28);
          central.writeUInt16LE(0, 30);
          central.writeUInt16LE(0, 32);
          central.writeUInt16LE(0, 34);
          central.writeUInt16LE(0, 36);
          central.writeUInt32LE(0, 38);
          central.writeUInt32LE(offset, 42);
          nameBuf.copy(central, 46);

          localParts.push(local, e.data);
          centralParts.push(central);
          offset += local.length + e.data.length;
        }

        const centralBuf = Buffer.concat(centralParts);
        const eocd = Buffer.alloc(22);
        eocd.writeUInt32LE(0x06054b50, 0);
        eocd.writeUInt16LE(0, 4);
        eocd.writeUInt16LE(0, 6);
        eocd.writeUInt16LE(entries.length, 8);
        eocd.writeUInt16LE(entries.length, 10);
        eocd.writeUInt32LE(centralBuf.length, 12);
        eocd.writeUInt32LE(offset, 16);
        eocd.writeUInt16LE(0, 20);

        fs.writeFileSync(zipPath, Buffer.concat([...localParts, centralBuf, eocd]));
      };

      const baseEntries = [
        { name: "[Content_Types].xml", data: Buffer.from("<Types/>") },
        {
          name: "extension.vsixmanifest",
          data: Buffer.from(
            'Id="reqly-studio" Version="0.1.1" Publisher="rainageorge" Value="^1.90.0"'
          ),
        },
        {
          name: "extension/package.json",
          data: Buffer.from(
            JSON.stringify({
              name: "reqly-studio",
              publisher: "rainageorge",
              version: "0.1.1",
              license: "MIT",
              main: "./dist/extension.js",
              engines: { vscode: "^1.90.0" },
            })
          ),
        },
        { name: "extension/readme.md", data: Buffer.from("# Reqly") },
        { name: "extension/changelog.md", data: Buffer.from("# Changelog") },
        { name: "extension/docs/INSTALLATION.md", data: Buffer.from("# Install") },
        { name: "extension/docs/PRIVACY.md", data: Buffer.from("# Privacy") },
        { name: "extension/docs/SECURITY.md", data: Buffer.from("# Security") },
        { name: "extension/docs/TROUBLESHOOTING.md", data: Buffer.from("# Troubleshoot") },
        { name: "extension/media/reqly-icon.png", data: Buffer.from("png") },
        { name: "extension/media/reqly-activity.svg", data: Buffer.from("<svg/>") },
        { name: "extension/dist/extension.js", data: Buffer.from("exports.activate=()=>{}") },
        { name: "extension/dist/ts-compiler.cjs", data: Buffer.from("module.exports={}") },
        { name: "extension/dist/webview.js", data: Buffer.from("(()=>{})()") },
        { name: "extension/dist/styles.css", data: Buffer.from("body{}") },
      ];

      const validLicense = {
        name: "extension/LICENSE.txt",
        data: Buffer.from(
          "MIT License Copyright (c) 2026 Raina George LICENSING SCOPE STATEMENT lib/openapi/index.ts lib/openapi/normalizer.ts lib/openapi/parser.ts lib/openapi/resolver.ts lib/openapi/validator.ts lib/openapi/types.ts"
        ),
      };
      const validNotices = {
        name: "extension/THIRD_PARTY_NOTICES.txt",
        data: Buffer.from(
          "react react-dom scheduler yaml typescript Copyright (c) Meta Platforms, Inc. and affiliates. Copyright Eemeli Aro Apache License TypeScript ThirdPartyNotices"
        ),
      };

      const noLicenseZip = path.join(tmpDir, "no-license.vsix");
      writeStoredZip(noLicenseZip, [...baseEntries, validNotices]);
      assert.throws(
        () => valMod.validateVsixArchive(noLicenseZip),
        /Missing required archive entry.*license/i
      );

      const noNoticeZip = path.join(tmpDir, "no-notice.vsix");
      writeStoredZip(noNoticeZip, [...baseEntries, validLicense]);
      assert.throws(
        () => valMod.validateVsixArchive(noNoticeZip),
        /Missing required archive entry.*third_party_notices/i
      );

      const forbiddenZip = path.join(tmpDir, "forbidden.vsix");
      writeStoredZip(forbiddenZip, [
        ...baseEntries,
        validLicense,
        validNotices,
        { name: "extension/.env", data: Buffer.from("SECRET=1") },
      ]);
      assert.throws(
        () => valMod.validateVsixArchive(forbiddenZip),
        /Forbidden archive entry detected: extension\/\.env/i
      );

      // Identity mismatch rejections (wrong name, wrong publisher, wrong version)
      const wrongIdentityCases = [
        { name: "reqly", publisher: "rainageorge", version: "0.1.1" },
        { name: "reqly-studio", publisher: "other-pub", version: "0.1.1" },
        { name: "reqly-studio", publisher: "rainageorge", version: "0.1.0" },
      ];
      for (const [idx, badId] of wrongIdentityCases.entries()) {
        const badZip = path.join(tmpDir, `wrong-id-${idx}.vsix`);
        writeStoredZip(badZip, [
          ...baseEntries.filter(
            (e) => e.name !== "extension.vsixmanifest" && e.name !== "extension/package.json"
          ),
          {
            name: "extension.vsixmanifest",
            data: Buffer.from(
              `Id="${badId.name}" Version="${badId.version}" Publisher="${badId.publisher}" Value="^1.90.0"`
            ),
          },
          {
            name: "extension/package.json",
            data: Buffer.from(
              JSON.stringify({
                name: badId.name,
                publisher: badId.publisher,
                version: badId.version,
                license: "MIT",
                main: "./dist/extension.js",
                engines: { vscode: "^1.90.0" },
              })
            ),
          },
          validLicense,
          validNotices,
        ]);
        assert.throws(
          () => valMod.validateVsixArchive(badZip),
          /identity or license mismatch/i
        );
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    // 5. Previously reviewed VSIX artifacts must retain exact expected SHA-256 checksums
    const shaOf = (rel: string) =>
      crypto
        .createHash("sha256")
        .update(fs.readFileSync(path.join(extensionRoot, rel)))
        .digest("hex");

    assert.equal(
      shaOf(path.join("artifacts", "reqly-0.1.0.vsix")),
      "4eb099124bc5fa2b2434568fc9abd514e82b3e249778aab6b3b33375bcd98c18"
    );
    assert.equal(
      shaOf(path.join("artifacts", "reqly-0.1.0-theme-refinement.vsix")),
      "47f34a0b73bdfd9e2866312ebb4e23cb3a20e9efd8c28d59f036fc35061d9dac"
    );
    assert.equal(
      shaOf(path.join("artifacts", "release-candidate", "reqly-0.1.0.vsix")),
      "a617f9bda3a484e0500e23bf7960c752d5f716a27ab68b670671dcdd89ef2cb1"
    );
    assert.equal(
      shaOf(path.join("artifacts", "final-review", "reqly-0.1.0.vsix")),
      "d34751e50b6ff2b5afae8357d9719ad3b37fb0a02800295f07d4b7ef3f0ddfec"
    );
    assert.equal(
      shaOf(path.join("artifacts", "docs-link-hotfix", "reqly-0.1.0.vsix")),
      "0d020fe0c2f804df24563cd306cfb9f6b256619578aa848460a4305c76f2f19f"
    );
    assert.equal(
      shaOf(path.join("artifacts", "public-release", "reqly-0.1.0.vsix")),
      "71c1793a4760a4aa18fa822b2d2cb1748a1e7c30f82ce72c21b4f9535c33070e"
    );
  });

  it("validates immutable GitHub README URLs, forwards VSCE flags securely, and preserves offline README links", async () => {
    const packUrl = pathToFileURL(
      path.join(extensionRoot, "scripts", "package-vsix.mjs")
    ).href;
    const validatorUrl = pathToFileURL(
      path.join(extensionRoot, "scripts", "validate-vsix.mjs")
    ).href;

    const packMod = (await import(packUrl)) as {
      parsePackCliArgs: (argv: string[]) => {
        outArg: string;
        overwrite: boolean;
        baseContentUrl?: string;
        baseImagesUrl?: string;
      };
      validateImmutableVsceUrlPair: (
        content?: string,
        images?: string
      ) => { baseContentUrl: string; baseImagesUrl: string; commitSha: string } | null;
      packageExtensionVsix: (options: Record<string, unknown>) => string;
    };
    const valMod = (await import(validatorUrl)) as {
      readAndVerifyVsixArchive: (vsixPath: string) => Array<{ name: string; data: Buffer }>;
    };

    const shaA = "49364597ba2ffedafcd6a6d877d279af32488882";
    const shaB = "c23ffc7feb689532b14d52010e52dfbb56e9a595";
    const validContent = `https://github.com/rainageorge14/project_reqly/blob/${shaA}/extension`;
    const validImages = `https://raw.githubusercontent.com/rainageorge14/project_reqly/${shaA}/extension`;

    // 1. Omitted URL flags preserve legacy CLI behavior
    const omitted = packMod.parsePackCliArgs([
      "--out",
      "artifacts/docs-link-hotfix/reqly-0.1.0.vsix",
    ]);
    assert.equal(omitted.baseContentUrl, undefined);
    assert.equal(omitted.baseImagesUrl, undefined);

    // 2. Valid separate-value and equals-sign syntax
    const separate = packMod.parsePackCliArgs([
      "--out",
      "artifacts/docs-link-hotfix/reqly-0.1.0.vsix",
      "--baseContentUrl",
      validContent,
      "--baseImagesUrl",
      validImages,
    ]);
    assert.equal(separate.baseContentUrl, validContent);
    assert.equal(separate.baseImagesUrl, validImages);

    const equalsForm = packMod.parsePackCliArgs([
      "--out=artifacts/docs-link-hotfix/reqly-0.1.0.vsix",
      `--baseContentUrl=${validContent}`,
      `--baseImagesUrl=${validImages}`,
    ]);
    assert.equal(equalsForm.baseContentUrl, validContent);
    assert.equal(equalsForm.baseImagesUrl, validImages);

    // 3. Reject all invalid URL / flag combinations
    const invalidCliCases: string[][] = [
      ["--baseContentUrl", validContent], // single option only
      ["--baseImagesUrl", validImages], // single option only
      ["--baseContentUrl"], // missing value
      ["--baseContentUrl="], // empty equals value
      ["--baseContentUrl", "--baseImagesUrl", validImages], // flag-as-value
      ["--baseContentUrl", validContent, "--baseContentUrl", validContent, "--baseImagesUrl", validImages], // duplicate
      ["--baseContentUrl", validContent, "--baseImagesUrl", validImages, "--baseImagesUrl", validImages], // duplicate
    ];
    for (const args of invalidCliCases) {
      assert.throws(() => packMod.parsePackCliArgs(args), /must be supplied together|Missing value|Duplicate packaging option/i);
    }

    const invalidPairCases: Array<[string, string]> = [
      [`http://github.com/rainageorge14/project_reqly/blob/${shaA}/extension`, validImages], // non-HTTPS
      [`https://evilgithub.com/rainageorge14/project_reqly/blob/${shaA}/extension`, validImages], // lookalike host
      [validContent, `https://raw.githubusercontent.com.evil.test/rainageorge14/project_reqly/${shaA}/extension`], // lookalike subdomain
      [`https://github.com/otheruser/project_reqly/blob/${shaA}/extension`, validImages], // wrong owner
      [`https://github.com/rainageorge14/other_repo/blob/${shaA}/extension`, validImages], // wrong repo
      [`https://github.com/rainageorge14/project_reqly/tree/${shaA}/extension`, validImages], // wrong blob/tree path
      [`https://github.com/rainageorge14/project_reqly/blob/${shaA}`, validImages], // missing /extension
      [`https://github.com/rainageorge14/project_reqly/blob/${shaA}/extension/`, validImages], // trailing slash
      ["https://github.com/rainageorge14/project_reqly/blob/HEAD/extension", validImages], // HEAD disallowed
      ["https://github.com/rainageorge14/project_reqly/blob/main/extension", validImages], // mutable branch disallowed
      ["https://github.com/rainageorge14/project_reqly/blob/4936459/extension", validImages], // short SHA disallowed
      [validContent, `https://raw.githubusercontent.com/rainageorge14/project_reqly/${shaB}/extension`], // mismatched SHA
      [`https://user:pass@github.com/rainageorge14/project_reqly/blob/${shaA}/extension`, validImages], // userinfo
      [`https://github.com:443/rainageorge14/project_reqly/blob/${shaA}/extension`, validImages], // explicit port 443
      [`https://github.com:8443/rainageorge14/project_reqly/blob/${shaA}/extension`, validImages], // explicit port 8443
      [`${validContent}?foo=1`, validImages], // query string
      [`${validContent}#frag`, validImages], // fragment
      [` ${validContent}`, validImages], // leading space
      [`${validContent}\n`, validImages], // control char
      [validContent.replace("/blob/", "\\blob\\"), validImages], // backslash
      [`https://github.com/rainageorge14/project_reqly/blob/${shaA}/%65xtension`, validImages], // percent-encoded
      [`https://github.com/rainageorge14/project_reqly/blob/${shaA}/extension/../extension`, validImages], // dot-segment traversal
    ];
    for (const [badContent, badImages] of invalidPairCases) {
      assert.throws(() => packMod.validateImmutableVsceUrlPair(badContent, badImages));
    }

    // 4. Forwarding, source-SHA mismatch guard, and real offline VSCE README rewriting
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "reqly-pack-urls-"));
    try {
      const fakeExt = path.join(tmpDir, "fake-ext");
      fs.mkdirSync(path.join(fakeExt, "docs"), { recursive: true });
      fs.mkdirSync(path.join(fakeExt, "media"), { recursive: true });
      fs.mkdirSync(path.join(fakeExt, "dist"), { recursive: true });

      const pkg = JSON.parse(
        fs.readFileSync(path.join(extensionRoot, "package.json"), "utf8")
      ) as Record<string, unknown>;
      pkg.scripts = {};
      fs.writeFileSync(path.join(fakeExt, "package.json"), JSON.stringify(pkg, null, 2));
      for (const rel of [
        "LICENSE",
        "THIRD_PARTY_NOTICES.txt",
        "README.md",
        "CHANGELOG.md",
        path.join("docs", "INSTALLATION.md"),
        path.join("docs", "PRIVACY.md"),
        path.join("docs", "SECURITY.md"),
        path.join("docs", "TROUBLESHOOTING.md"),
        path.join("media", "reqly-icon.png"),
        path.join("media", "reqly-activity.svg"),
      ]) {
        fs.copyFileSync(path.join(extensionRoot, rel), path.join(fakeExt, rel));
      }
      fs.writeFileSync(path.join(fakeExt, "dist", "extension.js"), "exports.activate=()=>{};");

      // Source commit mismatch rejection
      assert.throws(
        () =>
          packMod.packageExtensionVsix({
            extensionRoot: fakeExt,
            outPath: "artifacts/test-out/reqly-0.1.0.vsix",
            baseContentUrl: validContent,
            baseImagesUrl: validImages,
            vsceEntrypoint: path.join(extensionRoot, "node_modules", "@vscode", "vsce", "vsce"),
            resolveSourceCommitSha: () => shaB,
            spawnRunner: () => ({ status: 0 }),
          }),
        /Source commit mismatch/i
      );

      // Verify exact args forwarded cleanly (shell: false, no --skip-license)
      let capturedArgs: string[] = [];
      let capturedOpts: Record<string, unknown> = {};
      packMod.packageExtensionVsix({
        extensionRoot: fakeExt,
        outPath: "artifacts/test-mock/reqly-0.1.0.vsix",
        baseContentUrl: validContent,
        baseImagesUrl: validImages,
        vsceEntrypoint: path.join(extensionRoot, "node_modules", "@vscode", "vsce", "vsce"),
        resolveSourceCommitSha: () => shaA,
        spawnRunner: (_cmd: string, args: string[], opts: Record<string, unknown>) => {
          capturedArgs = args;
          capturedOpts = opts;
          return { status: 0 };
        },
      });
      assert.equal(capturedOpts.shell, false);
      assert.equal(capturedArgs.includes("--skip-license"), false);
      const ci = capturedArgs.indexOf("--baseContentUrl");
      const ii = capturedArgs.indexOf("--baseImagesUrl");
      assert.ok(ci >= 0 && capturedArgs[ci + 1] === validContent);
      assert.ok(ii >= 0 && capturedArgs[ii + 1] === validImages);

      // Execute real offline VSCE package to verify actual rewritten extension/readme.md links & logo URL
      const builtVsix = packMod.packageExtensionVsix({
        extensionRoot: fakeExt,
        outPath: "artifacts/test-real-rewrite/reqly-0.1.0.vsix",
        baseContentUrl: validContent,
        baseImagesUrl: validImages,
        vsceEntrypoint: path.join(extensionRoot, "node_modules", "@vscode", "vsce", "vsce"),
        resolveSourceCommitSha: () => shaA,
      });
      const builtEntries = valMod.readAndVerifyVsixArchive(builtVsix);
      const readmeEntry = builtEntries.find((e) => e.name.toLowerCase() === "extension/readme.md");
      assert.ok(readmeEntry, "Packaged VSIX must contain extension/readme.md");
      const rewrittenReadme = readmeEntry.data.toString("utf8");

      assert.ok(
        rewrittenReadme.includes(`![Reqly Logo](${validImages}/media/reqly-icon.png)`),
        "Logo URL must use raw immutable commit URL with extension/ subpath"
      );
      for (const expectedTarget of [
        "LICENSE",
        "THIRD_PARTY_NOTICES.txt",
        "CHANGELOG.md",
        "docs/INSTALLATION.md",
        "docs/PRIVACY.md",
        "docs/SECURITY.md",
        "docs/TROUBLESHOOTING.md",
      ]) {
        assert.ok(
          rewrittenReadme.includes(`(${validContent}/${expectedTarget})`),
          `Packaged README missing expected immutable URL for ${expectedTarget}`
        );
      }
      assert.equal(
        /github\.com\/rainageorge14\/project_reqly\/(?:blob|raw)\/HEAD\//i.test(rewrittenReadme),
        false,
        "Packaged README must not contain HEAD-based GitHub links"
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
