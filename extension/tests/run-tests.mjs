import * as esbuild from "esbuild";
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const testsDir = path.dirname(fileURLToPath(import.meta.url));
const extensionRoot = path.resolve(testsDir, "..");
const requireFromExtension = createRequire(path.join(extensionRoot, "package.json"));

async function main() {
  const testFiles = fs
    .readdirSync(testsDir)
    .filter((f) => f.endsWith(".test.ts"))
    .map((f) => path.join(testsDir, f));

  if (testFiles.length === 0) {
    console.error("No .test.ts files found in", testsDir);
    process.exit(1);
  }

  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "reqly-ext-tests-"));

  try {
    await esbuild.build({
      entryPoints: testFiles,
      outdir: outDir,
      bundle: true,
      format: "cjs",
      platform: "node",
      target: "node20",
      external: ["source-map-support"],
      outExtension: { ".js": ".cjs" },
      logLevel: "warning",
      plugins: [
        {
          name: "extension-test-deps",
          setup(build) {
            build.onResolve({ filter: /^(yaml|typescript)(\/.*)?$/ }, (args) => ({
              path: requireFromExtension.resolve(args.path),
            }));
          },
        },
      ],
    });

    const compiledTests = fs
      .readdirSync(outDir)
      .filter((f) => f.endsWith(".cjs"))
      .map((f) => path.join(outDir, f));

    const result = spawnSync(
      process.execPath,
      ["--test", ...compiledTests],
      { stdio: "inherit" }
    );

    process.exit(result.status ?? 1);
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
