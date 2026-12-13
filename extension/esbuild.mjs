import * as esbuild from "esbuild";
import * as fs from "node:fs";
import { createRequire } from "node:module";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const production = process.argv.includes("--production");
const watch = process.argv.includes("--watch");
const extensionRoot = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.join(extensionRoot, "dist");
const requireFromExtension = createRequire(path.join(extensionRoot, "package.json"));

/**
 * Ensures shared modules imported from `../lib/*` resolve packages (such as `yaml`)
 * strictly from `extension/node_modules`, never from the root web app's `node_modules`.
 * @returns {esbuild.Plugin}
 */
function extensionDependencyResolutionPlugin(modulesPattern = /^(yaml|typescript)(\/.*)?$/) {
  return {
    name: "extension-dependency-resolution",
    setup(build) {
      build.onResolve({ filter: modulesPattern }, (args) => ({
        path: requireFromExtension.resolve(args.path),
      }));
    },
  };
}

/**
 * Shared watch-mode logging plugin so tasks can detect build completion.
 * @param {string} label
 * @returns {esbuild.Plugin}
 */
function buildStatusPlugin(label) {
  return {
    name: `status-${label}`,
    setup(build) {
      build.onStart(() => {
        console.log(`[${label}] build started`);
      });
      build.onEnd((result) => {
        if (result.errors.length > 0) {
          console.error(`[${label}] build failed with ${result.errors.length} error(s)`);
        } else {
          console.log(`[${label}] build finished`);
        }
      });
    },
  };
}

/** @type {esbuild.BuildOptions} */
const extensionConfig = {
  entryPoints: ["src/extension.ts"],
  outfile: "dist/extension.js",
  bundle: true,
  metafile: true,
  format: "cjs",
  platform: "node",
  target: "node20",
  external: ["vscode", "source-map-support", "./ts-compiler.cjs", "typescript"],
  sourcemap: !production,
  minify: production,
  logLevel: "info",
  plugins: [extensionDependencyResolutionPlugin(/^yaml(\/.*)?$/), buildStatusPlugin("extension")],
};

/**
 * Dedicated CommonJS chunk bundling TypeScript solely for deferred Next.js AST discovery,
 * avoiding eager ~3.7 MB parse/init cost during extension activation.
 * @type {esbuild.BuildOptions}
 */
const tsCompilerConfig = {
  entryPoints: ["src/services/ts-compiler.ts"],
  outfile: "dist/ts-compiler.cjs",
  bundle: true,
  metafile: true,
  format: "cjs",
  platform: "node",
  target: "node20",
  external: ["source-map-support"],
  sourcemap: !production,
  minify: production,
  logLevel: "info",
  plugins: [extensionDependencyResolutionPlugin(/^typescript(\/.*)?$/), buildStatusPlugin("ts-compiler")],
};

/** @type {esbuild.BuildOptions} */
const webviewConfig = {
  entryPoints: {
    webview: "webview/index.tsx",
    styles: "webview/styles.css",
  },
  outdir: "dist",
  bundle: true,
  metafile: true,
  format: "iife",
  platform: "browser",
  target: "es2022",
  sourcemap: !production,
  minify: production,
  define: {
    "process.env.NODE_ENV": production ? '"production"' : '"development"',
  },
  logLevel: "info",
  plugins: [buildStatusPlugin("webview")],
};

/**
 * Safely clears stale generated artifacts (e.g. dev `.map` files) inside
 * `extension/dist` before a non-watch production build.
 * @param {string} targetDir
 */
export function cleanDistDirectorySafe(targetDir = distDir) {
  const resolved = path.resolve(targetDir);
  if (
    path.basename(resolved) !== "dist" ||
    path.dirname(resolved) !== path.resolve(extensionRoot)
  ) {
    throw new Error(`Refusing to clean unexpected directory: ${resolved}`);
  }
  if (fs.existsSync(resolved)) {
    fs.rmSync(resolved, { recursive: true, force: true });
  }
  fs.mkdirSync(resolved, { recursive: true });
}

function assertNoRootNodeModulesLeak(metafile, bundleName) {
  if (!metafile?.inputs) return;
  const extNodeModules = path.resolve(extensionRoot, "node_modules");
  const leaked = Object.keys(metafile.inputs).filter((inputPath) => {
    const resolved = path.resolve(extensionRoot, inputPath);
    const segments = resolved.split(path.sep);
    return (
      segments.includes("node_modules") &&
      !resolved.startsWith(extNodeModules + path.sep)
    );
  });
  if (leaked.length > 0) {
    throw new Error(
      `[${bundleName}] Build isolation violation: resolved dependencies outside extension/node_modules: ${leaked.join(", ")}`
    );
  }
}

async function main() {
  if (production && !watch) {
    cleanDistDirectorySafe(distDir);
  }

  if (watch) {
    const [extCtx, tsCtx, webCtx] = await Promise.all([
      esbuild.context(extensionConfig),
      esbuild.context(tsCompilerConfig),
      esbuild.context(webviewConfig),
    ]);
    await Promise.all([extCtx.watch(), tsCtx.watch(), webCtx.watch()]);
    console.log("[esbuild] watching extension, ts-compiler, and webview...");
  } else {
    const [extResult, tsResult, webResult] = await Promise.all([
      esbuild.build(extensionConfig),
      esbuild.build(tsCompilerConfig),
      esbuild.build(webviewConfig),
    ]);
    assertNoRootNodeModulesLeak(extResult.metafile, "extension");
    assertNoRootNodeModulesLeak(tsResult.metafile, "ts-compiler");
    assertNoRootNodeModulesLeak(webResult.metafile, "webview");
  }
}

if (
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))
) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
