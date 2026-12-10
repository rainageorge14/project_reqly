import * as esbuild from "esbuild";
import { createRequire } from "node:module";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const production = process.argv.includes("--production");
const watch = process.argv.includes("--watch");
const extensionRoot = path.dirname(fileURLToPath(import.meta.url));
const requireFromExtension = createRequire(path.join(extensionRoot, "package.json"));

/**
 * Ensures shared modules imported from `../lib/*` resolve packages (such as `yaml`)
 * strictly from `extension/node_modules`, never from the root web app's `node_modules`.
 * @returns {esbuild.Plugin}
 */
function extensionDependencyResolutionPlugin() {
  return {
    name: "extension-dependency-resolution",
    setup(build) {
      build.onResolve({ filter: /^(yaml|typescript)(\/.*)?$/ }, (args) => ({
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
  external: ["vscode", "source-map-support"],
  sourcemap: !production,
  minify: production,
  logLevel: "info",
  plugins: [extensionDependencyResolutionPlugin(), buildStatusPlugin("extension")],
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
  if (watch) {
    const [extCtx, webCtx] = await Promise.all([
      esbuild.context(extensionConfig),
      esbuild.context(webviewConfig),
    ]);
    await Promise.all([extCtx.watch(), webCtx.watch()]);
    console.log("[esbuild] watching extension and webview...");
  } else {
    const [extResult, webResult] = await Promise.all([
      esbuild.build(extensionConfig),
      esbuild.build(webviewConfig),
    ]);
    assertNoRootNodeModulesLeak(extResult.metafile, "extension");
    assertNoRootNodeModulesLeak(webResult.metafile, "webview");
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
