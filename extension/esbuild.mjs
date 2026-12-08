import * as esbuild from "esbuild";

const production = process.argv.includes("--production");
const watch = process.argv.includes("--watch");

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
  format: "cjs",
  platform: "node",
  target: "node20",
  external: ["vscode"],
  sourcemap: !production,
  minify: production,
  logLevel: "info",
  plugins: [buildStatusPlugin("extension")],
};

/** @type {esbuild.BuildOptions} */
const webviewConfig = {
  entryPoints: {
    webview: "webview/index.tsx",
    styles: "webview/styles.css",
  },
  outdir: "dist",
  bundle: true,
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

async function main() {
  if (watch) {
    const [extCtx, webCtx] = await Promise.all([
      esbuild.context(extensionConfig),
      esbuild.context(webviewConfig),
    ]);
    await Promise.all([extCtx.watch(), webCtx.watch()]);
    console.log("[esbuild] watching extension and webview...");
  } else {
    await Promise.all([
      esbuild.build(extensionConfig),
      esbuild.build(webviewConfig),
    ]);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
