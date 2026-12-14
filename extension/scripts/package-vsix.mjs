import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const scriptsDir = path.dirname(fileURLToPath(import.meta.url));
const extensionRoot = path.resolve(scriptsDir, "..");
const artifactsDir = path.join(extensionRoot, "artifacts");
const outVsix = path.join(artifactsDir, "reqly-0.1.0.vsix");
const vsceEntrypoint = path.join(extensionRoot, "node_modules", "@vscode", "vsce", "vsce");

if (!fs.existsSync(vsceEntrypoint)) {
  console.error(`Missing local @vscode/vsce CLI at ${vsceEntrypoint}. Run "npm ci" first.`);
  process.exit(1);
}

fs.mkdirSync(artifactsDir, { recursive: true });

// Private local verification artifact only: temporary reqly-dev publisher, no approved license yet.
// Bundled dependencies are already inlined by esbuild (--no-dependencies verified safe).
const args = [
  vsceEntrypoint,
  "package",
  "--no-dependencies",
  "--skip-license",
  "--out",
  outVsix,
];

const result = spawnSync(process.execPath, args, {
  cwd: extensionRoot,
  stdio: "inherit",
  env: process.env,
});

if (result.error) {
  console.error("Failed to run vsce package:", result.error);
  process.exit(1);
}

process.exit(result.status ?? 1);
