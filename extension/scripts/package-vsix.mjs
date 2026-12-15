import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const scriptsDir = path.dirname(fileURLToPath(import.meta.url));
export const EXTENSION_ROOT = path.resolve(scriptsDir, "..");
export const ARTIFACTS_DIR = path.join(EXTENSION_ROOT, "artifacts");
export const DEFAULT_CANDIDATE_VSIX_RELATIVE = path.join(
  "artifacts",
  "release-candidate",
  "reqly-0.1.0.vsix"
);

const PROTECTED_REVIEWED_RELATIVE_PATHS = [
  "reqly-0.1.0.vsix",
  "reqly-0.1.0-theme-refinement.vsix",
  path.join("release-candidate", "reqly-0.1.0.vsix"),
];

function getProtectedReviewedArtifactPaths(extensionRoot = EXTENSION_ROOT) {
  const normalizedRoot = path.resolve(extensionRoot);
  const lexicalArtifacts = path.resolve(normalizedRoot, "artifacts");
  const candidates = new Set();

  let realArtifacts = lexicalArtifacts;
  if (fs.existsSync(lexicalArtifacts)) {
    try {
      realArtifacts = fs.realpathSync(lexicalArtifacts);
    } catch {
      realArtifacts = lexicalArtifacts;
    }
  }

  for (const rel of PROTECTED_REVIEWED_RELATIVE_PATHS) {
    candidates.add(path.resolve(lexicalArtifacts, rel).toLowerCase());
    candidates.add(path.resolve(realArtifacts, rel).toLowerCase());
  }
  return candidates;
}

function lstatOrNull(targetPath) {
  try {
    return fs.lstatSync(targetPath);
  } catch (err) {
    if (err && typeof err === "object" && "code" in err && err.code === "ENOENT") {
      return null;
    }
    throw err;
  }
}

function isWithinDirectory(dirPath, candidatePath) {
  const dirCmp =
    process.platform === "win32" ? path.resolve(dirPath).toLowerCase() : path.resolve(dirPath);
  const candCmp =
    process.platform === "win32"
      ? path.resolve(candidatePath).toLowerCase()
      : path.resolve(candidatePath);
  const prefix = dirCmp.endsWith(path.sep) ? dirCmp : dirCmp + path.sep;
  return candCmp.startsWith(prefix);
}

function assertRealArtifactsRoot(extensionRoot) {
  const normalizedRoot = path.resolve(extensionRoot);
  let realRoot = normalizedRoot;
  if (fs.existsSync(normalizedRoot)) {
    realRoot = fs.realpathSync(normalizedRoot);
  }
  const lexicalArtifacts = path.resolve(normalizedRoot, "artifacts");
  const expectedRealArtifacts = path.resolve(realRoot, "artifacts");

  const artifactsStat = lstatOrNull(lexicalArtifacts);
  if (artifactsStat) {
    if (artifactsStat.isSymbolicLink() || !artifactsStat.isDirectory()) {
      throw new Error(
        `Unsafe artifacts directory "${lexicalArtifacts}": must be a real directory, not a symlink or junction.`
      );
    }
    const actualRealArtifacts = fs.realpathSync(lexicalArtifacts);
    const actualCmp =
      process.platform === "win32" ? actualRealArtifacts.toLowerCase() : actualRealArtifacts;
    const expectedCmp =
      process.platform === "win32" ? expectedRealArtifacts.toLowerCase() : expectedRealArtifacts;
    if (actualCmp !== expectedCmp) {
      throw new Error(
        `Unsafe artifacts directory "${lexicalArtifacts}": real path resolves unexpectedly outside extension root.`
      );
    }
    return actualRealArtifacts;
  }

  return expectedRealArtifacts;
}

export function resolveSafeArtifactOutputPath(
  rawOutPath = DEFAULT_CANDIDATE_VSIX_RELATIVE,
  extensionRoot = EXTENSION_ROOT
) {
  if (typeof rawOutPath !== "string" || rawOutPath.trim() === "") {
    throw new Error("Unsafe VSIX output path: empty path.");
  }
  if (/[\x00-\x1f\x7f]/.test(rawOutPath)) {
    throw new Error("Unsafe VSIX output path: control characters are not allowed.");
  }
  if (rawOutPath.startsWith("\\\\") || rawOutPath.startsWith("//")) {
    throw new Error("Unsafe VSIX output path: UNC or device paths are not allowed.");
  }
  if (/^[a-zA-Z]:(?![\\/])/.test(rawOutPath)) {
    throw new Error("Unsafe VSIX output path: drive-relative paths are not allowed.");
  }

  const normalizedRoot = path.resolve(extensionRoot);
  const lexicalArtifacts = path.resolve(normalizedRoot, "artifacts");
  const resolvedOut = path.isAbsolute(rawOutPath)
    ? path.resolve(rawOutPath)
    : path.resolve(normalizedRoot, rawOutPath);

  if (!isWithinDirectory(lexicalArtifacts, resolvedOut)) {
    throw new Error(
      `Unsafe VSIX output path "${rawOutPath}": output must remain inside extension/artifacts/.`
    );
  }

  const relFromArtifacts = path.relative(lexicalArtifacts, resolvedOut);
  const segments = relFromArtifacts.split(path.sep).filter(Boolean);
  if (segments.length === 0) {
    throw new Error(`Unsafe VSIX output path "${rawOutPath}": missing target filename.`);
  }
  for (const seg of segments) {
    if (seg === "." || seg === ".." || seg.includes(":") || /[. ]$/.test(seg)) {
      throw new Error(`Unsafe VSIX output path segment "${seg}".`);
    }
  }

  const fileName = segments[segments.length - 1];
  if (!fileName.toLowerCase().endsWith(".vsix") || fileName.length <= ".vsix".length) {
    throw new Error(
      `Invalid VSIX output path "${rawOutPath}": filename must be a valid *.vsix file.`
    );
  }

  const protectedPaths = getProtectedReviewedArtifactPaths(normalizedRoot);
  if (protectedPaths.has(resolvedOut.toLowerCase())) {
    throw new Error(
      `Refusing to write to protected previously reviewed artifact path: "${resolvedOut}".`
    );
  }

  // Real filesystem & ancestor junction/symlink containment verification
  const realArtifactsRoot = assertRealArtifactsRoot(normalizedRoot);
  let cursor = lexicalArtifacts;
  let deepestRealDir = realArtifactsRoot;
  const tailSegments = [];

  for (let i = 0; i < segments.length - 1; i++) {
    cursor = path.join(cursor, segments[i]);
    const st = lstatOrNull(cursor);
    if (!st) {
      for (let j = i; j < segments.length - 1; j++) {
        tailSegments.push(segments[j]);
      }
      break;
    }
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(
        `Unsafe VSIX parent directory "${cursor}": symlinks, junctions, and non-directories are not allowed.`
      );
    }
    deepestRealDir = fs.realpathSync(cursor);
    if (!isWithinDirectory(realArtifactsRoot, deepestRealDir)) {
      throw new Error(
        `Unsafe VSIX parent directory "${cursor}": escapes real artifacts directory.`
      );
    }
  }

  const outStat = lstatOrNull(resolvedOut);
  if (outStat) {
    if (outStat.isSymbolicLink() || outStat.isDirectory()) {
      throw new Error(
        `Unsafe VSIX destination "${resolvedOut}": destination cannot be a symlink, junction, or directory.`
      );
    }
    const realOut = fs.realpathSync(resolvedOut);
    if (protectedPaths.has(realOut.toLowerCase()) || !isWithinDirectory(realArtifactsRoot, realOut)) {
      throw new Error(
        `Unsafe VSIX destination "${resolvedOut}": alias resolves to protected or external path.`
      );
    }
  }

  const canonicalOut = path.resolve(deepestRealDir, ...tailSegments, fileName);
  if (
    !isWithinDirectory(realArtifactsRoot, canonicalOut) ||
    protectedPaths.has(canonicalOut.toLowerCase())
  ) {
    throw new Error(
      `Unsafe VSIX destination "${resolvedOut}": canonical path escapes containment or targets protected artifact.`
    );
  }

  return resolvedOut;
}

export function assertPackagingLegalPrerequisites(extensionRoot = EXTENSION_ROOT) {
  const requiredFiles = ["LICENSE", "THIRD_PARTY_NOTICES.txt"];
  for (const rel of requiredFiles) {
    const fullPath = path.join(extensionRoot, rel);
    if (!fs.existsSync(fullPath)) {
      throw new Error(`Missing required legal file for VSIX packaging: ${rel}`);
    }
    const content = fs.readFileSync(fullPath, "utf8").trim();
    if (content.length === 0) {
      throw new Error(`Required legal file is empty: ${rel}`);
    }
  }
}

export function ensureArtifactDestinationDoesNotOverwrite(
  resolvedOutPath,
  allowOverwrite = false,
  extensionRoot = EXTENSION_ROOT
) {
  const resolved = path.resolve(resolvedOutPath);
  const protectedPaths = getProtectedReviewedArtifactPaths(extensionRoot);
  if (protectedPaths.has(resolved.toLowerCase())) {
    throw new Error(
      `Refusing to overwrite protected previously reviewed artifact: "${resolved}".`
    );
  }

  const stat = lstatOrNull(resolved);
  if (stat) {
    if (stat.isSymbolicLink() || stat.isDirectory()) {
      throw new Error(`Refusing unsafe destination path: "${resolved}".`);
    }
    const realResolved = fs.realpathSync(resolved);
    if (protectedPaths.has(realResolved.toLowerCase())) {
      throw new Error(
        `Refusing to overwrite protected previously reviewed artifact alias: "${resolved}".`
      );
    }
    if (!allowOverwrite) {
      throw new Error(
        `Refusing to overwrite existing VSIX artifact without explicit confirmation (--overwrite): "${resolved}".`
      );
    }
  }
}

export function parsePackCliArgs(argv) {
  let outArg = DEFAULT_CANDIDATE_VSIX_RELATIVE;
  let overwrite = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--overwrite") {
      overwrite = true;
    } else if (arg === "--out" || arg === "-o") {
      const next = argv[i + 1];
      if (!next) {
        throw new Error(`Missing path value after ${arg}.`);
      }
      outArg = next;
      i++;
    } else if (arg.startsWith("--out=")) {
      outArg = arg.slice("--out=".length);
    } else if (!arg.startsWith("-")) {
      outArg = arg;
    } else {
      throw new Error(`Unsupported packaging option: ${arg}`);
    }
  }

  return { outArg, overwrite };
}

export function packageExtensionVsix(options = {}) {
  const extensionRoot = options.extensionRoot ?? EXTENSION_ROOT;
  const rawOutPath = options.outPath ?? DEFAULT_CANDIDATE_VSIX_RELATIVE;
  const overwrite = options.overwrite === true;
  const vsceEntrypoint =
    options.vsceEntrypoint ??
    path.join(extensionRoot, "node_modules", "@vscode", "vsce", "vsce");

  if (!fs.existsSync(vsceEntrypoint)) {
    throw new Error(
      `Missing local @vscode/vsce CLI at ${vsceEntrypoint}. Run "npm ci" first.`
    );
  }

  assertPackagingLegalPrerequisites(extensionRoot);
  const outVsix = resolveSafeArtifactOutputPath(rawOutPath, extensionRoot);
  ensureArtifactDestinationDoesNotOverwrite(outVsix, overwrite, extensionRoot);

  fs.mkdirSync(path.dirname(outVsix), { recursive: true });

  // License and notices must be packaged natively without --skip-license.
  // Bundled runtime dependencies are inlined by esbuild (--no-dependencies verified).
  const args = [vsceEntrypoint, "package", "--no-dependencies", "--out", outVsix];

  const result = spawnSync(process.execPath, args, {
    cwd: extensionRoot,
    stdio: "inherit",
    env: process.env,
  });

  if (result.error) {
    throw result.error;
  }
  if ((result.status ?? 1) !== 0) {
    throw new Error(`vsce package exited with code ${result.status ?? 1}`);
  }

  return outVsix;
}

if (
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))
) {
  try {
    const parsed = parsePackCliArgs(process.argv.slice(2));
    packageExtensionVsix({
      outPath: parsed.outArg,
      overwrite: parsed.overwrite,
    });
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  }
}
