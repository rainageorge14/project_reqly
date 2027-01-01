import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const scriptsDir = path.dirname(fileURLToPath(import.meta.url));
export const EXTENSION_ROOT = path.resolve(scriptsDir, "..");
export const ARTIFACTS_DIR = path.join(EXTENSION_ROOT, "artifacts");

export function resolveDefaultCandidateVsixRelative(extensionRoot = EXTENSION_ROOT) {
  const pkgPath = path.join(extensionRoot, "package.json");
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  if (!pkg?.name || !pkg?.version) {
    throw new Error(`Invalid package.json identity at "${pkgPath}".`);
  }
  return path.join(
    "artifacts",
    "marketplace-candidate",
    `${String(pkg.name)}-${String(pkg.version)}.vsix`
  );
}

export const DEFAULT_CANDIDATE_VSIX_RELATIVE = resolveDefaultCandidateVsixRelative(EXTENSION_ROOT);

const PROTECTED_REVIEWED_RELATIVE_PATHS = [
  "reqly-0.1.0.vsix",
  "reqly-0.1.0-theme-refinement.vsix",
  path.join("release-candidate", "reqly-0.1.0.vsix"),
  path.join("final-review", "reqly-0.1.0.vsix"),
  path.join("docs-link-hotfix", "reqly-0.1.0.vsix"),
  path.join("public-release", "reqly-0.1.0.vsix"),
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

export const IMMUTABLE_REPO_OWNER = "rainageorge14";
export const IMMUTABLE_REPO_NAME = "project_reqly";

const CONTENT_URL_PATH_RX = new RegExp(
  `^/${IMMUTABLE_REPO_OWNER}/${IMMUTABLE_REPO_NAME}/blob/([0-9a-f]{40})/extension$`
);
const IMAGES_URL_PATH_RX = new RegExp(
  `^/${IMMUTABLE_REPO_OWNER}/${IMMUTABLE_REPO_NAME}/([0-9a-f]{40})/extension$`
);

function parseSingleImmutableUrl(rawUrl, kind) {
  const flag = kind === "content" ? "--baseContentUrl" : "--baseImagesUrl";
  if (typeof rawUrl !== "string" || rawUrl.length === 0) {
    throw new Error(`Invalid ${flag}: value must be a non-empty string.`);
  }
  if (/[\x00-\x20\x7f]/.test(rawUrl)) {
    throw new Error(`Invalid ${flag}: whitespace and control characters are not allowed.`);
  }
  if (rawUrl.includes("\\")) {
    throw new Error(`Invalid ${flag}: backslashes are not allowed.`);
  }
  if (rawUrl.includes("%")) {
    throw new Error(`Invalid ${flag}: percent-encoded characters are not allowed.`);
  }
  if (rawUrl.includes("@") || rawUrl.includes("?") || rawUrl.includes("#")) {
    throw new Error(`Invalid ${flag}: embedded credentials, queries, and fragments are not allowed.`);
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid ${flag}: malformed URL "${rawUrl}".`);
  }

  if (parsed.protocol !== "https:") {
    throw new Error(`Invalid ${flag}: HTTPS is required.`);
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new Error(`Invalid ${flag}: embedded credentials are not allowed.`);
  }
  if (parsed.port !== "") {
    throw new Error(`Invalid ${flag}: explicit ports are not allowed.`);
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    throw new Error(`Invalid ${flag}: query strings and fragments are not allowed.`);
  }

  const expectedHost = kind === "content" ? "github.com" : "raw.githubusercontent.com";
  if (parsed.hostname !== expectedHost) {
    throw new Error(
      `Invalid ${flag}: host must be exactly "${expectedHost}", got "${parsed.hostname}".`
    );
  }

  const pathRx = kind === "content" ? CONTENT_URL_PATH_RX : IMAGES_URL_PATH_RX;
  const match = pathRx.exec(parsed.pathname);
  if (!match) {
    const template =
      kind === "content"
        ? `https://github.com/${IMMUTABLE_REPO_OWNER}/${IMMUTABLE_REPO_NAME}/blob/<40-char-sha>/extension`
        : `https://raw.githubusercontent.com/${IMMUTABLE_REPO_OWNER}/${IMMUTABLE_REPO_NAME}/<40-char-sha>/extension`;
    throw new Error(`Invalid ${flag}: URL must match "${template}".`);
  }

  const commitSha = match[1];
  const canonical =
    kind === "content"
      ? `https://github.com/${IMMUTABLE_REPO_OWNER}/${IMMUTABLE_REPO_NAME}/blob/${commitSha}/extension`
      : `https://raw.githubusercontent.com/${IMMUTABLE_REPO_OWNER}/${IMMUTABLE_REPO_NAME}/${commitSha}/extension`;

  if (rawUrl !== canonical || parsed.href !== canonical) {
    throw new Error(`Invalid ${flag}: URL must match exact canonical form "${canonical}".`);
  }

  return { url: canonical, commitSha };
}

export function validateImmutableVsceUrlPair(baseContentUrl, baseImagesUrl) {
  const hasContent = baseContentUrl !== undefined;
  const hasImages = baseImagesUrl !== undefined;
  if (!hasContent && !hasImages) {
    return null;
  }
  if (!hasContent || !hasImages) {
    throw new Error(
      "Both --baseContentUrl and --baseImagesUrl must be supplied together for immutable README links."
    );
  }

  const content = parseSingleImmutableUrl(baseContentUrl, "content");
  const images = parseSingleImmutableUrl(baseImagesUrl, "images");
  if (content.commitSha !== images.commitSha) {
    throw new Error(
      `Commit SHA mismatch between --baseContentUrl (${content.commitSha}) and --baseImagesUrl (${images.commitSha}).`
    );
  }

  return {
    baseContentUrl: content.url,
    baseImagesUrl: images.url,
    commitSha: content.commitSha,
  };
}

export function resolveCheckedOutCommitSha(extensionRoot = EXTENSION_ROOT) {
  const gitRes = spawnSync("git", ["rev-parse", "HEAD"], {
    cwd: extensionRoot,
    encoding: "utf8",
    shell: false,
  });
  if (gitRes.error) {
    throw new Error(`Unable to determine checked-out Git HEAD: ${gitRes.error.message}`);
  }
  if ((gitRes.status ?? 1) !== 0) {
    throw new Error(
      `Unable to determine checked-out Git HEAD: ${(gitRes.stderr || "").trim() || `exit ${gitRes.status}`}`
    );
  }
  const sha = (gitRes.stdout || "").trim().toLowerCase();
  if (!/^[0-9a-f]{40}$/.test(sha)) {
    throw new Error(`Unexpected Git HEAD SHA format: "${sha}".`);
  }
  return sha;
}

export function parsePackCliArgs(argv) {
  let outArg = DEFAULT_CANDIDATE_VSIX_RELATIVE;
  let overwrite = false;
  let baseContentUrl;
  let baseImagesUrl;

  let seenOut = false;
  let seenOverwrite = false;
  let seenContent = false;
  let seenImages = false;

  const readOptionValue = (flag, nextArg) => {
    if (nextArg === undefined || nextArg === "" || nextArg.startsWith("-")) {
      throw new Error(`Missing value after ${flag}.`);
    }
    return nextArg;
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--overwrite") {
      if (seenOverwrite) {
        throw new Error("Duplicate packaging option: --overwrite.");
      }
      seenOverwrite = true;
      overwrite = true;
    } else if (arg === "--out" || arg === "-o") {
      if (seenOut) {
        throw new Error(`Duplicate packaging option: ${arg}.`);
      }
      seenOut = true;
      outArg = readOptionValue(arg, argv[i + 1]);
      i++;
    } else if (arg.startsWith("--out=")) {
      if (seenOut) {
        throw new Error("Duplicate packaging option: --out.");
      }
      seenOut = true;
      const val = arg.slice("--out=".length);
      if (!val) {
        throw new Error("Missing value for --out=.");
      }
      outArg = val;
    } else if (arg === "--baseContentUrl") {
      if (seenContent) {
        throw new Error("Duplicate packaging option: --baseContentUrl.");
      }
      seenContent = true;
      baseContentUrl = readOptionValue(arg, argv[i + 1]);
      i++;
    } else if (arg.startsWith("--baseContentUrl=")) {
      if (seenContent) {
        throw new Error("Duplicate packaging option: --baseContentUrl.");
      }
      seenContent = true;
      const val = arg.slice("--baseContentUrl=".length);
      if (!val) {
        throw new Error("Missing value for --baseContentUrl=.");
      }
      baseContentUrl = val;
    } else if (arg === "--baseImagesUrl") {
      if (seenImages) {
        throw new Error("Duplicate packaging option: --baseImagesUrl.");
      }
      seenImages = true;
      baseImagesUrl = readOptionValue(arg, argv[i + 1]);
      i++;
    } else if (arg.startsWith("--baseImagesUrl=")) {
      if (seenImages) {
        throw new Error("Duplicate packaging option: --baseImagesUrl.");
      }
      seenImages = true;
      const val = arg.slice("--baseImagesUrl=".length);
      if (!val) {
        throw new Error("Missing value for --baseImagesUrl=.");
      }
      baseImagesUrl = val;
    } else if (!arg.startsWith("-")) {
      if (seenOut) {
        throw new Error(`Unexpected extra output path argument: "${arg}".`);
      }
      seenOut = true;
      outArg = arg;
    } else {
      throw new Error(`Unsupported packaging option: ${arg}`);
    }
  }

  const validatedUrls = validateImmutableVsceUrlPair(baseContentUrl, baseImagesUrl);

  return {
    outArg,
    overwrite,
    baseContentUrl: validatedUrls?.baseContentUrl,
    baseImagesUrl: validatedUrls?.baseImagesUrl,
  };
}

export function packageExtensionVsix(options = {}) {
  const extensionRoot = options.extensionRoot ?? EXTENSION_ROOT;
  const rawOutPath =
    options.outPath ?? resolveDefaultCandidateVsixRelative(extensionRoot);
  const overwrite = options.overwrite === true;
  const vsceEntrypoint =
    options.vsceEntrypoint ??
    path.join(extensionRoot, "node_modules", "@vscode", "vsce", "vsce");
  const spawnRunner = options.spawnRunner ?? spawnSync;
  const sourceShaResolver =
    options.resolveSourceCommitSha ?? resolveCheckedOutCommitSha;

  if (!fs.existsSync(vsceEntrypoint)) {
    throw new Error(
      `Missing local @vscode/vsce CLI at ${vsceEntrypoint}. Run "npm ci" first.`
    );
  }

  const validatedUrls = validateImmutableVsceUrlPair(
    options.baseContentUrl,
    options.baseImagesUrl
  );
  if (validatedUrls) {
    const checkedOutSha = sourceShaResolver(extensionRoot);
    if (checkedOutSha !== validatedUrls.commitSha) {
      throw new Error(
        `Source commit mismatch: URL commit SHA (${validatedUrls.commitSha}) does not match checked-out source HEAD (${checkedOutSha}).`
      );
    }
  }

  assertPackagingLegalPrerequisites(extensionRoot);
  const outVsix = resolveSafeArtifactOutputPath(rawOutPath, extensionRoot);
  ensureArtifactDestinationDoesNotOverwrite(outVsix, overwrite, extensionRoot);

  fs.mkdirSync(path.dirname(outVsix), { recursive: true });

  // License and notices must be packaged natively without --skip-license.
  // Bundled runtime dependencies are inlined by esbuild (--no-dependencies verified).
  const args = [vsceEntrypoint, "package", "--no-dependencies"];
  if (validatedUrls) {
    args.push("--baseContentUrl", validatedUrls.baseContentUrl);
    args.push("--baseImagesUrl", validatedUrls.baseImagesUrl);
  }
  args.push("--out", outVsix);

  const result = spawnRunner(process.execPath, args, {
    cwd: extensionRoot,
    stdio: "inherit",
    env: process.env,
    shell: false,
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
      baseContentUrl: parsed.baseContentUrl,
      baseImagesUrl: parsed.baseImagesUrl,
    });
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  }
}
