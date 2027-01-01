import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import * as zlib from "node:zlib";

const scriptsDir = path.dirname(fileURLToPath(import.meta.url));
const extensionRoot = path.resolve(scriptsDir, "..");

export function readExpectedPackageIdentity(rootDir = extensionRoot) {
  const pkgPath = path.join(rootDir, "package.json");
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  return {
    name: String(pkg.name ?? ""),
    publisher: String(pkg.publisher ?? ""),
    version: String(pkg.version ?? ""),
    license: String(pkg.license ?? "MIT"),
    main: String(pkg.main ?? "./dist/extension.js"),
    enginesVscode: String(pkg.engines?.vscode ?? "^1.90.0"),
  };
}

const defaultIdentity = readExpectedPackageIdentity(extensionRoot);
const defaultVsixPath = path.join(
  extensionRoot,
  "artifacts",
  "marketplace-candidate",
  `${defaultIdentity.name}-${defaultIdentity.version}.vsix`
);

const REQUIRED_EXACT_ENTRIES = [
  "[Content_Types].xml",
  "extension.vsixmanifest",
  "extension/package.json",
  "extension/docs/INSTALLATION.md",
  "extension/docs/PRIVACY.md",
  "extension/docs/SECURITY.md",
  "extension/docs/TROUBLESHOOTING.md",
  "extension/media/reqly-icon.png",
  "extension/media/reqly-activity.svg",
  "extension/dist/extension.js",
  "extension/dist/ts-compiler.cjs",
  "extension/dist/webview.js",
  "extension/dist/styles.css",
];

// VSCE normalizes root documentation/license filenames (e.g. readme.md, changelog.md, LICENSE -> LICENSE.txt).
const REQUIRED_CASE_INSENSITIVE_ENTRIES = [
  "extension/readme.md",
  "extension/changelog.md",
  "extension/third_party_notices.txt",
];

const EXPECTED_SHARED_OPENAPI_FILES = [
  "lib/openapi/index.ts",
  "lib/openapi/normalizer.ts",
  "lib/openapi/parser.ts",
  "lib/openapi/resolver.ts",
  "lib/openapi/validator.ts",
  "lib/openapi/types.ts",
];

const FORBIDDEN_PATTERNS = [
  /^extension\/node_modules(?:\/|$)/i,
  /^extension\/src(?:\/|$)/i,
  /^extension\/webview(?:\/|$)/i,
  /^extension\/tests(?:\/|$)/i,
  /^extension\/scripts(?:\/|$)/i,
  /^extension\/artifacts(?:\/|$)/i,
  /^extension\/\.vscode(?:\/|$)/i,
  /^extension\/\.vscode-test(?:\/|$)/i,
  /^extension\/\.git(?:\/|$)/i,
  /^extension\/\.env(?:\.|$)/i,
  /^extension\/esbuild\.mjs$/i,
  /^extension\/tsconfig.*\.json$/i,
  /^extension\/package-lock\.json$/i,
  /\.map$/i,
  /\.vsix$/i,
  /\.log$/i,
  /(?:^|\/)(?:prisma|app|components|lib)(?:\/|$)/i,
];

const SECRET_PATTERNS = [
  /\bAIza[0-9A-Za-z_-]{20,}\b/,
  /-----BEGIN\s+[A-Z0-9\s]*PRIVATE\s+KEY-----/i,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/,
  /\bsk-(?:live-|proj-)?[A-Za-z0-9_-]{20,}\b/,
];

function findEndOfCentralDirectory(buf) {
  const minOffset = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= minOffset; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      return i;
    }
  }
  throw new Error("Invalid VSIX/ZIP archive: End of Central Directory record not found.");
}

export function readAndVerifyVsixArchive(vsixPath) {
  const buf = fs.readFileSync(vsixPath);
  const eocdOffset = findEndOfCentralDirectory(buf);
  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdSize = buf.readUInt32LE(eocdOffset + 12);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);

  if (cdOffset + cdSize > eocdOffset) {
    throw new Error("Invalid VSIX/ZIP archive: Central Directory exceeds bounds.");
  }

  const entries = [];
  const seenNames = new Set();
  let cursor = cdOffset;

  for (let i = 0; i < totalEntries; i++) {
    if (buf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error(`Invalid Central Directory header at offset ${cursor}.`);
    }
    const compressionMethod = buf.readUInt16LE(cursor + 10);
    const compressedSize = buf.readUInt32LE(cursor + 20);
    const uncompressedSize = buf.readUInt32LE(cursor + 24);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const localHeaderOffset = buf.readUInt32LE(cursor + 42);

    const name = buf
      .subarray(cursor + 46, cursor + 46 + nameLen)
      .toString("utf8");
    cursor += 46 + nameLen + extraLen + commentLen;

    if (
      !name ||
      name.includes("\0") ||
      name.includes("\\") ||
      name.startsWith("/") ||
      name.split("/").includes("..")
    ) {
      throw new Error(`Unsafe archive path detected: "${name}"`);
    }
    if (seenNames.has(name)) {
      throw new Error(`Duplicate archive entry detected: "${name}"`);
    }
    seenNames.add(name);

    if (buf.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
      throw new Error(`Invalid Local File Header for "${name}".`);
    }
    const localNameLen = buf.readUInt16LE(localHeaderOffset + 26);
    const localExtraLen = buf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    const compressedPayload = buf.subarray(dataStart, dataStart + compressedSize);

    let data;
    if (compressionMethod === 0) {
      data = Buffer.from(compressedPayload);
    } else if (compressionMethod === 8) {
      data = zlib.inflateRawSync(compressedPayload);
    } else {
      throw new Error(`Unsupported ZIP compression method ${compressionMethod} for "${name}".`);
    }

    if (data.length !== uncompressedSize) {
      throw new Error(
        `Uncompressed size mismatch for "${name}": expected ${uncompressedSize}, got ${data.length}.`
      );
    }

    entries.push({ name, compressionMethod, compressedSize, uncompressedSize, data });
  }

  return entries;
}

export function validateVsixArchive(
  vsixPath = defaultVsixPath,
  expectedIdentity = readExpectedPackageIdentity(extensionRoot)
) {
  if (!fs.existsSync(vsixPath)) {
    throw new Error(`VSIX archive not found at ${vsixPath}`);
  }

  const stat = fs.statSync(vsixPath);
  const sha256 = createHash("sha256").update(fs.readFileSync(vsixPath)).digest("hex");
  const entries = readAndVerifyVsixArchive(vsixPath);
  const byName = new Map(entries.map((e) => [e.name, e]));
  const byLowerName = new Map(entries.map((e) => [e.name.toLowerCase(), e]));

  for (const required of REQUIRED_EXACT_ENTRIES) {
    if (!byName.has(required)) {
      throw new Error(`Missing required archive entry: ${required}`);
    }
  }

  for (const requiredLower of REQUIRED_CASE_INSENSITIVE_ENTRIES) {
    if (!byLowerName.has(requiredLower)) {
      throw new Error(`Missing required archive entry (case-insensitive): ${requiredLower}`);
    }
  }

  const licenseEntry =
    byLowerName.get("extension/license.txt") ?? byLowerName.get("extension/license");
  if (!licenseEntry) {
    throw new Error(
      "Missing required archive entry: extension/LICENSE.txt or extension/LICENSE"
    );
  }

  for (const entry of entries) {
    for (const forbidden of FORBIDDEN_PATTERNS) {
      if (forbidden.test(entry.name)) {
        throw new Error(`Forbidden archive entry detected: ${entry.name}`);
      }
    }
    if (!entry.name.endsWith(".png")) {
      const text = entry.data.toString("utf8");
      for (const secretRx of SECRET_PATTERNS) {
        if (secretRx.test(text)) {
          throw new Error(`Potential embedded credential detected in "${entry.name}".`);
        }
      }
    }
  }

  const licenseText = licenseEntry.data.toString("utf8");
  if (
    !licenseText.includes("MIT License") ||
    !licenseText.includes("Copyright (c) 2026 Raina George") ||
    !licenseText.includes("LICENSING SCOPE STATEMENT")
  ) {
    throw new Error("Packaged extension LICENSE is missing MIT terms, copyright, or scope statement.");
  }
  for (const sharedFile of EXPECTED_SHARED_OPENAPI_FILES) {
    if (!licenseText.includes(sharedFile)) {
      throw new Error(`Packaged extension LICENSE missing authorized shared path: ${sharedFile}`);
    }
  }

  const noticesText = byLowerName
    .get("extension/third_party_notices.txt")
    .data.toString("utf8");
  for (const requiredNotice of [
    "react",
    "react-dom",
    "scheduler",
    "yaml",
    "typescript",
    "Copyright (c) Meta Platforms, Inc. and affiliates.",
    "Copyright Eemeli Aro",
    "Apache License",
    "TypeScript ThirdPartyNotices",
  ]) {
    if (!noticesText.includes(requiredNotice)) {
      throw new Error(
        `Packaged THIRD_PARTY_NOTICES.txt missing expected notice content: "${requiredNotice}".`
      );
    }
  }

  const expected = {
    name: expectedIdentity?.name ?? defaultIdentity.name,
    publisher: expectedIdentity?.publisher ?? defaultIdentity.publisher,
    version: expectedIdentity?.version ?? defaultIdentity.version,
    license: expectedIdentity?.license ?? defaultIdentity.license,
    main: expectedIdentity?.main ?? defaultIdentity.main,
    enginesVscode: expectedIdentity?.enginesVscode ?? defaultIdentity.enginesVscode,
  };

  const manifest = JSON.parse(byName.get("extension/package.json").data.toString("utf8"));
  if (
    manifest.name !== expected.name ||
    manifest.publisher !== expected.publisher ||
    manifest.version !== expected.version ||
    manifest.license !== expected.license ||
    manifest.main !== expected.main ||
    manifest.engines?.vscode !== expected.enginesVscode
  ) {
    throw new Error(
      `Packaged extension/package.json identity or license mismatch (expected ${expected.publisher}.${expected.name}@${expected.version}, got ${manifest.publisher}.${manifest.name}@${manifest.version}).`
    );
  }

  const vsixManifestXml = byName.get("extension.vsixmanifest").data.toString("utf8");
  if (
    !vsixManifestXml.includes(`Id="${expected.name}"`) ||
    !vsixManifestXml.includes(`Version="${expected.version}"`) ||
    !vsixManifestXml.includes(`Publisher="${expected.publisher}"`) ||
    !vsixManifestXml.includes(`Value="${expected.enginesVscode}"`)
  ) {
    throw new Error(
      `extension.vsixmanifest metadata mismatch (expected ${expected.publisher}.${expected.name}@${expected.version}).`
    );
  }

  return {
    vsixPath,
    sizeBytes: stat.size,
    sizeMiB: +(stat.size / (1024 * 1024)).toFixed(4),
    sha256,
    entryCount: entries.length,
    entries: entries.map((e) => ({
      name: e.name,
      uncompressedSize: e.uncompressedSize,
      compressedSize: e.compressedSize,
    })),
  };
}

if (
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))
) {
  const target = process.argv[2] ? path.resolve(process.argv[2]) : defaultVsixPath;
  const summary = validateVsixArchive(target);
  console.log(JSON.stringify(summary, null, 2));
}
