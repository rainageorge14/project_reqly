import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import * as zlib from "node:zlib";

const scriptsDir = path.dirname(fileURLToPath(import.meta.url));
const extensionRoot = path.resolve(scriptsDir, "..");
const defaultVsixPath = path.join(extensionRoot, "artifacts", "reqly-0.1.0.vsix");

const REQUIRED_ENTRIES = [
  "[Content_Types].xml",
  "extension.vsixmanifest",
  "extension/package.json",
  "extension/readme.md",
  "extension/changelog.md",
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
  /^extension\/LICENSE(?:\..+)?$/i,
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

export function validateVsixArchive(vsixPath = defaultVsixPath) {
  if (!fs.existsSync(vsixPath)) {
    throw new Error(`VSIX archive not found at ${vsixPath}`);
  }

  const stat = fs.statSync(vsixPath);
  const sha256 = createHash("sha256").update(fs.readFileSync(vsixPath)).digest("hex");
  const entries = readAndVerifyVsixArchive(vsixPath);
  const byName = new Map(entries.map((e) => [e.name, e]));

  for (const required of REQUIRED_ENTRIES) {
    if (!byName.has(required)) {
      throw new Error(`Missing required archive entry: ${required}`);
    }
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

  const manifest = JSON.parse(byName.get("extension/package.json").data.toString("utf8"));
  if (
    manifest.name !== "reqly" ||
    manifest.publisher !== "reqly-dev" ||
    manifest.version !== "0.1.0" ||
    manifest.main !== "./dist/extension.js" ||
    manifest.engines?.vscode !== "^1.90.0"
  ) {
    throw new Error("Packaged extension/package.json identity mismatch.");
  }

  const vsixManifestXml = byName.get("extension.vsixmanifest").data.toString("utf8");
  if (
    !vsixManifestXml.includes('Id="reqly"') ||
    !vsixManifestXml.includes('Version="0.1.0"') ||
    !vsixManifestXml.includes('Publisher="reqly-dev"') ||
    !vsixManifestXml.includes('Value="^1.90.0"')
  ) {
    throw new Error("extension.vsixmanifest metadata mismatch.");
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
