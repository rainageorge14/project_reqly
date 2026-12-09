import * as fs from "node:fs/promises";
import * as path from "node:path";

export interface DiscoveryFileStat {
  size: number;
  isFile: boolean;
  isDirectory: boolean;
  isSymbolicLink: boolean;
}

export interface DiscoveryDirEntry {
  name: string;
  isFile: boolean;
  isDirectory: boolean;
  isSymbolicLink: boolean;
}

/**
 * Minimal filesystem abstraction so discovery services remain deterministic and
 * testable without launching the VS Code Extension Host.
 */
export interface DiscoveryFileSystem {
  lstat(targetPath: string): Promise<DiscoveryFileStat>;
  realpath(targetPath: string): Promise<string>;
  readdir(dirPath: string): Promise<DiscoveryDirEntry[]>;
  readTextFileBounded(filePath: string, maxBytes: number): Promise<string>;
}

/**
 * Checks whether `candidateRealPath` is strictly inside or equal to `rootRealPath`.
 */
export function isPathWithinRoot(
  rootRealPath: string,
  candidateRealPath: string
): boolean {
  const normalizedRoot = path.resolve(rootRealPath);
  const normalizedCandidate = path.resolve(candidateRealPath);
  const rootCmp =
    process.platform === "win32"
      ? normalizedRoot.toLowerCase()
      : normalizedRoot;
  const candidateCmp =
    process.platform === "win32"
      ? normalizedCandidate.toLowerCase()
      : normalizedCandidate;

  if (candidateCmp === rootCmp) {
    return true;
  }
  const relative = path.relative(rootCmp, candidateCmp);
  return (
    relative !== "" &&
    !relative.startsWith("..") &&
    !path.isAbsolute(relative)
  );
}

/**
 * Default Node.js filesystem implementation with bounded reads (prevents loading
 * multi-hundred-MB files into memory).
 */
export const nodeDiscoveryFileSystem: DiscoveryFileSystem = {
  async lstat(targetPath: string): Promise<DiscoveryFileStat> {
    const st = await fs.lstat(targetPath);
    return {
      size: st.size,
      isFile: st.isFile(),
      isDirectory: st.isDirectory(),
      isSymbolicLink: st.isSymbolicLink(),
    };
  },

  async realpath(targetPath: string): Promise<string> {
    return fs.realpath(targetPath);
  },

  async readdir(dirPath: string): Promise<DiscoveryDirEntry[]> {
    const entries = await fs.readdir(dirPath, { withFileTypes: true });
    return entries
      .map((entry) => ({
        name: entry.name,
        isFile: entry.isFile(),
        isDirectory: entry.isDirectory(),
        isSymbolicLink: entry.isSymbolicLink(),
      }))
      .sort((a, b) => a.name.localeCompare(b.name));
  },

  async readTextFileBounded(filePath: string, maxBytes: number): Promise<string> {
    const handle = await fs.open(filePath, "r");
    try {
      const st = await handle.stat();
      if (st.size > maxBytes) {
        throw new Error(
          `FILE_TOO_LARGE: File size (${st.size} bytes) exceeds limit of ${maxBytes} bytes.`
        );
      }
      const buffer = Buffer.allocUnsafe(st.size);
      let offset = 0;
      while (offset < st.size) {
        const { bytesRead } = await handle.read(
          buffer,
          offset,
          st.size - offset,
          offset
        );
        if (bytesRead === 0) break;
        offset += bytesRead;
      }
      return buffer.subarray(0, offset).toString("utf8");
    } finally {
      await handle.close();
    }
  },
};
