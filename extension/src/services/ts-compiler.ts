import * as ts from "typescript";

/**
 * Isolated TypeScript compiler export bundled into `dist/ts-compiler.cjs`
 * so Reqly's extension host activates without loading ~3.5 MB of compiler AST tables
 * until a Next.js App Router route file is actually scanned.
 */
export function getTypeScriptCompiler(): typeof ts {
  return ts;
}
