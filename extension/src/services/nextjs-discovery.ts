import * as fs from "node:fs";
import * as path from "node:path";
import type * as ts from "typescript";
import {
  DiscoveredEndpoint,
  DiscoveryDiagnostic,
  HTTP_METHODS,
  HttpMethod,
  PathParameterKind,
  RequestParameter,
} from "../types/api";
import { DiscoveryFileSystem, nodeDiscoveryFileSystem } from "./discovery-fs";
import { buildDeterministicEndpointId } from "./endpoint-id";

export const NEXTJS_MAX_ROUTE_FILE_BYTES = 512 * 1024; // 512 KB

const HTTP_METHOD_SET: ReadonlySet<string> = new Set(HTTP_METHODS);

let cachedTypeScriptCompiler: typeof ts | null = null;

/**
 * Lazily loads and caches the TypeScript compiler on first Next.js AST parse.
 * Resolves the dedicated `dist/ts-compiler.cjs` chunk in production/compiled builds
 * (without needing runtime `node_modules`) and falls back to `typescript` inside unit tests.
 */
export function loadTypeScriptCompiler(): typeof ts {
  if (cachedTypeScriptCompiler) {
    return cachedTypeScriptCompiler;
  }

  const chunkPath = path.join(__dirname, "ts-compiler.cjs");
  if (fs.existsSync(chunkPath)) {
    const chunkMod = require(chunkPath) as {
      getTypeScriptCompiler?: () => typeof ts;
    };
    if (typeof chunkMod.getTypeScriptCompiler === "function") {
      cachedTypeScriptCompiler = chunkMod.getTypeScriptCompiler();
      return cachedTypeScriptCompiler;
    }
  }

  // Fallback for unbundled test environments where dist/ts-compiler.cjs is absent
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  cachedTypeScriptCompiler = require("typescript") as typeof ts;
  return cachedTypeScriptCompiler;
}

export function isTypeScriptCompilerLoaded(): boolean {
  return cachedTypeScriptCompiler !== null;
}

export type RouteClassification =
  | {
      kind: "supported";
      appRoot: string;
      apiPath: string;
      parameters: RequestParameter[];
    }
  | {
      kind: "unsupported";
      appRoot: string;
      reason: string;
    }
  | {
      kind: "ignore";
    };

export interface NextJsRouteParseOutput {
  appRoot: string;
  apiPath: string;
  sourceFile: string;
  workspaceFolder: string;
  endpoints: DiscoveredEndpoint[];
  diagnostics: DiscoveryDiagnostic[];
}

function toPosixPath(value: string): string {
  return value.replace(/\\/g, "/");
}

function isInterceptingSegment(segment: string): boolean {
  return /^\(\.{1,3}\)/.test(segment);
}

function isRouteGroupSegment(segment: string): boolean {
  return (
    segment.startsWith("(") &&
    segment.endsWith(")") &&
    !isInterceptingSegment(segment) &&
    segment.length > 2
  );
}

function parseDynamicSegment(segment: string):
  | {
      ok: true;
      isCatchAll: boolean;
      urlSegment?: string;
      parameter?: RequestParameter;
    }
  | { ok: false; reason: string } {
  if (segment.startsWith("_")) {
    return {
      ok: false,
      reason: `Private folder segment "${segment}" is excluded from App Router HTTP endpoints.`,
    };
  }
  if (segment.startsWith("@")) {
    return {
      ok: false,
      reason: `Parallel route slot "${segment}" is not supported as an API route pattern.`,
    };
  }
  if (isInterceptingSegment(segment)) {
    return {
      ok: false,
      reason: `Intercepting route segment "${segment}" is not supported for API endpoints.`,
    };
  }
  if (isRouteGroupSegment(segment)) {
    return { ok: true, isCatchAll: false };
  }

  // Optional catch-all: [[...slug]]
  const optionalCatchAllMatch = /^\[\[\.\.\.([A-Za-z0-9_$-]+)\]\]$/.exec(
    segment
  );
  if (optionalCatchAllMatch) {
    const name = optionalCatchAllMatch[1];
    return {
      ok: true,
      isCatchAll: true,
      urlSegment: `{...${name}?}`,
      parameter: {
        name,
        location: "path",
        required: false,
        pathKind: "optional-catch-all" satisfies PathParameterKind,
        schemaType: "string[]",
        description: "Optional catch-all route segment (inferred from Next.js)",
        enabled: true,
        value: "",
      },
    };
  }

  // Required catch-all: [...slug]
  const catchAllMatch = /^\[\.\.\.([A-Za-z0-9_$-]+)\]$/.exec(segment);
  if (catchAllMatch) {
    const name = catchAllMatch[1];
    return {
      ok: true,
      isCatchAll: true,
      urlSegment: `{...${name}}`,
      parameter: {
        name,
        location: "path",
        required: true,
        pathKind: "catch-all" satisfies PathParameterKind,
        schemaType: "string[]",
        description: "Catch-all route segment (inferred from Next.js)",
        enabled: true,
        value: "",
      },
    };
  }

  // Single dynamic segment: [id]
  const dynamicMatch = /^\[([A-Za-z0-9_$-]+)\]$/.exec(segment);
  if (dynamicMatch) {
    const name = dynamicMatch[1];
    return {
      ok: true,
      isCatchAll: false,
      urlSegment: `{${name}}`,
      parameter: {
        name,
        location: "path",
        required: true,
        pathKind: "normal" satisfies PathParameterKind,
        schemaType: "string",
        description: "Dynamic route parameter (inferred from Next.js)",
        enabled: true,
        value: "",
      },
    };
  }

  // Reject malformed bracket/parenthesis/wildcard patterns
  if (/[[\]()*?]/.test(segment)) {
    return {
      ok: false,
      reason: `Unsupported or malformed route segment "${segment}".`,
    };
  }

  return {
    ok: true,
    isCatchAll: false,
    urlSegment: segment,
  };
}

/**
 * Classifies a workspace-relative file path against supported Next.js App Router
 * API route patterns (`app/api/.../route.{ts,js}` and `src/app/api/.../route.{ts,js}`).
 */
export function classifyNextJsRoutePath(sourceFile: string): RouteClassification {
  const posix = toPosixPath(sourceFile).replace(/^\.\//, "");

  // Flag Pages Router APIs explicitly without scanning them as App Router endpoints
  const pagesMatch = /^(?:(.+?)\/)?(?:src\/)?pages\/api\/.+\.(ts|tsx|js|jsx|mjs|cjs)$/i.exec(
    posix
  );
  if (pagesMatch) {
    return {
      kind: "unsupported",
      appRoot: pagesMatch[1] || ".",
      reason:
        "Next.js Pages Router API routes (pages/api/**) are outside MVP App Router discovery scope.",
    };
  }

  const appRouteMatch = /^(?:(.+?)\/)?(?:src\/)?app\/(.+)\/route\.([^/.]+)$/i.exec(
    posix
  );
  if (!appRouteMatch) {
    return { kind: "ignore" };
  }

  const appRoot = appRouteMatch[1] || ".";
  const rawSegments = appRouteMatch[2].split("/").filter((s) => s.length > 0);
  const ext = appRouteMatch[3].toLowerCase();

  // Only inspect routes that target an `api` subtree (or contain unsupported slots leading to `api`)
  const apiIndex = rawSegments.indexOf("api");
  if (apiIndex === -1) {
    return { kind: "ignore" };
  }

  // Verify leading segments before `api` are only route groups, otherwise check unsupported markers
  for (let i = 0; i < apiIndex; i++) {
    const pre = rawSegments[i];
    if (pre.startsWith("_")) {
      return {
        kind: "unsupported",
        appRoot,
        reason: `Private folder segment "${pre}" excludes route from HTTP exposure.`,
      };
    }
    if (pre.startsWith("@")) {
      return {
        kind: "unsupported",
        appRoot,
        reason: `Parallel route slot "${pre}" is not supported for API routes.`,
      };
    }
    if (isInterceptingSegment(pre)) {
      return {
        kind: "unsupported",
        appRoot,
        reason: `Intercepting route segment "${pre}" is not supported for API routes.`,
      };
    }
    if (!isRouteGroupSegment(pre)) {
      return { kind: "ignore" };
    }
  }

  if (ext !== "ts" && ext !== "js") {
    return {
      kind: "unsupported",
      appRoot,
      reason: `Route handler extension ".${ext}" is unsupported; only .ts and .js App Router route handlers are supported.`,
    };
  }

  const urlSegments: string[] = [];
  const parameters: RequestParameter[] = [];
  let sawCatchAll = false;

  for (let i = 0; i < rawSegments.length; i++) {
    const segment = rawSegments[i];
    const parsed = parseDynamicSegment(segment);
    if (!parsed.ok) {
      return {
        kind: "unsupported",
        appRoot,
        reason: parsed.reason,
      };
    }
    if (sawCatchAll) {
      return {
        kind: "unsupported",
        appRoot,
        reason: `Invalid route structure: segment "${segment}" appears after a catch-all parameter.`,
      };
    }
    if (parsed.isCatchAll) {
      sawCatchAll = true;
    }
    if (parsed.urlSegment) {
      urlSegments.push(parsed.urlSegment);
    }
    if (parsed.parameter) {
      parameters.push(parsed.parameter);
    }
  }

  if (urlSegments.length === 0 || urlSegments[0] !== "api") {
    return { kind: "ignore" };
  }

  return {
    kind: "supported",
    appRoot,
    apiPath: `/${urlSegments.join("/")}`,
    parameters,
  };
}

function getLineNumber(sourceFile: ts.SourceFile, node: ts.Node): number {
  return sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
}

function hasModifier(
  tsCompiler: typeof ts,
  node: ts.Node,
  kind: ts.SyntaxKind
): boolean {
  if (!tsCompiler.canHaveModifiers(node)) {
    return false;
  }
  const modifiers = tsCompiler.getModifiers(node);
  return Boolean(modifiers?.some((m) => m.kind === kind));
}

function collectObjectBindingExports(
  tsCompiler: typeof ts,
  pattern: ts.ObjectBindingPattern,
  sourceFile: ts.SourceFile,
  sourceFilePath: string,
  addMethod: (method: HttpMethod, lineNumber: number) => void,
  diagnostics: DiscoveryDiagnostic[]
): void {
  for (const element of pattern.elements) {
    const line = getLineNumber(sourceFile, element);
    if (element.dotDotDotToken) {
      diagnostics.push({
        severity: "warning",
        code: "AMBIGUOUS_EXPORTS",
        sourceFile: sourceFilePath,
        lineNumber: line,
        message:
          "Rest element (...rest) in destructured route export cannot be statically resolved to HTTP methods.",
      });
      continue;
    }

    if (
      element.propertyName &&
      tsCompiler.isComputedPropertyName(element.propertyName)
    ) {
      diagnostics.push({
        severity: "warning",
        code: "AMBIGUOUS_EXPORTS",
        sourceFile: sourceFilePath,
        lineNumber: line,
        message:
          "Computed property in destructured route export cannot be statically resolved to HTTP methods.",
      });
      continue;
    }

    if (tsCompiler.isIdentifier(element.name)) {
      const exportedName = element.name.text;
      if (HTTP_METHOD_SET.has(exportedName)) {
        addMethod(exportedName as HttpMethod, line);
      }
    } else if (tsCompiler.isObjectBindingPattern(element.name)) {
      collectObjectBindingExports(
        tsCompiler,
        element.name,
        sourceFile,
        sourceFilePath,
        addMethod,
        diagnostics
      );
    } else if (tsCompiler.isArrayBindingPattern(element.name)) {
      diagnostics.push({
        severity: "warning",
        code: "AMBIGUOUS_EXPORTS",
        sourceFile: sourceFilePath,
        lineNumber: line,
        message:
          "Array destructuring in route export cannot be statically resolved to HTTP methods.",
      });
    }
  }
}

function isCommonJsExportTarget(
  tsCompiler: typeof ts,
  expr: ts.Expression
): boolean {
  if (tsCompiler.isIdentifier(expr)) {
    return expr.text === "exports";
  }
  if (tsCompiler.isPropertyAccessExpression(expr)) {
    return (
      (tsCompiler.isIdentifier(expr.expression) &&
        expr.expression.text === "module" &&
        expr.name.text === "exports") ||
      (tsCompiler.isIdentifier(expr.expression) &&
        expr.expression.text === "exports")
    );
  }
  if (tsCompiler.isElementAccessExpression(expr)) {
    return (
      (tsCompiler.isIdentifier(expr.expression) &&
        expr.expression.text === "exports") ||
      (tsCompiler.isPropertyAccessExpression(expr.expression) &&
        tsCompiler.isIdentifier(expr.expression.expression) &&
        expr.expression.expression.text === "module" &&
        expr.expression.name.text === "exports")
    );
  }
  return false;
}

function detectCommonJsOrComputedExports(
  tsCompiler: typeof ts,
  statements: readonly ts.Statement[],
  sourceFile: ts.SourceFile,
  sourceFilePath: string,
  diagnostics: DiscoveryDiagnostic[]
): void {
  const visitTopLevelNode = (node: ts.Node): void => {
    // Do not walk into function/class bodies to avoid false positives on local variables
    if (
      tsCompiler.isFunctionDeclaration(node) ||
      tsCompiler.isFunctionExpression(node) ||
      tsCompiler.isArrowFunction(node) ||
      tsCompiler.isClassDeclaration(node)
    ) {
      return;
    }

    if (
      tsCompiler.isBinaryExpression(node) &&
      node.operatorToken.kind === tsCompiler.SyntaxKind.EqualsToken &&
      isCommonJsExportTarget(tsCompiler, node.left)
    ) {
      diagnostics.push({
        severity: "warning",
        code: "AMBIGUOUS_EXPORTS",
        sourceFile: sourceFilePath,
        lineNumber: getLineNumber(sourceFile, node),
        message:
          "CommonJS assignment (module.exports / exports) is ambiguous in Next.js App Router and cannot be reliably resolved.",
      });
      return;
    }

    if (
      tsCompiler.isCallExpression(node) &&
      tsCompiler.isPropertyAccessExpression(node.expression) &&
      tsCompiler.isIdentifier(node.expression.expression) &&
      node.expression.expression.text === "Object" &&
      (node.expression.name.text === "assign" ||
        node.expression.name.text === "defineProperty" ||
        node.expression.name.text === "defineProperties") &&
      node.arguments.length > 0 &&
      isCommonJsExportTarget(tsCompiler, node.arguments[0])
    ) {
      diagnostics.push({
        severity: "warning",
        code: "AMBIGUOUS_EXPORTS",
        sourceFile: sourceFilePath,
        lineNumber: getLineNumber(sourceFile, node),
        message:
          "Dynamic CommonJS export mutation cannot be statically resolved to Next.js App Router HTTP handlers.",
      });
      return;
    }

    tsCompiler.forEachChild(node, visitTopLevelNode);
  };

  for (const stmt of statements) {
    visitTopLevelNode(stmt);
  }
}

/**
 * Parses a single Next.js App Router `route.ts` / `route.js` file using the
 * TypeScript compiler AST (`ts.createSourceFile`). Never executes workspace code.
 */
export function parseNextJsRouteContent(input: {
  content: string;
  sourceFile: string;
  workspaceFolder: string;
  classification?: Extract<RouteClassification, { kind: "supported" }>;
}): NextJsRouteParseOutput {
  const classification =
    input.classification ?? classifyNextJsRoutePath(input.sourceFile);

  if (classification.kind !== "supported") {
    return {
      appRoot:
        classification.kind === "unsupported" ? classification.appRoot : ".",
      apiPath: "/",
      sourceFile: input.sourceFile,
      workspaceFolder: input.workspaceFolder,
      endpoints: [],
      diagnostics:
        classification.kind === "unsupported"
          ? [
              {
                severity: "warning",
                code: "UNSUPPORTED_ROUTE_PATTERN",
                sourceFile: input.sourceFile,
                message: classification.reason,
              },
            ]
          : [],
    };
  }

  const tsCompiler = loadTypeScriptCompiler();
  const ext = path.extname(input.sourceFile).toLowerCase();
  const scriptKind =
    ext === ".js" ? tsCompiler.ScriptKind.JS : tsCompiler.ScriptKind.TS;
  const ast = tsCompiler.createSourceFile(
    input.sourceFile,
    input.content,
    tsCompiler.ScriptTarget.Latest,
    true,
    scriptKind
  );

  const methodLines = new Map<HttpMethod, number>();
  const diagnostics: DiscoveryDiagnostic[] = [];

  const addMethod = (method: HttpMethod, lineNumber: number): void => {
    if (!methodLines.has(method)) {
      methodLines.set(method, lineNumber);
    }
  };

  for (const stmt of ast.statements) {
    if (tsCompiler.isFunctionDeclaration(stmt)) {
      if (
        hasModifier(tsCompiler, stmt, tsCompiler.SyntaxKind.ExportKeyword) &&
        hasModifier(tsCompiler, stmt, tsCompiler.SyntaxKind.DefaultKeyword)
      ) {
        diagnostics.push({
          severity: "warning",
          code: "AMBIGUOUS_EXPORTS",
          sourceFile: input.sourceFile,
          lineNumber: getLineNumber(ast, stmt),
          message:
            "Default export function in Next.js App Router route file does not map to a specific HTTP method.",
        });
      } else if (
        hasModifier(tsCompiler, stmt, tsCompiler.SyntaxKind.ExportKeyword) &&
        !hasModifier(tsCompiler, stmt, tsCompiler.SyntaxKind.DeclareKeyword) &&
        stmt.name &&
        HTTP_METHOD_SET.has(stmt.name.text)
      ) {
        addMethod(stmt.name.text as HttpMethod, getLineNumber(ast, stmt));
      }
      continue;
    }

    if (
      tsCompiler.isClassDeclaration(stmt) &&
      hasModifier(tsCompiler, stmt, tsCompiler.SyntaxKind.ExportKeyword) &&
      hasModifier(tsCompiler, stmt, tsCompiler.SyntaxKind.DefaultKeyword)
    ) {
      diagnostics.push({
        severity: "warning",
        code: "AMBIGUOUS_EXPORTS",
        sourceFile: input.sourceFile,
        lineNumber: getLineNumber(ast, stmt),
        message:
          "Default export class in Next.js App Router route file does not map to a specific HTTP method.",
      });
      continue;
    }

    if (tsCompiler.isVariableStatement(stmt)) {
      if (
        hasModifier(tsCompiler, stmt, tsCompiler.SyntaxKind.ExportKeyword) &&
        !hasModifier(tsCompiler, stmt, tsCompiler.SyntaxKind.DeclareKeyword)
      ) {
        for (const decl of stmt.declarationList.declarations) {
          const line = getLineNumber(ast, decl);
          if (tsCompiler.isIdentifier(decl.name)) {
            if (HTTP_METHOD_SET.has(decl.name.text)) {
              addMethod(decl.name.text as HttpMethod, line);
            }
          } else if (tsCompiler.isObjectBindingPattern(decl.name)) {
            collectObjectBindingExports(
              tsCompiler,
              decl.name,
              ast,
              input.sourceFile,
              addMethod,
              diagnostics
            );
          } else if (tsCompiler.isArrayBindingPattern(decl.name)) {
            diagnostics.push({
              severity: "warning",
              code: "AMBIGUOUS_EXPORTS",
              sourceFile: input.sourceFile,
              lineNumber: line,
              message:
                "Array destructuring export cannot be statically resolved to HTTP methods.",
            });
          }
        }
      }
      continue;
    }

    if (tsCompiler.isExportDeclaration(stmt)) {
      if (stmt.isTypeOnly) {
        continue;
      }
      const line = getLineNumber(ast, stmt);
      if (!stmt.exportClause) {
        diagnostics.push({
          severity: "warning",
          code: "AMBIGUOUS_EXPORTS",
          sourceFile: input.sourceFile,
          lineNumber: line,
          message:
            "Wildcard re-export (export * from ...) cannot be statically resolved without inspecting external modules.",
        });
        continue;
      }
      if (tsCompiler.isNamespaceExport(stmt.exportClause)) {
        diagnostics.push({
          severity: "warning",
          code: "AMBIGUOUS_EXPORTS",
          sourceFile: input.sourceFile,
          lineNumber: line,
          message:
            "Namespace re-export (export * as ...) does not define top-level Next.js HTTP handlers.",
        });
        continue;
      }
      if (tsCompiler.isNamedExports(stmt.exportClause)) {
        for (const specifier of stmt.exportClause.elements) {
          if (specifier.isTypeOnly) {
            continue;
          }
          const exportedName = specifier.name.text;
          if (HTTP_METHOD_SET.has(exportedName)) {
            addMethod(exportedName as HttpMethod, getLineNumber(ast, specifier));
          }
        }
      }
      continue;
    }

    if (tsCompiler.isExportAssignment(stmt)) {
      diagnostics.push({
        severity: "warning",
        code: "AMBIGUOUS_EXPORTS",
        sourceFile: input.sourceFile,
        lineNumber: getLineNumber(ast, stmt),
        message: stmt.isExportEquals
          ? "CommonJS assignment export (export =) is ambiguous in Next.js App Router route files."
          : "Default export in Next.js App Router route file does not map to a specific HTTP method.",
      });
    }
  }

  detectCommonJsOrComputedExports(
    tsCompiler,
    ast.statements,
    ast,
    input.sourceFile,
    diagnostics
  );

  const endpoints: DiscoveredEndpoint[] = [];
  for (const method of HTTP_METHODS) {
    const lineNumber = methodLines.get(method);
    if (lineNumber === undefined) {
      continue;
    }

    endpoints.push({
      id: buildDeterministicEndpointId({
        workspaceFolder: input.workspaceFolder,
        appRoot: classification.appRoot,
        source: "nextjs-app-router",
        method,
        path: classification.apiPath,
      }),
      workspaceFolder: input.workspaceFolder,
      method,
      path: classification.apiPath,
      primarySource: "nextjs-app-router",
      confidence: "inferred",
      runtimeVerified: false,
      sources: [
        {
          source: "nextjs-app-router",
          confidence: "inferred",
          workspaceFolder: input.workspaceFolder,
          sourceFile: input.sourceFile,
          lineNumber,
        },
      ],
      tags: [],
      parameters: classification.parameters.map((p) => ({ ...p })),
    });
  }

  return {
    appRoot: classification.appRoot,
    apiPath: classification.apiPath,
    sourceFile: input.sourceFile,
    workspaceFolder: input.workspaceFolder,
    endpoints,
    diagnostics,
  };
}

/**
 * Loads a bounded Next.js route file and analyzes its static exports.
 * Enforces the 512 KB limit before reading full contents.
 */
export async function importNextJsRouteFromFile(input: {
  filePath: string;
  sourceFile: string;
  workspaceFolder: string;
  classification?: Extract<RouteClassification, { kind: "supported" }>;
  fs?: DiscoveryFileSystem;
}): Promise<
  | { success: true; output: NextJsRouteParseOutput }
  | { success: false; diagnostics: DiscoveryDiagnostic[] }
> {
  const fileSystem = input.fs ?? nodeDiscoveryFileSystem;

  try {
    const stat = await fileSystem.lstat(input.filePath);
    if (!stat.isFile) {
      return {
        success: false,
        diagnostics: [
          {
            severity: "error",
            code: "UNREADABLE_FILE",
            sourceFile: input.sourceFile,
            message: `Path "${input.sourceFile}" is not a regular file.`,
          },
        ],
      };
    }

    if (stat.size > NEXTJS_MAX_ROUTE_FILE_BYTES) {
      const sizeKb = Math.round(stat.size / 1024);
      return {
        success: false,
        diagnostics: [
          {
            severity: "warning",
            code: "FILE_TOO_LARGE",
            sourceFile: input.sourceFile,
            message: `Skipped route file (${sizeKb} KB); exceeds 512 KB limit.`,
          },
        ],
      };
    }

    const content = await fileSystem.readTextFileBounded(
      input.filePath,
      NEXTJS_MAX_ROUTE_FILE_BYTES
    );

    return {
      success: true,
      output: parseNextJsRouteContent({
        content,
        sourceFile: input.sourceFile,
        workspaceFolder: input.workspaceFolder,
        classification: input.classification,
      }),
    };
  } catch (err: unknown) {
    const message =
      err instanceof Error ? err.message : "Failed to read Next.js route file.";
    return {
      success: false,
      diagnostics: [
        {
          severity: "error",
          code: message.startsWith("FILE_TOO_LARGE:")
            ? "FILE_TOO_LARGE"
            : "UNREADABLE_FILE",
          sourceFile: input.sourceFile,
          message,
        },
      ],
    };
  }
}
