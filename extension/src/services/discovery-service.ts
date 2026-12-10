import * as path from "node:path";
import {
  DiscoveredEndpoint,
  DiscoveryDiagnostic,
  DiscoveryResult,
  HTTP_METHODS,
} from "../types/api";
import {
  DiscoveryFileSystem,
  isPathWithinRoot,
  nodeDiscoveryFileSystem,
} from "./discovery-fs";
import {
  NEXTJS_MAX_ROUTE_FILE_BYTES,
  NextJsRouteParseOutput,
  classifyNextJsRoutePath,
  importNextJsRouteFromFile,
} from "./nextjs-discovery";
import {
  OPENAPI_MAX_NORMALIZED_ENDPOINTS,
  OPENAPI_MAX_SIZE_BYTES,
  OpenApiParseOutput,
  importOpenApiFromFile,
  isCandidateOpenApiFilename,
} from "./openapi-discovery";

export const DISCOVERY_MAX_CANDIDATE_FILES = 200;
export const DISCOVERY_MAX_ENDPOINTS = OPENAPI_MAX_NORMALIZED_ENDPOINTS; // 500
export const DISCOVERY_MAX_TOTAL_SCAN_BYTES = 20 * 1024 * 1024; // 20 MB
export const DISCOVERY_MAX_TRAVERSED_ENTRIES = 20_000;

export const DISCOVERY_EXCLUDED_DIRS: ReadonlySet<string> = new Set([
  "node_modules",
  ".git",
  ".next",
  "dist",
  "build",
  "out",
  "coverage",
  ".turbo",
  ".vercel",
  ".vscode",
  ".vscode-test",
  ".hg",
  ".svn",
]);

const SPEC_CONTAINER_DIRS: ReadonlySet<string> = new Set([
  "docs",
  "doc",
  "spec",
  "specs",
  "openapi",
  "swagger",
  "api-docs",
]);

export interface WorkspaceScanTarget {
  name: string;
  rootPath: string;
  /**
   * URI scheme (e.g. "file"). Non-"file" schemes are skipped safely because
   * local containment and bounded filesystem reads cannot be guaranteed.
   */
  scheme?: string;
}

export interface DiscoveryCancellationToken {
  readonly isCancellationRequested: boolean;
}

export interface DiscoveryProgress {
  scannedFiles: number;
  endpointsFound: number;
  currentFile?: string;
  message: string;
}

export interface DiscoveryLimits {
  maxCandidateFiles?: number;
  maxOpenApiFileBytes?: number;
  maxRouteFileBytes?: number;
  maxEndpoints?: number;
  maxTotalScanBytes?: number;
  maxTraversedEntries?: number;
}

export interface DiscoverWorkspaceApisOptions {
  workspaces: WorkspaceScanTarget[];
  /**
   * Mirrors `vscode.workspace.isTrusted`. Untrusted workspaces must not be
   * automatically scanned for endpoints.
   */
  workspaceTrusted?: boolean;
  fs?: DiscoveryFileSystem;
  cancellationToken?: DiscoveryCancellationToken;
  onProgress?: (progress: DiscoveryProgress) => void;
  limits?: DiscoveryLimits;
}

interface CandidateFile {
  kind: "openapi" | "nextjs";
  workspaceFolder: string;
  workspaceRealRoot: string;
  absolutePath: string;
  relativePosix: string;
  appRoot: string;
  nextjsClassification?: Extract<
    ReturnType<typeof classifyNextJsRoutePath>,
    { kind: "supported" }
  >;
}

interface InternalTrackedEndpoint {
  appRoot: string;
  specTitle?: string;
  endpoint: DiscoveredEndpoint;
}

function toPosixPath(value: string): string {
  return value.replace(/\\/g, "/");
}

function deriveOpenApiAppRoot(relativePosix: string): string {
  const dir = path.posix.dirname(relativePosix);
  if (dir === "." || dir === "") {
    return ".";
  }
  const base = path.posix.basename(dir).toLowerCase();
  if (SPEC_CONTAINER_DIRS.has(base)) {
    const parent = path.posix.dirname(dir);
    return parent === "" ? "." : parent;
  }
  return dir;
}

/**
 * Normalizes dynamic parameter placeholders for structural comparison within the
 * same application root (e.g. `/api/users/{id}` matches `/api/users/{userId}`
 * while keeping catch-all segments distinct).
 */
function buildStructuralPathKey(apiPath: string): string {
  return apiPath
    .split("/")
    .map((segment) => {
      if (segment.startsWith("{...") && segment.endsWith("?}")) {
        return "{...*?}";
      }
      if (segment.startsWith("{...") && segment.endsWith("}")) {
        return "{...*}";
      }
      if (segment.startsWith("{") && segment.endsWith("}")) {
        return "{*}";
      }
      return segment;
    })
    .join("/");
}

function extractNormalizedPathParams(apiPath: string): string[] {
  const names: string[] = [];
  for (const segment of apiPath.split("/")) {
    if (segment.startsWith("{") && segment.endsWith("}")) {
      const inner = segment.slice(1, -1).replace(/^\.\.\./, "").replace(/\?$/, "");
      if (inner) {
        names.push(inner);
      }
    }
  }
  return names;
}

function formatCancelledResult(
  startedAt: string,
  workspaceFolder: string | undefined,
  scannedFiles: number,
  endpoints: DiscoveredEndpoint[],
  diagnostics: DiscoveryDiagnostic[]
): DiscoveryResult {
  return {
    status: "cancelled",
    workspaceFolder,
    scannedFiles,
    endpoints,
    diagnostics,
    startedAt,
    completedAt: new Date().toISOString(),
  };
}

function checkLimitsExceeded(
  currentEndpointsCount: number,
  maxEndpoints: number,
  totalBytesRead: number,
  maxTotalScanBytes: number
): boolean {
  return currentEndpointsCount >= maxEndpoints || totalBytesRead >= maxTotalScanBytes;
}

function compareEndpoints(
  a: InternalTrackedEndpoint,
  b: InternalTrackedEndpoint
): number {
  const wsCmp = a.endpoint.workspaceFolder.localeCompare(b.endpoint.workspaceFolder);
  if (wsCmp !== 0) return wsCmp;
  const appCmp = a.appRoot.localeCompare(b.appRoot);
  if (appCmp !== 0) return appCmp;
  const pathCmp = a.endpoint.path.localeCompare(b.endpoint.path);
  if (pathCmp !== 0) return pathCmp;
  const methodDiff =
    HTTP_METHODS.indexOf(a.endpoint.method) -
    HTTP_METHODS.indexOf(b.endpoint.method);
  if (methodDiff !== 0) return methodDiff;
  return (a.endpoint.specId ?? "").localeCompare(b.endpoint.specId ?? "");
}

/**
 * Combines OpenAPI and Next.js discovery results while preserving application
 * root, workspace folder, and specification identities.
 */
function mergeAndDeduplicateEndpoints(
  openApiOutputs: OpenApiParseOutput[],
  nextjsOutputs: NextJsRouteParseOutput[],
  diagnostics: DiscoveryDiagnostic[]
): InternalTrackedEndpoint[] {
  const result: InternalTrackedEndpoint[] = [];

  // Group OpenAPI endpoints by (workspaceFolder, appRoot, method, structuralPath)
  const openApiGroups = new Map<string, InternalTrackedEndpoint[]>();

  for (const specOut of openApiOutputs) {
    // Track duplicate (method, path) within the exact same OpenAPI spec if any
    const seenInSpec = new Set<string>();
    for (const endpoint of specOut.endpoints) {
      const inSpecKey = `${endpoint.method}::${endpoint.path}`;
      if (seenInSpec.has(inSpecKey)) {
        continue;
      }
      seenInSpec.add(inSpecKey);

      const tracked: InternalTrackedEndpoint = {
        appRoot: specOut.appRoot,
        specTitle: specOut.specTitle,
        endpoint: {
          ...endpoint,
          sources: endpoint.sources.map((s) => ({ ...s })),
          tags: [...endpoint.tags],
          parameters: endpoint.parameters.map((p) => ({ ...p })),
          warnings: endpoint.warnings ? [...endpoint.warnings] : undefined,
        },
      };
      result.push(tracked);

      const groupKey = `${endpoint.workspaceFolder}::${specOut.appRoot}::${endpoint.method}::${buildStructuralPathKey(endpoint.path)}`;
      const existing = openApiGroups.get(groupKey);
      if (existing) {
        existing.push(tracked);
      } else {
        openApiGroups.set(groupKey, [tracked]);
      }
    }
  }

  // Flag conflicting OpenAPI definitions across multiple specs in the same appRoot
  // without ever merging separate specs together.
  for (const [, group] of openApiGroups) {
    if (group.length > 1) {
      const specFiles = group
        .map((item) => item.endpoint.sources[0]?.sourceFile)
        .filter((s): s is string => Boolean(s));
      const sample = group[0].endpoint;
      diagnostics.push({
        severity: "warning",
        code: "INVALID_SPEC",
        sourceFile: specFiles[0],
        message: `Multiple OpenAPI specifications in app "${group[0].appRoot}" define ${sample.method} ${sample.path} (${specFiles.join(", ")}). Both specifications were kept separate.`,
      });
      for (const item of group) {
        const msg = `Conflicting OpenAPI definition across specifications: ${specFiles.join(", ")}.`;
        item.endpoint.warnings = [...(item.endpoint.warnings ?? []), msg];
      }
    }
  }

  // Group Next.js endpoints by exact (workspaceFolder, appRoot, method, structuralPath)
  const seenNextJsExact = new Map<string, InternalTrackedEndpoint>();

  for (const routeOut of nextjsOutputs) {
    for (const endpoint of routeOut.endpoints) {
      const groupKey = `${endpoint.workspaceFolder}::${routeOut.appRoot}::${endpoint.method}::${buildStructuralPathKey(endpoint.path)}`;
      const matchingSpecs = openApiGroups.get(groupKey);

      if (matchingSpecs && matchingSpecs.length === 1) {
        // Safe to merge OpenAPI metadata with inferred Next.js handler in the SAME appRoot
        const target = matchingSpecs[0];
        const nextSource = endpoint.sources[0];
        if (nextSource) {
          const alreadyHasSource = target.endpoint.sources.some(
            (s) =>
              s.source === nextSource.source &&
              s.sourceFile === nextSource.sourceFile &&
              s.lineNumber === nextSource.lineNumber
          );
          if (!alreadyHasSource) {
            target.endpoint.sources.push({ ...nextSource });
          }
        }

        // Preserve conflicting path parameter names if OpenAPI and Next.js differ
        const openApiParamNames = extractNormalizedPathParams(target.endpoint.path);
        const nextParamNames = extractNormalizedPathParams(endpoint.path);
        if (
          openApiParamNames.length === nextParamNames.length &&
          openApiParamNames.some((name, idx) => name !== nextParamNames[idx])
        ) {
          const conflictMsg = `Path parameter mismatch between OpenAPI (${target.endpoint.path}) and Next.js route (${endpoint.path}).`;
          target.endpoint.warnings = [
            ...(target.endpoint.warnings ?? []),
            conflictMsg,
          ];
          diagnostics.push({
            severity: "warning",
            code: "AMBIGUOUS_EXPORTS",
            sourceFile: nextSource?.sourceFile,
            lineNumber: nextSource?.lineNumber,
            message: conflictMsg,
          });
        }
        continue;
      }

      if (matchingSpecs && matchingSpecs.length > 1) {
        // Multiple conflicting OpenAPI specs exist for this route; keep inferred route
        // separate with a conflict warning rather than guessing which spec owns it.
        const msg = `Ambiguous merge skipped: multiple OpenAPI specifications in "${routeOut.appRoot}" define ${endpoint.method} ${endpoint.path}.`;
        diagnostics.push({
          severity: "warning",
          code: "AMBIGUOUS_EXPORTS",
          sourceFile: endpoint.sources[0]?.sourceFile,
          lineNumber: endpoint.sources[0]?.lineNumber,
          message: msg,
        });
        result.push({
          appRoot: routeOut.appRoot,
          endpoint: {
            ...endpoint,
            warnings: [...(endpoint.warnings ?? []), msg],
          },
        });
        continue;
      }

      // Check for duplicate Next.js route definitions (e.g. overlapping route groups)
      const existingNext = seenNextJsExact.get(groupKey);
      if (existingNext) {
        const nextSource = endpoint.sources[0];
        if (nextSource) {
          existingNext.endpoint.sources.push({ ...nextSource });
        }
        const conflictMsg = `Duplicate Next.js App Router handler for ${endpoint.method} ${endpoint.path} in app "${routeOut.appRoot}" (${existingNext.endpoint.sources.map((s) => s.sourceFile).join(", ")}).`;
        existingNext.endpoint.warnings = [
          ...(existingNext.endpoint.warnings ?? []),
          conflictMsg,
        ];
        diagnostics.push({
          severity: "warning",
          code: "AMBIGUOUS_EXPORTS",
          sourceFile: nextSource?.sourceFile,
          lineNumber: nextSource?.lineNumber,
          message: conflictMsg,
        });
        continue;
      }

      const tracked: InternalTrackedEndpoint = {
        appRoot: routeOut.appRoot,
        endpoint: {
          ...endpoint,
          sources: endpoint.sources.map((s) => ({ ...s })),
          tags: [...endpoint.tags],
          parameters: endpoint.parameters.map((p) => ({ ...p })),
          warnings: endpoint.warnings ? [...endpoint.warnings] : undefined,
        },
      };
      seenNextJsExact.set(groupKey, tracked);
      result.push(tracked);
    }
  }

  result.sort(compareEndpoints);
  return result;
}

/**
 * Scans configured local workspace folders for OpenAPI specifications and Next.js
 * App Router route handlers using static analysis only.
 */
export async function discoverWorkspaceApis(
  options: DiscoverWorkspaceApisOptions
): Promise<DiscoveryResult> {
  const startedAt = new Date().toISOString();
  const fs = options.fs ?? nodeDiscoveryFileSystem;
  const maxCandidateFiles =
    options.limits?.maxCandidateFiles ?? DISCOVERY_MAX_CANDIDATE_FILES;
  const maxOpenApiBytes =
    options.limits?.maxOpenApiFileBytes ?? OPENAPI_MAX_SIZE_BYTES;
  const maxRouteBytes =
    options.limits?.maxRouteFileBytes ?? NEXTJS_MAX_ROUTE_FILE_BYTES;
  const maxEndpoints = options.limits?.maxEndpoints ?? DISCOVERY_MAX_ENDPOINTS;
  const maxTotalScanBytes =
    options.limits?.maxTotalScanBytes ?? DISCOVERY_MAX_TOTAL_SCAN_BYTES;
  const maxTraversedEntries =
    options.limits?.maxTraversedEntries ?? DISCOVERY_MAX_TRAVERSED_ENTRIES;

  const primaryWorkspaceName =
    options.workspaces.length === 1 ? options.workspaces[0].name : undefined;

  if (options.workspaceTrusted === false) {
    return {
      status: "failed",
      workspaceFolder: primaryWorkspaceName,
      scannedFiles: 0,
      endpoints: [],
      diagnostics: [
        {
          severity: "warning",
          code: "UNREADABLE_FILE",
          message:
            "Workspace discovery was skipped because the current workspace is not trusted.",
        },
      ],
      startedAt,
      completedAt: new Date().toISOString(),
      error: "Workspace is not trusted.",
    };
  }

  if (options.workspaces.length === 0) {
    return {
      status: "completed",
      scannedFiles: 0,
      endpoints: [],
      diagnostics: [],
      startedAt,
      completedAt: new Date().toISOString(),
    };
  }

  const diagnostics: DiscoveryDiagnostic[] = [];
  const candidates: CandidateFile[] = [];
  let traversedEntries = 0;
  let candidateLimitReached = false;
  let traversalLimitReached = false;

  const isCancelled = (): boolean =>
    Boolean(options.cancellationToken?.isCancellationRequested);

  // Stage 1: Bounded, symlink-safe traversal across workspace folders
  for (const target of options.workspaces) {
    if (isCancelled()) {
      return formatCancelledResult(
        startedAt,
        primaryWorkspaceName,
        0,
        [],
        diagnostics
      );
    }

    if (target.scheme && target.scheme !== "file") {
      diagnostics.push({
        severity: "warning",
        code: "UNREADABLE_FILE",
        message: `Skipped workspace "${target.name}" (scheme "${target.scheme}"): virtual or remote workspaces are unsupported for local discovery.`,
      });
      continue;
    }

    let workspaceRealRoot: string;
    try {
      const rootStat = await fs.lstat(target.rootPath);
      if (!rootStat.isDirectory && !rootStat.isSymbolicLink) {
        diagnostics.push({
          severity: "error",
          code: "UNREADABLE_FILE",
          message: `Workspace folder "${target.name}" is not a directory.`,
        });
        continue;
      }
      workspaceRealRoot = await fs.realpath(target.rootPath);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      diagnostics.push({
        severity: "error",
        code: "UNREADABLE_FILE",
        message: `Unable to access workspace folder "${target.name}": ${msg}`,
      });
      continue;
    }

    const visitedRealDirs = new Set<string>([workspaceRealRoot]);
    const dirQueue: string[] = [target.rootPath];

    while (dirQueue.length > 0) {
      if (isCancelled()) {
        return formatCancelledResult(
          startedAt,
          primaryWorkspaceName,
          0,
          [],
          diagnostics
        );
      }

      if (candidateLimitReached || traversalLimitReached) {
        break;
      }

      const currentDir = dirQueue.shift()!;
      let entries;
      try {
        entries = await fs.readdir(currentDir);
      } catch (err: unknown) {
        const relDir = toPosixPath(path.relative(target.rootPath, currentDir)) || ".";
        const msg = err instanceof Error ? err.message : String(err);
        diagnostics.push({
          severity: "warning",
          code: "UNREADABLE_FILE",
          sourceFile: relDir,
          message: `Failed to read directory "${relDir}": ${msg}`,
        });
        continue;
      }

      for (const entry of entries) {
        if (isCancelled()) {
          return formatCancelledResult(
            startedAt,
            primaryWorkspaceName,
            0,
            [],
            diagnostics
          );
        }

        traversedEntries += 1;
        if (traversedEntries > maxTraversedEntries) {
          traversalLimitReached = true;
          diagnostics.push({
            severity: "warning",
            code: "SCAN_LIMIT_REACHED",
            message: `Stopped directory traversal after reaching maximum ${maxTraversedEntries} filesystem entries.`,
          });
          break;
        }

        const fullPath = path.join(currentDir, entry.name);
        const relPosix = toPosixPath(path.relative(target.rootPath, fullPath));

        if (entry.isDirectory && DISCOVERY_EXCLUDED_DIRS.has(entry.name)) {
          continue;
        }

        if (entry.isSymbolicLink) {
          let resolvedTarget: string;
          let targetStat;
          try {
            resolvedTarget = await fs.realpath(fullPath);
            targetStat = await fs.lstat(resolvedTarget);
          } catch (err: unknown) {
            const msg = err instanceof Error ? err.message : String(err);
            diagnostics.push({
              severity: "warning",
              code: "UNREADABLE_FILE",
              sourceFile: relPosix,
              message: `Skipped unreadable symbolic link "${relPosix}": ${msg}`,
            });
            continue;
          }

          if (!isPathWithinRoot(workspaceRealRoot, resolvedTarget)) {
            diagnostics.push({
              severity: "warning",
              code: "SYMLINK_OUTSIDE_WORKSPACE",
              sourceFile: relPosix,
              message: `Skipped symbolic link "${relPosix}" because its target escapes the workspace root.`,
            });
            continue;
          }

          if (targetStat.isDirectory) {
            if (DISCOVERY_EXCLUDED_DIRS.has(entry.name)) {
              continue;
            }
            if (!visitedRealDirs.has(resolvedTarget)) {
              visitedRealDirs.add(resolvedTarget);
              dirQueue.push(fullPath);
            }
            continue;
          }

          if (!targetStat.isFile) {
            continue;
          }
        } else if (entry.isDirectory) {
          dirQueue.push(fullPath);
          continue;
        } else if (!entry.isFile) {
          continue;
        }

        // Check candidate types (OpenAPI spec or Next.js route)
        if (isCandidateOpenApiFilename(entry.name)) {
          if (candidates.length >= maxCandidateFiles) {
            candidateLimitReached = true;
            diagnostics.push({
              severity: "warning",
              code: "SCAN_LIMIT_REACHED",
              sourceFile: relPosix,
              message: `Reached maximum limit of ${maxCandidateFiles} candidate files; remaining files were not scanned.`,
            });
            break;
          }

          candidates.push({
            kind: "openapi",
            workspaceFolder: target.name,
            workspaceRealRoot,
            absolutePath: fullPath,
            relativePosix: relPosix,
            appRoot: deriveOpenApiAppRoot(relPosix),
          });
          continue;
        }

        const routeClass = classifyNextJsRoutePath(relPosix);
        if (routeClass.kind === "unsupported") {
          diagnostics.push({
            severity: "info",
            code: "UNSUPPORTED_ROUTE_PATTERN",
            sourceFile: relPosix,
            message: routeClass.reason,
          });
          continue;
        }

        if (routeClass.kind === "supported") {
          if (candidates.length >= maxCandidateFiles) {
            candidateLimitReached = true;
            diagnostics.push({
              severity: "warning",
              code: "SCAN_LIMIT_REACHED",
              sourceFile: relPosix,
              message: `Reached maximum limit of ${maxCandidateFiles} candidate files; remaining files were not scanned.`,
            });
            break;
          }

          candidates.push({
            kind: "nextjs",
            workspaceFolder: target.name,
            workspaceRealRoot,
            absolutePath: fullPath,
            relativePosix: relPosix,
            appRoot: routeClass.appRoot,
            nextjsClassification: routeClass,
          });
        }
      }
    }
  }

  // Deterministic candidate processing order
  candidates.sort((a, b) => {
    const wsCmp = a.workspaceFolder.localeCompare(b.workspaceFolder);
    if (wsCmp !== 0) return wsCmp;
    if (a.kind !== b.kind) {
      return a.kind === "openapi" ? -1 : 1;
    }
    return a.relativePosix.localeCompare(b.relativePosix);
  });

  // Stage 2: Read and analyze candidate files within byte and endpoint budgets
  const openApiOutputs: OpenApiParseOutput[] = [];
  const nextjsOutputs: NextJsRouteParseOutput[] = [];
  let scannedFiles = 0;
  let totalBytesRead = 0;
  let estimatedEndpointCount = 0;
  let budgetLimitReported = false;

  for (const candidate of candidates) {
    if (isCancelled()) {
      const partial = mergeAndDeduplicateEndpoints(
        openApiOutputs,
        nextjsOutputs,
        diagnostics
      ).map((item) => item.endpoint);
      return formatCancelledResult(
        startedAt,
        primaryWorkspaceName,
        scannedFiles,
        partial,
        diagnostics
      );
    }

    if (
      checkLimitsExceeded(
        estimatedEndpointCount,
        maxEndpoints,
        totalBytesRead,
        maxTotalScanBytes
      )
    ) {
      if (!budgetLimitReported) {
        budgetLimitReported = true;
        diagnostics.push({
          severity: "warning",
          code: "SCAN_LIMIT_REACHED",
          sourceFile: candidate.relativePosix,
          message:
            estimatedEndpointCount >= maxEndpoints
              ? `Reached maximum limit of ${maxEndpoints} discovered endpoints; remaining files were skipped.`
              : `Reached maximum total scan byte budget (${Math.round(
                  maxTotalScanBytes / (1024 * 1024)
                )} MB); remaining files were skipped.`,
        });
      }
      break;
    }

    options.onProgress?.({
      scannedFiles,
      endpointsFound: estimatedEndpointCount,
      currentFile: candidate.relativePosix,
      message: `Scanning ${candidate.relativePosix}`,
    });

    // Re-verify realpath containment right before reading file
    let statSize = 0;
    let resolvedSafeFilePath = candidate.absolutePath;
    try {
      const realFile = await fs.realpath(candidate.absolutePath);
      if (!isPathWithinRoot(candidate.workspaceRealRoot, realFile)) {
        diagnostics.push({
          severity: "warning",
          code: "SYMLINK_OUTSIDE_WORKSPACE",
          sourceFile: candidate.relativePosix,
          message: `Skipped "${candidate.relativePosix}" because resolved target escapes the workspace root.`,
        });
        continue;
      }
      resolvedSafeFilePath = realFile;
      const st = await fs.lstat(realFile);
      statSize = st.size;
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      diagnostics.push({
        severity: "error",
        code: "UNREADABLE_FILE",
        sourceFile: candidate.relativePosix,
        message: `Failed to inspect "${candidate.relativePosix}": ${msg}`,
      });
      continue;
    }

    const perFileLimit =
      candidate.kind === "openapi" ? maxOpenApiBytes : maxRouteBytes;
    if (statSize <= perFileLimit && totalBytesRead + statSize > maxTotalScanBytes) {
      budgetLimitReported = true;
      diagnostics.push({
        severity: "warning",
        code: "SCAN_LIMIT_REACHED",
        sourceFile: candidate.relativePosix,
        message: `Skipping "${candidate.relativePosix}" because reading it would exceed the ${Math.round(
          maxTotalScanBytes / (1024 * 1024)
        )} MB scan byte budget.`,
      });
      break;
    }

    scannedFiles += 1;

    if (candidate.kind === "openapi") {
      if (statSize > maxOpenApiBytes) {
        diagnostics.push({
          severity: "warning",
          code: "FILE_TOO_LARGE",
          sourceFile: candidate.relativePosix,
          message: `Skipped OpenAPI file (${(statSize / (1024 * 1024)).toFixed(
            2
          )} MB); exceeds ${(maxOpenApiBytes / (1024 * 1024)).toFixed(0)} MB limit.`,
        });
        continue;
      }

      totalBytesRead += statSize;
      const imported = await importOpenApiFromFile({
        filePath: resolvedSafeFilePath,
        sourceFile: candidate.relativePosix,
        workspaceFolder: candidate.workspaceFolder,
        appRoot: candidate.appRoot,
        fs,
      });

      if (!imported.success) {
        diagnostics.push(...imported.diagnostics);
        continue;
      }

      diagnostics.push(...imported.output.diagnostics);
      openApiOutputs.push(imported.output);
      estimatedEndpointCount += imported.output.endpoints.length;
    } else {
      if (statSize > maxRouteBytes) {
        diagnostics.push({
          severity: "warning",
          code: "FILE_TOO_LARGE",
          sourceFile: candidate.relativePosix,
          message: `Skipped route file (${Math.round(
            statSize / 1024
          )} KB); exceeds ${Math.round(maxRouteBytes / 1024)} KB limit.`,
        });
        continue;
      }

      totalBytesRead += statSize;
      const parsed = await importNextJsRouteFromFile({
        filePath: resolvedSafeFilePath,
        sourceFile: candidate.relativePosix,
        workspaceFolder: candidate.workspaceFolder,
        classification: candidate.nextjsClassification,
        fs,
      });

      if (!parsed.success) {
        diagnostics.push(...parsed.diagnostics);
        continue;
      }

      diagnostics.push(...parsed.output.diagnostics);
      nextjsOutputs.push(parsed.output);
      estimatedEndpointCount += parsed.output.endpoints.length;
    }
  }

  if (isCancelled()) {
    const partial = mergeAndDeduplicateEndpoints(
      openApiOutputs,
      nextjsOutputs,
      diagnostics
    ).map((item) => item.endpoint);
    return formatCancelledResult(
      startedAt,
      primaryWorkspaceName,
      scannedFiles,
      partial,
      diagnostics
    );
  }

  const merged = mergeAndDeduplicateEndpoints(
    openApiOutputs,
    nextjsOutputs,
    diagnostics
  );

  let finalEndpoints = merged.map((m) => m.endpoint);
  if (finalEndpoints.length > maxEndpoints) {
    finalEndpoints = finalEndpoints.slice(0, maxEndpoints);
    if (!budgetLimitReported) {
      diagnostics.push({
        severity: "warning",
        code: "SCAN_LIMIT_REACHED",
        message: `Discovered endpoints truncated to maximum ${maxEndpoints} entries.`,
      });
    }
  }

  options.onProgress?.({
    scannedFiles,
    endpointsFound: finalEndpoints.length,
    message: `Discovery completed (${finalEndpoints.length} endpoints found).`,
  });

  return {
    status: "completed",
    workspaceFolder: primaryWorkspaceName,
    scannedFiles,
    endpoints: finalEndpoints,
    diagnostics,
    startedAt,
    completedAt: new Date().toISOString(),
  };
}

/**
 * Explicit manual OpenAPI specification import entry point (user-selected file).
 * Respects workspace boundary when `workspaceRootPath` is provided.
 */
export async function importManualOpenApiSpecification(input: {
  filePath: string;
  workspaceFolder: string;
  workspaceRootPath?: string;
  fs?: DiscoveryFileSystem;
}): Promise<
  | { success: true; output: OpenApiParseOutput }
  | { success: false; diagnostics: DiscoveryDiagnostic[] }
> {
  const fs = input.fs ?? nodeDiscoveryFileSystem;
  let sourceFile = toPosixPath(path.basename(input.filePath));
  let appRoot = ".";

  if (input.workspaceRootPath) {
    try {
      const wsReal = await fs.realpath(input.workspaceRootPath);
      const fileReal = await fs.realpath(input.filePath);
      if (!isPathWithinRoot(wsReal, fileReal)) {
        return {
          success: false,
          diagnostics: [
            {
              severity: "error",
              code: "SYMLINK_OUTSIDE_WORKSPACE",
              sourceFile,
              message:
                "Selected OpenAPI file resolves outside the active workspace folder.",
            },
          ],
        };
      }
      sourceFile = toPosixPath(path.relative(wsReal, fileReal));
      appRoot = deriveOpenApiAppRoot(sourceFile);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        success: false,
        diagnostics: [
          {
            severity: "error",
            code: "UNREADABLE_FILE",
            sourceFile,
            message: `Failed to validate OpenAPI file path: ${msg}`,
          },
        ],
      };
    }
  }

  return importOpenApiFromFile({
    filePath: input.filePath,
    sourceFile,
    workspaceFolder: input.workspaceFolder,
    appRoot,
    fs,
  });
}
