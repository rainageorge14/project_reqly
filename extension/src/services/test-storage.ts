import {
  HTTP_METHODS,
} from "../types/api";
import {
  GeneratedTestCase,
  PersistedTestAssertionRecord,
  PersistedTestCaseReference,
  PersistedTestResultRecord,
  PersistedTestRunRecord,
  PersistedTestStorageState,
  PersistedTestSuiteMetadata,
  TestCaseExecutionResult,
  TestRunSummary,
} from "../types/testing";
import { computeWorkspaceScopeDigest } from "./auth-resolver";
import { HistoryStorageBackend } from "./request-history";

export const TEST_STORAGE_SCHEMA_VERSION = 1;
export const DEFAULT_MAX_TEST_REFS = 500;
export const DEFAULT_MAX_TEST_RUNS = 25;
export const DEFAULT_MAX_RESULTS_PER_RUN = 200;
export const MAX_TEST_STORAGE_FILE_BYTES = 2 * 1024 * 1024; // 2 MiB

const HTTP_METHOD_SET: ReadonlySet<string> = new Set(HTTP_METHODS);
const ALLOWED_STATUS_SET = new Set([
  "passed",
  "failed",
  "skipped",
  "cancelled",
  "error",
  "inconclusive",
]);
const ALLOWED_RUN_STATUS_SET = new Set([
  "completed",
  "cancelled",
  "failed",
  "limit-reached",
]);
const ALLOWED_CONFIDENCE_SET = new Set(["confirmed", "inferred"]);
const ALLOWED_ASSERTION_OUTCOME_SET = new Set([
  "passed",
  "failed",
  "warning",
  "unverified",
  "not-applicable",
]);

/**
 * Conservative structural endpoint template sanitizer for persisted local history.
 * Redacts common literal resource identifiers (emails, UUIDs, purely numeric segments,
 * long opaque token segments) while preserving documented `{param}` and `[param]` placeholders.
 * This reduces accidental persistence of literal PII/IDs in logs/history, though arbitrary
 * custom path literals cannot guarantee removal of all sensitive tokens.
 */
export function sanitizeEndpointTemplatePath(rawPath: string): string {
  const withoutQuery = (rawPath || "/").split("?")[0].split("#")[0].trim();
  const safeUserinfo = withoutQuery.replace(/(https?:\/\/)([^\s/@]+):([^\s/@]+)@/gi, "$1");
  const hasLeadingSlash = safeUserinfo.startsWith("/");
  const segments = safeUserinfo.split("/").filter((s) => s.length > 0);
  const redacted = segments.map((seg) => {
    if (
      (seg.startsWith("{") && seg.endsWith("}")) ||
      (seg.startsWith("[") && seg.endsWith("]"))
    ) {
      return seg;
    }
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)) {
      return "{id}";
    }
    if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(seg)) {
      return "{email}";
    }
    if (/^\d+$/.test(seg)) {
      return "{id}";
    }
    if (
      (seg.length >= 16 && /^[A-Za-z0-9_-]+$/.test(seg) && /\d/.test(seg)) ||
      (seg.length >= 20 && /^[0-9a-f]+$/i.test(seg))
    ) {
      return "{token}";
    }
    return seg;
  });
  const rebuilt = `${hasLeadingSlash ? "/" : ""}${redacted.join("/")}`;
  return (rebuilt || "/").slice(0, 512);
}

function sanitizeTemplatePath(rawPath: string): string {
  return sanitizeEndpointTemplatePath(rawPath);
}

function sanitizeOrigin(rawOrigin: string): string {
  try {
    return new URL(rawOrigin).origin.toLowerCase();
  } catch {
    return "http://localhost:3000";
  }
}

function sanitizeTestReference(
  raw: GeneratedTestCase | PersistedTestCaseReference
): PersistedTestCaseReference {
  const pathTemplate =
    "pathTemplate" in raw ? raw.pathTemplate : raw.path;
  return {
    id: String(raw.id).slice(0, 128),
    endpointId: String(raw.endpointId).slice(0, 128),
    workspaceFolder: String(raw.workspaceFolder).slice(0, 512),
    specId: raw.specId ? String(raw.specId).slice(0, 256) : undefined,
    endpointSource: raw.endpointSource,
    method: raw.method,
    pathTemplate: sanitizeTemplatePath(pathTemplate),
    category: raw.category,
    variant: raw.variant,
    confidence: raw.confidence,
    mutatingMethod: Boolean(raw.mutatingMethod),
    requiresConfiguration: Boolean(raw.requiresConfiguration),
    readyForExecution: Boolean(raw.readyForExecution),
    staleEndpoint: "staleEndpoint" in raw ? Boolean(raw.staleEndpoint) : undefined,
  };
}

function sanitizeAssertionRecord(
  a: TestCaseExecutionResult["assertions"][number] | PersistedTestAssertionRecord
): PersistedTestAssertionRecord {
  const diagCodes =
    "diagnosticCodes" in a
      ? a.diagnosticCodes.slice(0, 16)
      : a.diagnostics.map((d) => d.code).slice(0, 16);

  return {
    assertionId: String(a.assertionId).slice(0, 160),
    type: a.type,
    provenance: a.provenance,
    strict: Boolean(a.strict),
    outcome: a.outcome,
    diagnosticCodes: diagCodes,
  };
}

function sanitizeResultRecord(
  r: TestCaseExecutionResult | PersistedTestResultRecord
): PersistedTestResultRecord {
  return {
    testCaseId: String(r.testCaseId).slice(0, 128),
    endpointId: String(r.endpointId).slice(0, 128),
    method: r.method,
    pathTemplate: sanitizeTemplatePath(r.pathTemplate),
    category: r.category,
    variant: r.variant,
    confidence: r.confidence,
    status: r.status,
    durationMs: Math.max(0, Math.floor(r.durationMs)),
    httpStatus: typeof r.httpStatus === "number" ? r.httpStatus : null,
    httpLatencyMs: typeof r.httpLatencyMs === "number" ? r.httpLatencyMs : null,
    responseSizeBytes:
      typeof r.responseSizeBytes === "number" ? r.responseSizeBytes : null,
    skipCode: r.skipCode,
    transportErrorCode: r.transportErrorCode,
    assertionSummary: {
      total: Math.max(0, Math.floor(r.assertionSummary.total)),
      passed: Math.max(0, Math.floor(r.assertionSummary.passed)),
      failed: Math.max(0, Math.floor(r.assertionSummary.failed)),
      warning: Math.max(0, Math.floor(r.assertionSummary.warning)),
      unverified: Math.max(0, Math.floor(r.assertionSummary.unverified)),
      notApplicable: Math.max(0, Math.floor(r.assertionSummary.notApplicable)),
    },
    assertions: r.assertions.slice(0, 16).map(sanitizeAssertionRecord),
  };
}

function sanitizeRunRecord(
  run: TestRunSummary | PersistedTestRunRecord,
  workspaceId: string,
  maxResultsPerRun: number
): PersistedTestRunRecord {
  const diagnosticCodes =
    "diagnosticCodes" in run
      ? run.diagnosticCodes.slice(0, 64)
      : run.diagnostics.map((d) => d.code).slice(0, 64);

  return {
    runId: String(run.runId).slice(0, 128),
    scope: run.scope,
    workspaceId: String(workspaceId).slice(0, 256),
    workspaceFolder: String(run.workspaceFolder).slice(0, 512),
    targetOrigin: sanitizeOrigin(run.targetOrigin),
    status: run.status,
    startedAt: String(run.startedAt).slice(0, 64),
    completedAt: String(run.completedAt).slice(0, 64),
    durationMs: Math.max(0, Math.floor(run.durationMs)),
    allowMutatingMethods: Boolean(run.allowMutatingMethods),
    totalExecutableLimitReached: Boolean(run.totalExecutableLimitReached),
    counts: {
      total: Math.max(0, Math.floor(run.counts.total)),
      passed: Math.max(0, Math.floor(run.counts.passed)),
      failed: Math.max(0, Math.floor(run.counts.failed)),
      skipped: Math.max(0, Math.floor(run.counts.skipped)),
      cancelled: Math.max(0, Math.floor(run.counts.cancelled)),
      error: Math.max(0, Math.floor(run.counts.error)),
      inconclusive: Math.max(0, Math.floor(run.counts.inconclusive)),
    },
    diagnosticCodes,
    results: run.results.slice(0, maxResultsPerRun).map(sanitizeResultRecord),
  };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function isValidPersistedTestRef(value: unknown): value is PersistedTestCaseReference {
  if (!isPlainObject(value)) return false;
  return (
    typeof value.id === "string" &&
    value.id.length > 0 &&
    typeof value.endpointId === "string" &&
    value.endpointId.length > 0 &&
    typeof value.workspaceFolder === "string" &&
    typeof value.method === "string" &&
    HTTP_METHOD_SET.has(value.method) &&
    typeof value.pathTemplate === "string" &&
    typeof value.category === "string" &&
    typeof value.confidence === "string" &&
    ALLOWED_CONFIDENCE_SET.has(value.confidence)
  );
}

function isValidPersistedAssertion(value: unknown): value is PersistedTestAssertionRecord {
  if (!isPlainObject(value)) return false;
  return (
    typeof value.assertionId === "string" &&
    typeof value.type === "string" &&
    typeof value.provenance === "string" &&
    typeof value.strict === "boolean" &&
    typeof value.outcome === "string" &&
    ALLOWED_ASSERTION_OUTCOME_SET.has(value.outcome) &&
    Array.isArray(value.diagnosticCodes)
  );
}

function isValidPersistedResult(value: unknown): value is PersistedTestResultRecord {
  if (!isPlainObject(value)) return false;
  if (
    typeof value.testCaseId !== "string" ||
    typeof value.endpointId !== "string" ||
    typeof value.method !== "string" ||
    !HTTP_METHOD_SET.has(value.method) ||
    typeof value.pathTemplate !== "string" ||
    typeof value.status !== "string" ||
    !ALLOWED_STATUS_SET.has(value.status) ||
    typeof value.durationMs !== "number" ||
    !isPlainObject(value.assertionSummary) ||
    !Array.isArray(value.assertions)
  ) {
    return false;
  }
  return value.assertions.every(isValidPersistedAssertion);
}

function isValidPersistedRun(value: unknown): value is PersistedTestRunRecord {
  if (!isPlainObject(value)) return false;
  return (
    typeof value.runId === "string" &&
    value.runId.length > 0 &&
    typeof value.workspaceId === "string" &&
    typeof value.workspaceFolder === "string" &&
    typeof value.targetOrigin === "string" &&
    typeof value.status === "string" &&
    ALLOWED_RUN_STATUS_SET.has(value.status) &&
    typeof value.startedAt === "string" &&
    typeof value.completedAt === "string" &&
    isPlainObject(value.counts) &&
    Array.isArray(value.diagnosticCodes) &&
    Array.isArray(value.results) &&
    value.results.every(isValidPersistedResult)
  );
}

/**
 * Bounded, workspace-isolated persistence for sanitized test references and
 * test run summaries. Never persists raw request/response bodies, credentials,
 * cookies, arbitrary error messages, or sensitive query/header values.
 */
export class TestStorageService {
  private readonly writeQueues = new Map<string, Promise<unknown>>();
  private readonly maxTestRefs: number;
  private readonly maxRuns: number;
  private readonly maxResultsPerRun: number;
  private readonly maxFileBytes: number;

  constructor(
    private readonly storage: HistoryStorageBackend,
    options?: {
      maxTestRefs?: number;
      maxRuns?: number;
      maxResultsPerRun?: number;
      maxFileBytes?: number;
    }
  ) {
    this.maxTestRefs =
      options?.maxTestRefs && options.maxTestRefs > 0
        ? Math.floor(options.maxTestRefs)
        : DEFAULT_MAX_TEST_REFS;
    this.maxRuns =
      options?.maxRuns && options.maxRuns > 0
        ? Math.floor(options.maxRuns)
        : DEFAULT_MAX_TEST_RUNS;
    this.maxResultsPerRun =
      options?.maxResultsPerRun && options.maxResultsPerRun > 0
        ? Math.floor(options.maxResultsPerRun)
        : DEFAULT_MAX_RESULTS_PER_RUN;
    this.maxFileBytes =
      options?.maxFileBytes && options.maxFileBytes > 0
        ? Math.floor(options.maxFileBytes)
        : MAX_TEST_STORAGE_FILE_BYTES;
  }

  private getFilename(workspaceId: string): string {
    const digest = computeWorkspaceScopeDigest(workspaceId);
    return `test-storage-${digest}.json`;
  }

  private enqueue<T>(workspaceId: string, op: () => Promise<T>): Promise<T> {
    const key = this.getFilename(workspaceId);
    const prev = this.writeQueues.get(key) ?? Promise.resolve();
    const next = prev.then(op, op);
    const tracked = next.then(
      () => undefined,
      () => undefined
    );
    this.writeQueues.set(key, tracked);
    return next;
  }

  private createEmptyState(workspaceId: string): PersistedTestStorageState {
    return {
      schemaVersion: TEST_STORAGE_SCHEMA_VERSION,
      workspaceId,
      suiteMetadata: [],
      testReferences: [],
      runs: [],
    };
  }

  private async readNormalizedState(
    workspaceId: string,
    validEndpointIds?: ReadonlySet<string>
  ): Promise<PersistedTestStorageState> {
    const fileName = this.getFilename(workspaceId);
    let raw: unknown;
    try {
      raw = await this.storage.readJsonFile<unknown>(fileName);
    } catch {
      return this.createEmptyState(workspaceId);
    }

    if (!isPlainObject(raw) || raw.schemaVersion !== TEST_STORAGE_SCHEMA_VERSION) {
      return this.createEmptyState(workspaceId);
    }

    if (typeof raw.workspaceId === "string" && raw.workspaceId !== workspaceId) {
      return this.createEmptyState(workspaceId);
    }

    const suiteMetadata: PersistedTestSuiteMetadata[] = Array.isArray(raw.suiteMetadata)
      ? raw.suiteMetadata
          .filter(
            (s): s is PersistedTestSuiteMetadata =>
              isPlainObject(s) &&
              typeof s.workspaceFolder === "string" &&
              typeof s.totalGenerated === "number" &&
              typeof s.generatedAt === "string"
          )
          .slice(0, 64)
          .map((s) => ({
            workspaceFolder: s.workspaceFolder.slice(0, 512),
            specId: typeof s.specId === "string" ? s.specId.slice(0, 256) : undefined,
            totalGenerated: Math.max(0, Math.floor(s.totalGenerated)),
            generatedAt: s.generatedAt.slice(0, 64),
          }))
      : [];

    const testReferences: PersistedTestCaseReference[] = Array.isArray(
      raw.testReferences
    )
      ? raw.testReferences
          .filter(isValidPersistedTestRef)
          .slice(0, this.maxTestRefs)
          .map((ref) => {
            const sanitized = sanitizeTestReference(ref);
            if (validEndpointIds) {
              sanitized.staleEndpoint = !validEndpointIds.has(sanitized.endpointId);
            }
            return sanitized;
          })
      : [];

    const runs: PersistedTestRunRecord[] = Array.isArray(raw.runs)
      ? raw.runs
          .filter(isValidPersistedRun)
          .slice(0, this.maxRuns)
          .map((run) => sanitizeRunRecord(run, workspaceId, this.maxResultsPerRun))
      : [];

    return {
      schemaVersion: TEST_STORAGE_SCHEMA_VERSION,
      workspaceId,
      suiteMetadata,
      testReferences,
      runs,
    };
  }

  private async writeBoundedState(
    workspaceId: string,
    state: PersistedTestStorageState
  ): Promise<{ saved: boolean; state: PersistedTestStorageState }> {
    const trimmed: PersistedTestStorageState = {
      schemaVersion: TEST_STORAGE_SCHEMA_VERSION,
      workspaceId,
      suiteMetadata: state.suiteMetadata.slice(0, 64),
      testReferences: state.testReferences.slice(0, this.maxTestRefs),
      runs: state.runs.slice(0, this.maxRuns),
    };

    // Enforce hard storage size limit by evicting oldest runs first, then oldest refs
    while (
      Buffer.byteLength(JSON.stringify(trimmed), "utf8") > this.maxFileBytes &&
      trimmed.runs.length > 0
    ) {
      trimmed.runs.pop();
    }
    while (
      Buffer.byteLength(JSON.stringify(trimmed), "utf8") > this.maxFileBytes &&
      trimmed.testReferences.length > 0
    ) {
      trimmed.testReferences.pop();
    }

    if (Buffer.byteLength(JSON.stringify(trimmed), "utf8") > this.maxFileBytes) {
      return { saved: false, state: trimmed };
    }

    try {
      await this.storage.writeJsonFile(this.getFilename(workspaceId), trimmed);
      return { saved: true, state: trimmed };
    } catch {
      return { saved: false, state: trimmed };
    }
  }

  public async loadState(
    workspaceId: string,
    validEndpointIds?: ReadonlySet<string>
  ): Promise<PersistedTestStorageState> {
    return this.enqueue(workspaceId, () =>
      this.readNormalizedState(workspaceId, validEndpointIds)
    );
  }

  public async saveGeneratedReferences(
    workspaceId: string,
    tests: GeneratedTestCase[],
    suiteMetadata?: PersistedTestSuiteMetadata[]
  ): Promise<{ saved: boolean; state: PersistedTestStorageState }> {
    return this.enqueue(workspaceId, async () => {
      const existing = await this.readNormalizedState(workspaceId);
      const next: PersistedTestStorageState = {
        ...existing,
        suiteMetadata: suiteMetadata
          ? suiteMetadata.slice(0, 64)
          : existing.suiteMetadata,
        testReferences: tests
          .slice(0, this.maxTestRefs)
          .map(sanitizeTestReference),
      };
      return this.writeBoundedState(workspaceId, next);
    });
  }

  public async saveTestRun(
    workspaceId: string,
    run: TestRunSummary
  ): Promise<{ saved: boolean; state: PersistedTestStorageState }> {
    return this.enqueue(workspaceId, async () => {
      const existing = await this.readNormalizedState(workspaceId);
      const sanitizedRun = sanitizeRunRecord(
        run,
        workspaceId,
        this.maxResultsPerRun
      );
      const next: PersistedTestStorageState = {
        ...existing,
        runs: [sanitizedRun, ...existing.runs].slice(0, this.maxRuns),
      };
      return this.writeBoundedState(workspaceId, next);
    });
  }

  public async clear(workspaceId: string): Promise<void> {
    await this.enqueue(workspaceId, async () => {
      const empty = this.createEmptyState(workspaceId);
      await this.storage.writeJsonFile(this.getFilename(workspaceId), empty);
    });
  }
}
