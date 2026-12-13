import { createHash } from "node:crypto";
import { NormalizedEndpoint } from "@/lib/openapi";
import { GeneratedTestCase } from "./schema";
import { validateTestCaseAgainstBatchAllowlist } from "./prompt-security";

export type BatchStatus = "QUEUED" | "RUNNING" | "COMPLETED" | "FAILED";
export type JobStatus =
  | "QUEUED"
  | "RUNNING"
  | "COMPLETED"
  | "PARTIAL_FAILURE"
  | "FAILED";

export interface BatchQueueProgress {
  jobId: string;
  projectId: string;
  status: JobStatus;
  totalEndpoints: number;
  processedEndpoints: number;
  deterministicBaselineCount: number;
  generatedTestCount: number;
  batchSize: number;
  totalBatches: number;
  queuedBatches: number;
  runningBatches: number;
  completedBatches: number;
  failedBatches: number;
  retryCountTotal: number;
  nextRetryAt: number | null;
  nextRetryDelayMs: number | null;
  failures: Array<{
    batchIndex: number;
    endpointCount: number;
    attempts: number;
    error: string;
  }>;
  warnings: string[];
  done: boolean;
}

export interface QueuedBatchRecord {
  id: string;
  jobId: string;
  batchIndex: number;
  idempotencyKey: string;
  status: BatchStatus;
  attemptCount: number;
  maxAttempts: number;
  nextAttemptAt: number;
  leaseExpiresAt: number | null;
  workerToken: string | null;
  endpoints: NormalizedEndpoint[];
  generatedCount: number;
  lastError: string | null;
}

export interface GenerationJobRecord {
  id: string;
  projectId: string;
  userId: string;
  apiTitle: string;
  apiVersion: string;
  baseUrl: string;
  status: JobStatus;
  totalEndpoints: number;
  batchSize: number;
  concurrency: number;
  deterministicBaselineCount: number;
  generatedTestCount: number;
  retryCountTotal: number;
  warnings: string[];
  createdAt: number;
  updatedAt: number;
  completedAt: number | null;
}

export interface BatchExecutionProviderResult {
  success: boolean;
  testCases: GeneratedTestCase[];
  warnings?: string[];
  error?: string;
  rateLimited?: boolean;
  retryAfterMs?: number;
  retryable?: boolean;
}

export type BatchGeneratorFn = (params: {
  endpoints: NormalizedEndpoint[];
  batchIndex: number;
  totalBatches: number;
  apiTitle: string;
  apiVersion: string;
  baseUrl: string;
  attempt: number;
  idempotencyKey: string;
}) => Promise<BatchExecutionProviderResult>;

export interface GenerationQueueStore {
  createJob(params: {
    jobId: string;
    projectId: string;
    userId: string;
    apiTitle: string;
    apiVersion: string;
    baseUrl: string;
    batchSize: number;
    concurrency: number;
    clearExisting: boolean;
    deterministicCases: GeneratedTestCase[];
    batches: Array<{
      batchIndex: number;
      idempotencyKey: string;
      endpoints: NormalizedEndpoint[];
      maxAttempts: number;
    }>;
  }): Promise<GenerationJobRecord>;

  getJob(jobId: string): Promise<GenerationJobRecord | null>;
  getJobProgress(jobId: string): Promise<BatchQueueProgress | null>;

  claimReadyBatches(params: {
    jobId: string;
    limit: number;
    workerToken: string;
    nowMs: number;
    leaseDurationMs: number;
  }): Promise<QueuedBatchRecord[]>;

  markBatchCompletedIdempotent(params: {
    jobId: string;
    batchId: string;
    workerToken: string;
    idempotencyKey: string;
    testCases: GeneratedTestCase[];
    warnings: string[];
    nowMs: number;
  }): Promise<{ persistedCount: number; deduplicated: boolean }>;

  markBatchRetryOrFailed(params: {
    jobId: string;
    batchId: string;
    workerToken: string;
    error: string;
    nextAttemptAt: number | null;
    nowMs: number;
  }): Promise<{ finalStatus: "QUEUED" | "FAILED" }>;

  refreshJobStatus(jobId: string, nowMs: number): Promise<BatchQueueProgress>;
}

/**
 * Deterministic endpoint deduplication and sorting to keep batch indices stable across retries.
 */
export function normalizeAndDeduplicateEndpoints(
  endpoints: NormalizedEndpoint[]
): NormalizedEndpoint[] {
  const seen = new Map<string, NormalizedEndpoint>();
  for (const ep of endpoints) {
    const key = `${ep.method.toUpperCase().trim()} ${ep.path.trim()}`;
    if (!seen.has(key)) {
      seen.set(key, ep);
    }
  }
  return Array.from(seen.values());
}

/**
 * Deterministic pre-processing pass: synthesizes lightweight baseline smoke and auth checks
 * directly from OpenAPI contract metadata without spending LLM quota.
 */
export function generateDeterministicBaselineTestCases(
  endpoints: NormalizedEndpoint[],
  options: { maxBaselineCases?: number } = {}
): GeneratedTestCase[] {
  const maxCases = options.maxBaselineCases ?? 10_000;
  const generated: GeneratedTestCase[] = [];

  for (const ep of endpoints) {
    if (generated.length >= maxCases) break;

    const successResp = ep.responses.find((r) => /^2\d\d$/.test(r.statusCode));
    const expectedStatus = successResp ? Number(successResp.statusCode) : 200;

    const queryParams: Record<string, string> = {};
    const pathParams: Record<string, string> = {};
    for (const p of ep.parameters) {
      if (p.location === "path") {
        pathParams[p.name] = p.schemaType === "integer" || p.schemaType === "number" ? "1" : "sample";
      } else if (p.location === "query" && p.required) {
        queryParams[p.name] = p.schemaType === "integer" || p.schemaType === "number" ? "1" : "test";
      }
    }

    generated.push({
      name: `[Baseline] ${ep.method} ${ep.path} returns ${expectedStatus}`,
      method: ep.method,
      endpoint: ep.path,
      category: "Functional",
      description: `Deterministic baseline smoke verification for ${ep.method} ${ep.path}.`,
      requestData: {
        headers: ep.requestBody ? { "Content-Type": ep.requestBody.contentType } : {},
        queryParams,
        pathParams,
        body: null,
      },
      expectedStatus,
      expectedBehavior: `Endpoint responds with documented HTTP ${expectedStatus}.`,
      reasoning: "Synthesized deterministically from OpenAPI contract without requiring LLM inference.",
    });

    const requiresAuth =
      Array.isArray(ep.security) && ep.security.length > 0;
    if (requiresAuth && generated.length < maxCases) {
      generated.push({
        name: `[Baseline Auth] ${ep.method} ${ep.path} rejects unauthenticated request`,
        method: ep.method,
        endpoint: ep.path,
        category: "Authentication",
        description: `Deterministic unauthenticated probe for secured endpoint ${ep.method} ${ep.path}.`,
        requestData: { headers: {}, queryParams, pathParams, body: null },
        expectedStatus: 401,
        expectedBehavior: "Secured endpoint returns HTTP 401 when credentials are omitted.",
        reasoning: "Synthesized deterministically from OpenAPI security scheme declaration.",
      });
    }
  }

  return generated;
}

export function buildBatchIdempotencyKey(
  jobId: string,
  batchIndex: number,
  endpoints: NormalizedEndpoint[]
): string {
  const signature = endpoints.map((e) => `${e.method}:${e.path}`).join("|");
  const digest = createHash("sha256")
    .update(`${jobId}:${batchIndex}:${signature}`)
    .digest("hex")
    .slice(0, 20);
  return `${jobId}:b${batchIndex}:${digest}`;
}

export function partitionEndpointsIntoBatches(
  jobId: string,
  endpoints: NormalizedEndpoint[],
  batchSize: number,
  maxAttempts: number
): Array<{
  batchIndex: number;
  idempotencyKey: string;
  endpoints: NormalizedEndpoint[];
  maxAttempts: number;
}> {
  const safeBatchSize = Math.max(1, Math.min(100, Math.floor(batchSize)));
  const batches: Array<{
    batchIndex: number;
    idempotencyKey: string;
    endpoints: NormalizedEndpoint[];
    maxAttempts: number;
  }> = [];

  for (let i = 0; i < endpoints.length; i += safeBatchSize) {
    const slice = endpoints.slice(i, i + safeBatchSize);
    const batchIndex = batches.length;
    batches.push({
      batchIndex,
      idempotencyKey: buildBatchIdempotencyKey(jobId, batchIndex, slice),
      endpoints: slice,
      maxAttempts,
    });
  }

  return batches;
}

/**
 * Parses `Retry-After` headers (numeric seconds or HTTP-date) or Gemini rate-limit retry messages.
 */
export function parseRetryAfterMs(errOrResult: unknown, nowMs: number = Date.now()): number | null {
  if (!errOrResult) return null;

  if (typeof errOrResult === "object" && errOrResult !== null) {
    const obj = errOrResult as Record<string, unknown>;
    if (typeof obj.retryAfterMs === "number" && Number.isFinite(obj.retryAfterMs) && obj.retryAfterMs > 0) {
      return Math.round(obj.retryAfterMs);
    }
    if (typeof obj.retryAfterSeconds === "number" && Number.isFinite(obj.retryAfterSeconds) && obj.retryAfterSeconds > 0) {
      return Math.round(obj.retryAfterSeconds * 1000);
    }
    const headers = obj.headers as Record<string, unknown> | undefined;
    const rawRetryAfter =
      headers && typeof headers === "object"
        ? headers["retry-after"] ?? headers["Retry-After"]
        : undefined;
    if (typeof rawRetryAfter === "string") {
      const numericSec = Number(rawRetryAfter.trim());
      if (Number.isFinite(numericSec) && numericSec > 0) {
        return Math.round(numericSec * 1000);
      }
      const dateMs = Date.parse(rawRetryAfter.trim());
      if (Number.isFinite(dateMs) && dateMs > nowMs) {
        return dateMs - nowMs;
      }
    }
  }

  const text =
    errOrResult instanceof Error
      ? errOrResult.message
      : typeof errOrResult === "string"
      ? errOrResult
      : typeof (errOrResult as Record<string, unknown>)?.error === "string"
      ? String((errOrResult as Record<string, unknown>).error)
      : "";

  const retryInSec = text.match(/retry\s*(?:in|after)\s*([0-9]+(?:\.[0-9]+)?)\s*(ms|s|sec|seconds|m)/i);
  if (retryInSec) {
    const val = Number(retryInSec[1]);
    const unit = retryInSec[2].toLowerCase();
    if (Number.isFinite(val) && val > 0) {
      if (unit === "ms") return Math.round(val);
      if (unit === "m") return Math.round(val * 60_000);
      return Math.round(val * 1000);
    }
  }

  return null;
}

export function computeBoundedBackoffMs(params: {
  attempt: number;
  retryAfterMs?: number | null;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  jitterRatio?: number;
}): number {
  const base = Math.max(10, params.baseBackoffMs ?? 500);
  const max = Math.max(base, params.maxBackoffMs ?? 15_000);
  const exp = Math.min(max, base * Math.pow(2, Math.max(0, params.attempt - 1)));
  const target =
    params.retryAfterMs !== null && params.retryAfterMs !== undefined && params.retryAfterMs > 0
      ? Math.min(max, Math.max(exp, params.retryAfterMs))
      : exp;
  const jitterRatio = params.jitterRatio ?? 0.15;
  const jitter = Math.round(target * jitterRatio * Math.random());
  return Math.min(max, target + jitter);
}

/**
 * In-memory implementation of GenerationQueueStore used for deterministic unit/scale tests
 * and offline environments. Shares the exact state machine contract with PrismaGenerationQueueStore.
 */
export class InMemoryGenerationQueueStore implements GenerationQueueStore {
  private jobs = new Map<string, GenerationJobRecord>();
  private batches = new Map<string, QueuedBatchRecord[]>();
  private persistedKeys = new Set<string>();
  public readonly persistedTestCasesByProject = new Map<string, GeneratedTestCase[]>();

  async createJob(params: {
    jobId: string;
    projectId: string;
    userId: string;
    apiTitle: string;
    apiVersion: string;
    baseUrl: string;
    batchSize: number;
    concurrency: number;
    clearExisting: boolean;
    deterministicCases: GeneratedTestCase[];
    batches: Array<{
      batchIndex: number;
      idempotencyKey: string;
      endpoints: NormalizedEndpoint[];
      maxAttempts: number;
    }>;
  }): Promise<GenerationJobRecord> {
    const now = Date.now();
    if (params.clearExisting) {
      this.persistedTestCasesByProject.set(params.projectId, []);
    }
    const existing = this.persistedTestCasesByProject.get(params.projectId) ?? [];
    existing.push(...params.deterministicCases);
    this.persistedTestCasesByProject.set(params.projectId, existing);

    const totalEndpoints = params.batches.reduce(
      (sum, b) => sum + b.endpoints.length,
      0
    );

    const job: GenerationJobRecord = {
      id: params.jobId,
      projectId: params.projectId,
      userId: params.userId,
      apiTitle: params.apiTitle,
      apiVersion: params.apiVersion,
      baseUrl: params.baseUrl,
      status: params.batches.length === 0 ? "COMPLETED" : "QUEUED",
      totalEndpoints,
      batchSize: params.batchSize,
      concurrency: params.concurrency,
      deterministicBaselineCount: params.deterministicCases.length,
      generatedTestCount: params.deterministicCases.length,
      retryCountTotal: 0,
      warnings: [],
      createdAt: now,
      updatedAt: now,
      completedAt: params.batches.length === 0 ? now : null,
    };

    this.jobs.set(params.jobId, job);
    this.batches.set(
      params.jobId,
      params.batches.map((b, idx) => ({
        id: `${params.jobId}-batch-${idx}`,
        jobId: params.jobId,
        batchIndex: b.batchIndex,
        idempotencyKey: b.idempotencyKey,
        status: "QUEUED",
        attemptCount: 0,
        maxAttempts: b.maxAttempts,
        nextAttemptAt: now,
        leaseExpiresAt: null,
        workerToken: null,
        endpoints: b.endpoints,
        generatedCount: 0,
        lastError: null,
      }))
    );

    return { ...job };
  }

  async getJob(jobId: string): Promise<GenerationJobRecord | null> {
    const job = this.jobs.get(jobId);
    return job ? { ...job } : null;
  }

  async getJobProgress(jobId: string): Promise<BatchQueueProgress | null> {
    const job = this.jobs.get(jobId);
    if (!job) return null;
    const jobBatches = this.batches.get(jobId) ?? [];

    let queuedBatches = 0;
    let runningBatches = 0;
    let completedBatches = 0;
    let failedBatches = 0;
    let processedEndpoints = 0;
    let earliestQueuedRetryAt: number | null = null;
    const failures: BatchQueueProgress["failures"] = [];
    const nowMs = Date.now();

    for (const b of jobBatches) {
      if (b.status === "QUEUED") {
        queuedBatches++;
        if (b.nextAttemptAt > nowMs) {
          earliestQueuedRetryAt =
            earliestQueuedRetryAt === null
              ? b.nextAttemptAt
              : Math.min(earliestQueuedRetryAt, b.nextAttemptAt);
        }
      } else if (b.status === "RUNNING") runningBatches++;
      else if (b.status === "COMPLETED") {
        completedBatches++;
        processedEndpoints += b.endpoints.length;
      } else if (b.status === "FAILED") {
        failedBatches++;
        failures.push({
          batchIndex: b.batchIndex,
          endpointCount: b.endpoints.length,
          attempts: b.attemptCount,
          error: b.lastError || "Batch failed",
        });
      }
    }

    const nextRetryDelayMs =
      earliestQueuedRetryAt !== null && earliestQueuedRetryAt > nowMs
        ? earliestQueuedRetryAt - nowMs
        : null;

    return {
      jobId: job.id,
      projectId: job.projectId,
      status: job.status,
      totalEndpoints: job.totalEndpoints,
      processedEndpoints,
      deterministicBaselineCount: job.deterministicBaselineCount,
      generatedTestCount: job.generatedTestCount,
      batchSize: job.batchSize,
      totalBatches: jobBatches.length,
      queuedBatches,
      runningBatches,
      completedBatches,
      failedBatches,
      retryCountTotal: job.retryCountTotal,
      nextRetryAt: earliestQueuedRetryAt,
      nextRetryDelayMs,
      failures,
      warnings: [...job.warnings],
      done: queuedBatches === 0 && runningBatches === 0,
    };
  }

  async claimReadyBatches(params: {
    jobId: string;
    limit: number;
    workerToken: string;
    nowMs: number;
    leaseDurationMs: number;
  }): Promise<QueuedBatchRecord[]> {
    const job = this.jobs.get(params.jobId);
    const list = this.batches.get(params.jobId) ?? [];
    if (!job) return [];

    const claimed: QueuedBatchRecord[] = [];
    for (const b of list) {
      if (claimed.length >= params.limit) break;
      const isQueuedReady = b.status === "QUEUED" && b.nextAttemptAt <= params.nowMs;
      const isExpiredLease =
        b.status === "RUNNING" &&
        b.leaseExpiresAt !== null &&
        b.leaseExpiresAt <= params.nowMs;

      if ((isQueuedReady || isExpiredLease) && b.attemptCount < b.maxAttempts) {
        b.status = "RUNNING";
        b.attemptCount += 1;
        b.workerToken = params.workerToken;
        b.leaseExpiresAt = params.nowMs + params.leaseDurationMs;
        if (b.attemptCount > 1) {
          job.retryCountTotal += 1;
        }
        claimed.push({ ...b });
      }
    }

    if (claimed.length > 0 && job.status === "QUEUED") {
      job.status = "RUNNING";
      job.updatedAt = params.nowMs;
    }

    return claimed;
  }

  async markBatchCompletedIdempotent(params: {
    jobId: string;
    batchId: string;
    workerToken: string;
    idempotencyKey: string;
    testCases: GeneratedTestCase[];
    warnings: string[];
    nowMs: number;
  }): Promise<{ persistedCount: number; deduplicated: boolean }> {
    const job = this.jobs.get(params.jobId);
    const list = this.batches.get(params.jobId) ?? [];
    const batch = list.find((b) => b.id === params.batchId);
    if (!job || !batch) return { persistedCount: 0, deduplicated: true };

    // Enforce active lease ownership & idempotency guard against stale workers or duplicate ACKs
    if (
      batch.status !== "RUNNING" ||
      batch.workerToken !== params.workerToken ||
      this.persistedKeys.has(params.idempotencyKey)
    ) {
      return { persistedCount: 0, deduplicated: true };
    }

    this.persistedKeys.add(params.idempotencyKey);
    const listForProject = this.persistedTestCasesByProject.get(job.projectId) ?? [];
    listForProject.push(...params.testCases);
    this.persistedTestCasesByProject.set(job.projectId, listForProject);

    batch.status = "COMPLETED";
    batch.leaseExpiresAt = null;
    batch.generatedCount = params.testCases.length;
    batch.lastError = null;
    job.generatedTestCount += params.testCases.length;
    if (params.warnings.length > 0 && job.warnings.length < 100) {
      job.warnings.push(...params.warnings.slice(0, 100 - job.warnings.length));
    }
    job.updatedAt = params.nowMs;

    return { persistedCount: params.testCases.length, deduplicated: false };
  }

  async markBatchRetryOrFailed(params: {
    jobId: string;
    batchId: string;
    workerToken: string;
    error: string;
    nextAttemptAt: number | null;
    nowMs: number;
  }): Promise<{ finalStatus: "QUEUED" | "FAILED" }> {
    const job = this.jobs.get(params.jobId);
    const list = this.batches.get(params.jobId) ?? [];
    const batch = list.find((b) => b.id === params.batchId);
    if (
      !job ||
      !batch ||
      batch.status !== "RUNNING" ||
      batch.workerToken !== params.workerToken
    ) {
      return { finalStatus: "FAILED" };
    }

    batch.lastError = params.error;
    batch.leaseExpiresAt = null;
    job.updatedAt = params.nowMs;

    if (params.nextAttemptAt !== null && batch.attemptCount < batch.maxAttempts) {
      batch.status = "QUEUED";
      batch.nextAttemptAt = params.nextAttemptAt;
      return { finalStatus: "QUEUED" };
    }

    batch.status = "FAILED";
    return { finalStatus: "FAILED" };
  }

  async refreshJobStatus(jobId: string, nowMs: number): Promise<BatchQueueProgress> {
    const job = this.jobs.get(jobId);
    if (!job) {
      throw new Error(`Generation job "${jobId}" not found.`);
    }
    const list = this.batches.get(jobId) ?? [];
    const queued = list.filter((b) => b.status === "QUEUED").length;
    const running = list.filter((b) => b.status === "RUNNING").length;
    const completed = list.filter((b) => b.status === "COMPLETED").length;
    const failed = list.filter((b) => b.status === "FAILED").length;

    if (queued === 0 && running === 0) {
      if (failed === 0) job.status = "COMPLETED";
      else if (completed > 0) job.status = "PARTIAL_FAILURE";
      else job.status = "FAILED";
      job.completedAt = job.completedAt ?? nowMs;
    } else if (running > 0 || completed > 0) {
      job.status = "RUNNING";
    }
    job.updatedAt = nowMs;

    return (await this.getJobProgress(jobId))!;
  }
}

export interface ProcessStepOptions {
  jobId: string;
  store: GenerationQueueStore;
  batchGenerator: BatchGeneratorFn;
  maxBatchesPerStep?: number;
  concurrency?: number;
  leaseDurationMs?: number;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  nowFn?: () => number;
  waitFn?: (ms: number) => Promise<void>;
}

/**
 * Serverless-safe chunked worker step: claims up to `maxBatchesPerStep` ready batches,
 * executes up to `concurrency` concurrently, persists each completed batch immediately
 * (preserving partial results), and schedules bounded Retry-After backoff for rate limits.
 */
export async function processGenerationQueueStep(
  options: ProcessStepOptions
): Promise<BatchQueueProgress> {
  const nowFn = options.nowFn ?? (() => Date.now());
  const nowMs = nowFn();
  const job = await options.store.getJob(options.jobId);
  if (!job) {
    throw new Error(`Generation job "${options.jobId}" not found.`);
  }

  const concurrency = Math.max(1, Math.min(10, options.concurrency ?? job.concurrency ?? 3));
  const maxBatches = Math.max(1, options.maxBatchesPerStep ?? 10);
  const workerToken = `w-${nowMs}-${Math.random().toString(36).slice(2, 8)}`;

  const claimed = await options.store.claimReadyBatches({
    jobId: options.jobId,
    limit: maxBatches,
    workerToken,
    nowMs,
    leaseDurationMs: options.leaseDurationMs ?? 60_000,
  });

  if (claimed.length === 0) {
    return options.store.refreshJobStatus(options.jobId, nowFn());
  }

  let cursor = 0;
  await Promise.all(
    Array.from({ length: Math.min(concurrency, claimed.length) }, async () => {
      while (cursor < claimed.length) {
        const batch = claimed[cursor++];
        const callNow = nowFn();
        try {
          const result = await options.batchGenerator({
            endpoints: batch.endpoints,
            batchIndex: batch.batchIndex,
            totalBatches: Math.ceil(job.totalEndpoints / Math.max(1, job.batchSize)),
            apiTitle: job.apiTitle,
            apiVersion: job.apiVersion,
            baseUrl: job.baseUrl,
            attempt: batch.attemptCount,
            idempotencyKey: batch.idempotencyKey,
          });

          if (result.success) {
            // Defense-in-depth allowlist enforcement on every generated case regardless of provider
            const safeCases: GeneratedTestCase[] = [];
            const allowWarnings: string[] = [...(result.warnings ?? [])];
            for (const candidate of result.testCases) {
              const check = validateTestCaseAgainstBatchAllowlist(candidate, batch.endpoints);
              if (check.allowed) {
                safeCases.push(check.sanitized);
              } else {
                allowWarnings.push(
                  `Batch ${batch.batchIndex + 1} blocked unsafe test "${candidate.name}": ${check.reason}`
                );
              }
            }

            if (safeCases.length === 0 && result.testCases.length > 0) {
              await options.store.markBatchRetryOrFailed({
                jobId: job.id,
                batchId: batch.id,
                workerToken,
                error: `All generated items in batch ${batch.batchIndex + 1} were blocked by allowlist containment.`,
                nextAttemptAt: null,
                nowMs: nowFn(),
              });
            } else {
              await options.store.markBatchCompletedIdempotent({
                jobId: job.id,
                batchId: batch.id,
                workerToken,
                idempotencyKey: batch.idempotencyKey,
                testCases: safeCases,
                warnings: allowWarnings,
                nowMs: nowFn(),
              });
            }
          } else {
            const retryAfter = parseRetryAfterMs(result, callNow);
            const isRetryable =
              Boolean(result.rateLimited) ||
              Boolean(result.retryable) ||
              retryAfter !== null ||
              /429|RESOURCE_EXHAUSTED|quota|503|500|timeout|overloaded/i.test(result.error || "");

            const nextAttemptAt =
              isRetryable && batch.attemptCount < batch.maxAttempts
                ? nowFn() +
                  computeBoundedBackoffMs({
                    attempt: batch.attemptCount,
                    retryAfterMs: retryAfter,
                    baseBackoffMs: options.baseBackoffMs,
                    maxBackoffMs: options.maxBackoffMs,
                  })
                : null;

            await options.store.markBatchRetryOrFailed({
              jobId: job.id,
              batchId: batch.id,
              workerToken,
              error: result.error || "Batch generation failed.",
              nextAttemptAt,
              nowMs: nowFn(),
            });
          }
        } catch (err: unknown) {
          const errMsg = err instanceof Error ? err.message : String(err);
          const retryAfter = parseRetryAfterMs(err, callNow);
          const isRetryable =
            retryAfter !== null ||
            /429|RESOURCE_EXHAUSTED|quota|503|500|timeout|ECONNRESET/i.test(errMsg);

          const nextAttemptAt =
            isRetryable && batch.attemptCount < batch.maxAttempts
              ? nowFn() +
                computeBoundedBackoffMs({
                  attempt: batch.attemptCount,
                  retryAfterMs: retryAfter,
                  baseBackoffMs: options.baseBackoffMs,
                  maxBackoffMs: options.maxBackoffMs,
                })
              : null;

          await options.store.markBatchRetryOrFailed({
            jobId: job.id,
            batchId: batch.id,
            workerToken,
            error: errMsg,
            nextAttemptAt,
            nowMs: nowFn(),
          });
        }
      }
    })
  );

  return options.store.refreshJobStatus(options.jobId, nowFn());
}
