import { randomUUID } from "node:crypto";
import { HttpMethod, Prisma } from "@prisma/client";
import { db } from "@/lib/db";
import { NormalizedEndpoint } from "@/lib/openapi";
import {
  BatchQueueProgress,
  BatchStatus,
  generateBatch,
  generateDeterministicBaselineTestCases,
  GeneratedTestCase,
  GenerationJobRecord,
  GenerationQueueStore,
  JobStatus,
  normalizeAndDeduplicateEndpoints,
  partitionEndpointsIntoBatches,
  processGenerationQueueStep,
  QueuedBatchRecord,
} from "@/lib/ai";
import {
  encryptSensitiveHeadersForStorage,
  encryptSensitiveJsonForStorage,
  encryptSensitiveQueryParamsForStorage,
} from "@/lib/api-testing/credential-crypto";
import { getProjectById } from "@/lib/services/project";
import { logAudit } from "@/lib/services/audit";

function toEncryptedTestCaseCreateInput(
  projectId: string,
  tc: GeneratedTestCase,
  source: "MANUAL" | "AI_GENERATED",
  options?: { batchIdempotencyKey?: string; batchItemIndex?: number }
): Prisma.TestCaseCreateManyInput {
  return {
    projectId,
    name: tc.name,
    method: tc.method as HttpMethod,
    endpoint: tc.endpoint,
    category: tc.category,
    expectedStatus: tc.expectedStatus,
    source,
    ...(options?.batchIdempotencyKey !== undefined && options.batchItemIndex !== undefined
      ? { batchItemKey: `${options.batchIdempotencyKey}:${options.batchItemIndex}` }
      : {}),
    headers: encryptSensitiveHeadersForStorage(
      tc.requestData?.headers || {},
      projectId
    ) as unknown as Prisma.InputJsonValue,
    body: {
      description: tc.description,
      expectedBehavior: tc.expectedBehavior,
      reasoning: tc.reasoning,
      requestBody: encryptSensitiveJsonForStorage(
        tc.requestData?.body ?? null,
        projectId
      ) as Prisma.InputJsonValue,
      queryParams: encryptSensitiveQueryParamsForStorage(
        tc.requestData?.queryParams ?? {},
        projectId
      ) as unknown as Prisma.InputJsonValue,
      pathParams: tc.requestData?.pathParams ?? {},
      ...(options?.batchIdempotencyKey !== undefined
        ? { batchIdempotencyKey: options.batchIdempotencyKey }
        : {}),
    } as Prisma.InputJsonValue,
  };
}

/**
 * Durable PostgreSQL-backed GenerationQueueStore designed for stateless serverless runtimes (Vercel).
 * Persists every batch status and generated TestCase atomically per completed batch so client/cron
 * polling can advance large (2,000+ endpoint) specifications incrementally without HTTP timeouts.
 */
export class PrismaGenerationQueueStore implements GenerationQueueStore {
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
    const totalEndpoints = params.batches.reduce(
      (sum, b) => sum + b.endpoints.length,
      0
    );
    const now = new Date();
    const initialStatus: JobStatus =
      params.batches.length === 0 ? "COMPLETED" : "QUEUED";

    const created = await db.$transaction(async (tx) => {
      if (params.clearExisting) {
        await tx.testCase.deleteMany({
          where: { projectId: params.projectId },
        });
      }

      if (params.deterministicCases.length > 0) {
        await tx.testCase.createMany({
          data: params.deterministicCases.map((tc) =>
            toEncryptedTestCaseCreateInput(params.projectId, tc, "MANUAL")
          ),
        });
      }

      const job = await tx.generationJob.create({
        data: {
          id: params.jobId,
          projectId: params.projectId,
          userId: params.userId,
          apiTitle: params.apiTitle,
          apiVersion: params.apiVersion,
          baseUrl: params.baseUrl,
          status: initialStatus,
          totalEndpoints,
          batchSize: params.batchSize,
          concurrency: params.concurrency,
          deterministicBaselineCount: params.deterministicCases.length,
          generatedTestCount: params.deterministicCases.length,
          retryCountTotal: 0,
          warnings: [] as Prisma.InputJsonValue,
          completedAt: initialStatus === "COMPLETED" ? now : null,
        },
      });

      if (params.batches.length > 0) {
        await tx.generationBatch.createMany({
          data: params.batches.map((b) => ({
            jobId: job.id,
            batchIndex: b.batchIndex,
            idempotencyKey: b.idempotencyKey,
            status: "QUEUED",
            attemptCount: 0,
            maxAttempts: b.maxAttempts,
            nextAttemptAt: now,
            endpoints: b.endpoints as unknown as Prisma.InputJsonValue,
          })),
        });
      }

      return job;
    });

    return {
      id: created.id,
      projectId: created.projectId,
      userId: created.userId,
      apiTitle: created.apiTitle,
      apiVersion: created.apiVersion,
      baseUrl: created.baseUrl,
      status: created.status as JobStatus,
      totalEndpoints: created.totalEndpoints,
      batchSize: created.batchSize,
      concurrency: created.concurrency,
      deterministicBaselineCount: created.deterministicBaselineCount,
      generatedTestCount: created.generatedTestCount,
      retryCountTotal: created.retryCountTotal,
      warnings: Array.isArray(created.warnings)
        ? (created.warnings as string[])
        : [],
      createdAt: created.createdAt.getTime(),
      updatedAt: created.updatedAt.getTime(),
      completedAt: created.completedAt ? created.completedAt.getTime() : null,
    };
  }

  async getJob(jobId: string): Promise<GenerationJobRecord | null> {
    const job = await db.generationJob.findUnique({ where: { id: jobId } });
    if (!job) return null;
    return {
      id: job.id,
      projectId: job.projectId,
      userId: job.userId,
      apiTitle: job.apiTitle,
      apiVersion: job.apiVersion,
      baseUrl: job.baseUrl,
      status: job.status as JobStatus,
      totalEndpoints: job.totalEndpoints,
      batchSize: job.batchSize,
      concurrency: job.concurrency,
      deterministicBaselineCount: job.deterministicBaselineCount,
      generatedTestCount: job.generatedTestCount,
      retryCountTotal: job.retryCountTotal,
      warnings: Array.isArray(job.warnings) ? (job.warnings as string[]) : [],
      createdAt: job.createdAt.getTime(),
      updatedAt: job.updatedAt.getTime(),
      completedAt: job.completedAt ? job.completedAt.getTime() : null,
    };
  }

  async getJobProgress(jobId: string): Promise<BatchQueueProgress | null> {
    const job = await db.generationJob.findUnique({
      where: { id: jobId },
      include: {
        batches: {
          orderBy: { batchIndex: "asc" },
          select: {
            batchIndex: true,
            status: true,
            attemptCount: true,
            nextAttemptAt: true,
            endpoints: true,
            lastError: true,
          },
        },
      },
    });
    if (!job) return null;

    let queuedBatches = 0;
    let runningBatches = 0;
    let completedBatches = 0;
    let failedBatches = 0;
    let processedEndpoints = 0;
    let earliestQueuedRetryAt: number | null = null;
    const failures: BatchQueueProgress["failures"] = [];
    const nowMs = Date.now();

    for (const b of job.batches) {
      const epCount = Array.isArray(b.endpoints) ? b.endpoints.length : 0;
      if (b.status === "QUEUED") {
        queuedBatches++;
        const nextMs = b.nextAttemptAt.getTime();
        if (nextMs > nowMs) {
          earliestQueuedRetryAt =
            earliestQueuedRetryAt === null
              ? nextMs
              : Math.min(earliestQueuedRetryAt, nextMs);
        }
      } else if (b.status === "RUNNING") runningBatches++;
      else if (b.status === "COMPLETED") {
        completedBatches++;
        processedEndpoints += epCount;
      } else if (b.status === "FAILED") {
        failedBatches++;
        failures.push({
          batchIndex: b.batchIndex,
          endpointCount: epCount,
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
      status: job.status as JobStatus,
      totalEndpoints: job.totalEndpoints,
      processedEndpoints,
      deterministicBaselineCount: job.deterministicBaselineCount,
      generatedTestCount: job.generatedTestCount,
      batchSize: job.batchSize,
      totalBatches: job.batches.length,
      queuedBatches,
      runningBatches,
      completedBatches,
      failedBatches,
      retryCountTotal: job.retryCountTotal,
      nextRetryAt: earliestQueuedRetryAt,
      nextRetryDelayMs,
      failures,
      warnings: Array.isArray(job.warnings) ? (job.warnings as string[]) : [],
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
    const now = new Date(params.nowMs);
    const leaseExpiresAt = new Date(params.nowMs + params.leaseDurationMs);

    return db.$transaction(
      async (tx) => {
        const candidates = await tx.generationBatch.findMany({
          where: {
            jobId: params.jobId,
            OR: [
              { status: "QUEUED", nextAttemptAt: { lte: now } },
              { status: "RUNNING", leaseExpiresAt: { lte: now } },
            ],
          },
          orderBy: { batchIndex: "asc" },
          take: params.limit * 3,
        });

        const claimed: QueuedBatchRecord[] = [];
        let retriesIncrement = 0;

        for (const c of candidates) {
          if (claimed.length >= params.limit) break;
          if (c.attemptCount >= c.maxAttempts) continue;

          // Conditional claim with status, attemptCount, and stale-lease/backoff check
          const updateRes = await tx.generationBatch.updateMany({
            where: {
              id: c.id,
              status: c.status,
              attemptCount: c.attemptCount,
              ...(c.status === "QUEUED"
                ? { nextAttemptAt: { lte: now } }
                : { leaseExpiresAt: { lte: now } }),
            },
            data: {
              status: "RUNNING",
              attemptCount: c.attemptCount + 1,
              workerToken: params.workerToken,
              leaseExpiresAt,
            },
          });
          if (updateRes.count === 1) {
            if (c.attemptCount + 1 > 1) retriesIncrement++;
            claimed.push({
              id: c.id,
              jobId: c.jobId,
              batchIndex: c.batchIndex,
              idempotencyKey: c.idempotencyKey,
              status: "RUNNING" as BatchStatus,
              attemptCount: c.attemptCount + 1,
              maxAttempts: c.maxAttempts,
              nextAttemptAt: c.nextAttemptAt.getTime(),
              leaseExpiresAt: leaseExpiresAt.getTime(),
              workerToken: params.workerToken,
              endpoints: c.endpoints as unknown as NormalizedEndpoint[],
              generatedCount: c.generatedCount,
              lastError: c.lastError,
            });
          }
        }

        if (claimed.length > 0) {
          await tx.generationJob.update({
            where: { id: params.jobId },
            data: {
              status: "RUNNING",
              ...(retriesIncrement > 0
                ? { retryCountTotal: { increment: retriesIncrement } }
                : {}),
            },
          });
        }

        return claimed;
      },
      { isolationLevel: Prisma.TransactionIsolationLevel.Serializable }
    );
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
    return db.$transaction(
      async (tx) => {
        // Atomic lease-fenced & idempotent completion guard
        const updated = await tx.generationBatch.updateMany({
          where: {
            id: params.batchId,
            idempotencyKey: params.idempotencyKey,
            status: "RUNNING",
            workerToken: params.workerToken,
          },
          data: {
            status: "COMPLETED",
            leaseExpiresAt: null,
            generatedCount: params.testCases.length,
            lastError: null,
          },
        });

        if (updated.count === 0) {
          return { persistedCount: 0, deduplicated: true };
        }

        const job = await tx.generationJob.findUnique({
          where: { id: params.jobId },
          select: { projectId: true, warnings: true },
        });
        if (!job) {
          return { persistedCount: 0, deduplicated: true };
        }

        if (params.testCases.length > 0) {
          await tx.testCase.createMany({
            skipDuplicates: true,
            data: params.testCases.map((tc, idx) =>
              toEncryptedTestCaseCreateInput(job.projectId, tc, "AI_GENERATED", {
                batchIdempotencyKey: params.idempotencyKey,
                batchItemIndex: idx,
              })
            ),
          });
        }

        const prevWarnings = Array.isArray(job.warnings)
          ? (job.warnings as string[])
          : [];
        const nextWarnings = [...prevWarnings, ...params.warnings].slice(0, 100);

        await tx.generationJob.update({
          where: { id: params.jobId },
          data: {
            generatedTestCount: { increment: params.testCases.length },
            warnings: nextWarnings as Prisma.InputJsonValue,
          },
        });

        return { persistedCount: params.testCases.length, deduplicated: false };
      },
      { isolationLevel: Prisma.TransactionIsolationLevel.Serializable }
    );
  }

  async markBatchRetryOrFailed(params: {
    jobId: string;
    batchId: string;
    workerToken: string;
    error: string;
    nextAttemptAt: number | null;
    nowMs: number;
  }): Promise<{ finalStatus: "QUEUED" | "FAILED" }> {
    const batch = await db.generationBatch.findUnique({
      where: { id: params.batchId },
    });
    if (
      !batch ||
      batch.status !== "RUNNING" ||
      batch.workerToken !== params.workerToken
    ) {
      return { finalStatus: "FAILED" };
    }

    const shouldRetry =
      params.nextAttemptAt !== null && batch.attemptCount < batch.maxAttempts;
    const finalStatus: "QUEUED" | "FAILED" = shouldRetry ? "QUEUED" : "FAILED";

    await db.generationBatch.updateMany({
      where: {
        id: params.batchId,
        status: "RUNNING",
        workerToken: params.workerToken,
      },
      data: {
        status: finalStatus,
        lastError: params.error,
        leaseExpiresAt: null,
        nextAttemptAt:
          shouldRetry && params.nextAttemptAt
            ? new Date(params.nextAttemptAt)
            : batch.nextAttemptAt,
      },
    });

    return { finalStatus };
  }

  async refreshJobStatus(jobId: string, nowMs: number): Promise<BatchQueueProgress> {
    const progress = await this.getJobProgress(jobId);
    if (!progress) {
      throw new Error(`Generation job "${jobId}" not found.`);
    }

    let nextStatus: JobStatus = progress.status;
    if (progress.queuedBatches === 0 && progress.runningBatches === 0) {
      if (progress.failedBatches === 0) nextStatus = "COMPLETED";
      else if (progress.completedBatches > 0) nextStatus = "PARTIAL_FAILURE";
      else nextStatus = "FAILED";
    } else if (progress.runningBatches > 0 || progress.completedBatches > 0) {
      nextStatus = "RUNNING";
    }

    if (nextStatus !== progress.status) {
      await db.generationJob.update({
        where: { id: jobId },
        data: {
          status: nextStatus,
          completedAt:
            nextStatus === "COMPLETED" ||
            nextStatus === "PARTIAL_FAILURE" ||
            nextStatus === "FAILED"
              ? new Date(nowMs)
              : null,
        },
      });
    }

    return {
      ...progress,
      status: nextStatus,
      done: progress.queuedBatches === 0 && progress.runningBatches === 0,
    };
  }
}

const prismaQueueStore = new PrismaGenerationQueueStore();

export async function enqueueSpecGenerationJob(params: {
  projectId: string;
  userId: string;
  endpoints: NormalizedEndpoint[];
  apiTitle: string;
  apiVersion: string;
  baseUrl: string;
  batchSize?: number;
  concurrency?: number;
  clearExisting?: boolean;
  includeDeterministicBaseline?: boolean;
}): Promise<BatchQueueProgress> {
  const dedupedEndpoints = normalizeAndDeduplicateEndpoints(params.endpoints);
  const jobId = `job_${randomUUID().replace(/-/g, "").slice(0, 20)}`;
  const batchSize = Math.max(1, Math.min(50, params.batchSize ?? 15));
  const concurrency = Math.max(1, Math.min(5, params.concurrency ?? 3));

  const deterministicCases = params.includeDeterministicBaseline
    ? generateDeterministicBaselineTestCases(dedupedEndpoints)
    : [];
  const batches = partitionEndpointsIntoBatches(jobId, dedupedEndpoints, batchSize, 3);

  await prismaQueueStore.createJob({
    jobId,
    projectId: params.projectId,
    userId: params.userId,
    apiTitle: params.apiTitle,
    apiVersion: params.apiVersion,
    baseUrl: params.baseUrl,
    batchSize,
    concurrency,
    clearExisting: params.clearExisting ?? true,
    deterministicCases,
    batches,
  });

  await logAudit({
    userId: params.userId,
    action: "TEST_GENERATION_JOB_ENQUEUE",
    metadata: {
      projectId: params.projectId,
      jobId,
      totalEndpoints: dedupedEndpoints.length,
      totalBatches: batches.length,
      batchSize,
      deterministicBaselineCount: deterministicCases.length,
    },
  });

  const progress = await prismaQueueStore.getJobProgress(jobId);
  if (!progress) {
    throw new Error("Failed to load created generation job.");
  }
  return progress;
}

export async function getSpecGenerationProgress(
  projectId: string,
  userId: string,
  jobId: string
): Promise<BatchQueueProgress | null> {
  const project = await getProjectById(projectId, userId);
  if (!project) return null;

  const job = await prismaQueueStore.getJob(jobId);
  if (!job || job.projectId !== projectId || job.userId !== userId) return null;

  return prismaQueueStore.getJobProgress(jobId);
}

export async function advanceSpecGenerationJobStep(params: {
  projectId: string;
  userId: string;
  jobId: string;
  maxBatchesPerStep?: number;
  concurrency?: number;
}): Promise<BatchQueueProgress> {
  const project = await getProjectById(params.projectId, params.userId);
  if (!project) {
    throw new Error("Project not found or access denied.");
  }

  const job = await prismaQueueStore.getJob(params.jobId);
  if (!job || job.projectId !== params.projectId || job.userId !== params.userId) {
    throw new Error("Generation job not found in this project.");
  }

  return processGenerationQueueStep({
    jobId: params.jobId,
    store: prismaQueueStore,
    maxBatchesPerStep: params.maxBatchesPerStep ?? 3,
    concurrency: params.concurrency ?? job.concurrency,
    batchGenerator: async ({
      endpoints,
      batchIndex,
      totalBatches,
      apiTitle,
      apiVersion,
      baseUrl,
    }) => {
      return generateBatch(
        endpoints,
        {
          apiTitle,
          apiVersion,
          baseUrl,
          disableInlineBackoffSleep: true,
        },
        batchIndex,
        totalBatches
      );
    },
  });
}
