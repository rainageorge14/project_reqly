-- AlterTable
ALTER TABLE "TestCase" ADD COLUMN     "batchItemKey" TEXT;

-- CreateTable
CREATE TABLE "GenerationJob" (
    "id" TEXT NOT NULL,
    "projectId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "apiTitle" TEXT NOT NULL,
    "apiVersion" TEXT NOT NULL,
    "baseUrl" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'QUEUED',
    "totalEndpoints" INTEGER NOT NULL DEFAULT 0,
    "batchSize" INTEGER NOT NULL DEFAULT 20,
    "concurrency" INTEGER NOT NULL DEFAULT 3,
    "deterministicBaselineCount" INTEGER NOT NULL DEFAULT 0,
    "generatedTestCount" INTEGER NOT NULL DEFAULT 0,
    "retryCountTotal" INTEGER NOT NULL DEFAULT 0,
    "warnings" JSONB,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "completedAt" TIMESTAMP(3),

    CONSTRAINT "GenerationJob_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "GenerationBatch" (
    "id" TEXT NOT NULL,
    "jobId" TEXT NOT NULL,
    "batchIndex" INTEGER NOT NULL,
    "idempotencyKey" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'QUEUED',
    "attemptCount" INTEGER NOT NULL DEFAULT 0,
    "maxAttempts" INTEGER NOT NULL DEFAULT 3,
    "nextAttemptAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "leaseExpiresAt" TIMESTAMP(3),
    "workerToken" TEXT,
    "endpoints" JSONB NOT NULL,
    "generatedCount" INTEGER NOT NULL DEFAULT 0,
    "lastError" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "GenerationBatch_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "GenerationJob_projectId_idx" ON "GenerationJob"("projectId");

-- CreateIndex
CREATE INDEX "GenerationJob_status_idx" ON "GenerationJob"("status");

-- CreateIndex
CREATE UNIQUE INDEX "GenerationBatch_idempotencyKey_key" ON "GenerationBatch"("idempotencyKey");

-- CreateIndex
CREATE INDEX "GenerationBatch_jobId_status_idx" ON "GenerationBatch"("jobId", "status");

-- CreateIndex
CREATE INDEX "GenerationBatch_status_nextAttemptAt_idx" ON "GenerationBatch"("status", "nextAttemptAt");

-- CreateIndex
CREATE UNIQUE INDEX "GenerationBatch_jobId_batchIndex_key" ON "GenerationBatch"("jobId", "batchIndex");

-- CreateIndex
CREATE UNIQUE INDEX "TestCase_batchItemKey_key" ON "TestCase"("batchItemKey");

-- AddForeignKey
ALTER TABLE "GenerationJob" ADD CONSTRAINT "GenerationJob_projectId_fkey" FOREIGN KEY ("projectId") REFERENCES "Project"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "GenerationBatch" ADD CONSTRAINT "GenerationBatch_jobId_fkey" FOREIGN KEY ("jobId") REFERENCES "GenerationJob"("id") ON DELETE CASCADE ON UPDATE CASCADE;

