import { db } from "@/lib/db";
import { Prisma } from "@prisma/client";
import { getProjectById } from "@/lib/services/project";
import { logAudit } from "@/lib/services/audit";
import {
  decryptHeadersForServerExecution,
  decryptQueryParamsForServerExecution,
  decryptSensitiveJsonForServerExecution,
  encryptSensitiveHeadersForStorage,
  encryptSensitiveJsonForStorage,
  encryptSensitiveQueryParamsForStorage,
  isEncryptedCredentialEnvelope,
  isSensitiveBodyFieldName,
  isSensitiveHeaderName,
  isSensitiveQueryParamName,
  REDACTED_PLACEHOLDER,
  resolveTargetCredentialEncryptionKey,
} from "@/lib/api-testing/credential-crypto";

export interface RecordMigrationResult {
  changed: boolean;
  headersMigratedCount: number;
  queryParamsMigratedCount: number;
  nextHeaders: Record<string, unknown>;
  nextBody: Record<string, unknown>;
}

export interface ProjectCredentialMigrationSummary {
  projectId: string;
  scannedTestCases: number;
  updatedTestCases: number;
  headersMigratedCount: number;
  queryParamsMigratedCount: number;
}

/**
 * Pure fail-closed migration helper for a single TestCase record.
 * Requires a configured `TARGET_CREDENTIAL_ENCRYPTION_KEY` (or explicit 32-byte key override),
 * encrypts any legacy plaintext sensitive headers/queryParams using AES-256-GCM, and verifies round-trip decryption.
 */
export function migrateTestCaseRecordCredentials(
  record: {
    id: string;
    projectId: string;
    headers: unknown;
    body: unknown;
  },
  options: { encryptionKeyOverride?: Buffer; requireConfiguredEnvKey?: boolean } = {}
): RecordMigrationResult {
  if (!options.encryptionKeyOverride && options.requireConfiguredEnvKey !== false) {
    const envKey = process.env.TARGET_CREDENTIAL_ENCRYPTION_KEY?.trim();
    if (!envKey) {
      throw new Error(
        "Fail-closed migration aborted: TARGET_CREDENTIAL_ENCRYPTION_KEY must be configured."
      );
    }
  }

  const key = resolveTargetCredentialEncryptionKey(options.encryptionKeyOverride);

  const rawHeaders = (record.headers && typeof record.headers === "object" && !Array.isArray(record.headers)
    ? record.headers
    : {}) as Record<string, unknown>;
  const rawBody = (record.body && typeof record.body === "object" && !Array.isArray(record.body)
    ? record.body
    : {}) as Record<string, unknown>;
  const rawQueryParams = (rawBody.queryParams &&
  typeof rawBody.queryParams === "object" &&
  !Array.isArray(rawBody.queryParams)
    ? rawBody.queryParams
    : {}) as Record<string, unknown>;

  let headersMigratedCount = 0;
  for (const [k, v] of Object.entries(rawHeaders)) {
    if (
      !isEncryptedCredentialEnvelope(v) &&
      typeof v === "string" &&
      v.length > 0 &&
      v !== REDACTED_PLACEHOLDER &&
      isSensitiveHeaderName(k)
    ) {
      headersMigratedCount++;
    }
  }

  let queryParamsMigratedCount = 0;
  for (const [k, v] of Object.entries(rawQueryParams)) {
    if (
      !isEncryptedCredentialEnvelope(v) &&
      typeof v === "string" &&
      v.length > 0 &&
      v !== REDACTED_PLACEHOLDER &&
      isSensitiveQueryParamName(k)
    ) {
      queryParamsMigratedCount++;
    }
  }

  let bodyFieldsMigratedCount = 0;
  const countPlaintextBodySecrets = (node: unknown, parentKey?: string): void => {
    if (node === null || node === undefined || isEncryptedCredentialEnvelope(node)) return;
    if (Array.isArray(node)) {
      for (const item of node) countPlaintextBodySecrets(item, parentKey);
      return;
    }
    if (typeof node === "object") {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        countPlaintextBodySecrets(v, k);
      }
      return;
    }
    if (
      typeof node === "string" &&
      parentKey &&
      isSensitiveBodyFieldName(parentKey) &&
      node.length > 0 &&
      node !== REDACTED_PLACEHOLDER
    ) {
      bodyFieldsMigratedCount++;
    }
  };
  countPlaintextBodySecrets(rawBody.requestBody);

  if (
    headersMigratedCount === 0 &&
    queryParamsMigratedCount === 0 &&
    bodyFieldsMigratedCount === 0
  ) {
    return {
      changed: false,
      headersMigratedCount: 0,
      queryParamsMigratedCount: 0,
      nextHeaders: rawHeaders,
      nextBody: rawBody,
    };
  }

  const nextHeaders = encryptSensitiveHeadersForStorage(
    rawHeaders,
    record.projectId,
    key
  );
  const nextQueryParams = encryptSensitiveQueryParamsForStorage(
    rawQueryParams,
    record.projectId,
    key
  );
  const nextRequestBody =
    rawBody.requestBody !== undefined
      ? encryptSensitiveJsonForStorage(rawBody.requestBody, record.projectId, key)
      : rawBody.requestBody;

  // Verify fail-closed decryption round-trip before returning migrated data
  decryptHeadersForServerExecution(nextHeaders, record.projectId, key);
  decryptQueryParamsForServerExecution(nextQueryParams, record.projectId, key);
  if (nextRequestBody !== undefined) {
    decryptSensitiveJsonForServerExecution(nextRequestBody, record.projectId, key);
  }

  const nextBody: Record<string, unknown> = {
    ...rawBody,
    queryParams: nextQueryParams,
    ...(rawBody.requestBody !== undefined ? { requestBody: nextRequestBody } : {}),
  };

  return {
    changed: true,
    headersMigratedCount,
    queryParamsMigratedCount,
    nextHeaders,
    nextBody,
  };
}

/**
 * Migrates all legacy plaintext target credentials within a project to AES-256-GCM at rest.
 * Fails closed if TARGET_CREDENTIAL_ENCRYPTION_KEY is not configured.
 */
export async function migrateProjectLegacyCredentials(
  projectId: string,
  userId: string
): Promise<ProjectCredentialMigrationSummary> {
  const envKey = process.env.TARGET_CREDENTIAL_ENCRYPTION_KEY?.trim();
  if (!envKey) {
    throw new Error(
      "Fail-closed migration aborted: TARGET_CREDENTIAL_ENCRYPTION_KEY is not set."
    );
  }

  const project = await getProjectById(projectId, userId);
  if (!project) {
    throw new Error("Project not found or unauthorized.");
  }

  const testCases = await db.testCase.findMany({
    where: { projectId },
    select: { id: true, projectId: true, headers: true, body: true },
  });

  let updatedTestCases = 0;
  let headersMigratedCount = 0;
  let queryParamsMigratedCount = 0;

  await db.$transaction(async (tx) => {
    for (const tc of testCases) {
      const migration = migrateTestCaseRecordCredentials(tc, {
        requireConfiguredEnvKey: true,
      });
      if (!migration.changed) continue;

      await tx.testCase.update({
        where: { id: tc.id },
        data: {
          headers: migration.nextHeaders as unknown as Prisma.InputJsonValue,
          body: migration.nextBody as unknown as Prisma.InputJsonValue,
        },
      });

      updatedTestCases++;
      headersMigratedCount += migration.headersMigratedCount;
      queryParamsMigratedCount += migration.queryParamsMigratedCount;
    }
  });

  await logAudit({
    userId,
    action: "PROJECT_CREDENTIALS_MIGRATE",
    metadata: {
      projectId,
      scannedTestCases: testCases.length,
      updatedTestCases,
      headersMigratedCount,
      queryParamsMigratedCount,
    },
  });

  return {
    projectId,
    scannedTestCases: testCases.length,
    updatedTestCases,
    headersMigratedCount,
    queryParamsMigratedCount,
  };
}
