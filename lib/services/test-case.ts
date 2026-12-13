import { db } from "@/lib/db";
import { getProjectById } from "@/lib/services/project";
import { logAudit } from "@/lib/services/audit";
import { GeneratedTestCase } from "@/lib/ai/schema";
import {
  decryptHeadersForServerExecution,
  decryptQueryParamsForServerExecution,
  decryptSensitiveJsonForServerExecution,
  encryptSensitiveHeadersForStorage,
  encryptSensitiveJsonForStorage,
  encryptSensitiveQueryParamsForStorage,
  maskHeadersForClient,
  maskQueryParamsForClient,
  maskSensitiveJsonForClient,
  mergeHeadersPreservingMasked,
  mergeJsonPreservingMasked,
  mergeQueryParamsPreservingMasked,
} from "@/lib/api-testing/credential-crypto";
import { HttpMethod, Prisma } from "@prisma/client";

export interface EnrichedTestCase {
  id: string;
  projectId: string;
  name: string;
  method: HttpMethod;
  endpoint: string;
  category: string;
  source: "MANUAL" | "AI_GENERATED";
  expectedStatus: number;
  description: string;
  expectedBehavior: string;
  reasoning: string;
  headers: Record<string, string>;
  requestBody: unknown;
  queryParams: Record<string, string>;
  createdAt: string;
}

export interface TestCaseStats {
  total: number;
  aiGenerated: number;
  manual: number;
  byCategory: Record<string, number>;
  byMethod: Record<string, number>;
  categories: string[];
}

/**
 * Normalizes raw Prisma TestCase records into enriched structures,
 * unpacking the description, reasoning, expectedBehavior, and payload
 * stored safely inside headers and body JSON fields.
 */
export function enrichTestCase(record: {
  id: string;
  projectId: string;
  name: string;
  method: HttpMethod;
  endpoint: string;
  category: string;
  expectedStatus: number;
  source: "MANUAL" | "AI_GENERATED";
  headers: unknown;
  body: unknown;
  createdAt: Date;
}): EnrichedTestCase {
  const bodyObj = (record.body && typeof record.body === "object" ? record.body : {}) as Record<
    string,
    unknown
  >;
  const rawHeadersObj = (record.headers && typeof record.headers === "object"
    ? record.headers
    : {}) as Record<string, unknown>;
  const headersObj = maskHeadersForClient(rawHeadersObj);

  const description =
    typeof bodyObj.description === "string"
      ? bodyObj.description
      : record.name;

  const expectedBehavior =
    typeof bodyObj.expectedBehavior === "string"
      ? bodyObj.expectedBehavior
      : `Expects HTTP status ${record.expectedStatus}`;

  const reasoning =
    typeof bodyObj.reasoning === "string"
      ? bodyObj.reasoning
      : `Synthesized ${record.category} verification for ${record.method} ${record.endpoint}.`;

  const rawRequestBody =
    "requestBody" in bodyObj
      ? bodyObj.requestBody
      : "payload" in bodyObj
      ? bodyObj.payload
      : bodyObj.data !== undefined
      ? bodyObj.data
      : null;
  const requestBody = maskSensitiveJsonForClient(rawRequestBody);

  const rawQueryParams = (bodyObj.queryParams && typeof bodyObj.queryParams === "object"
    ? bodyObj.queryParams
    : {}) as Record<string, unknown>;
  const queryParams = maskQueryParamsForClient(rawQueryParams);

  return {
    id: record.id,
    projectId: record.projectId,
    name: record.name,
    method: record.method,
    endpoint: record.endpoint,
    category: record.category,
    source: record.source,
    expectedStatus: record.expectedStatus,
    description,
    expectedBehavior,
    reasoning,
    headers: headersObj,
    requestBody,
    queryParams,
    createdAt: record.createdAt.toISOString(),
  };
}

/**
 * Server-execution-only test case hydration: decrypts stored AES-256-GCM credentials
 * (or safely preserves legacy credentials) and extracts `secretsToScrub`.
 * Never return the output of this helper directly to browser clients.
 */
export function enrichTestCaseForServerExecution(record: {
  id: string;
  projectId: string;
  name: string;
  method: HttpMethod;
  endpoint: string;
  category: string;
  expectedStatus: number;
  source: "MANUAL" | "AI_GENERATED";
  headers: unknown;
  body: unknown;
  createdAt: Date;
}): EnrichedTestCase & { secretsToScrub: string[] } {
  const safeClientView = enrichTestCase(record);
  const rawBodyObj = (record.body && typeof record.body === "object"
    ? record.body
    : {}) as Record<string, unknown>;
  const rawHeadersObj = (record.headers && typeof record.headers === "object"
    ? record.headers
    : {}) as Record<string, unknown>;
  const rawQueryParamsObj = (rawBodyObj.queryParams && typeof rawBodyObj.queryParams === "object"
    ? rawBodyObj.queryParams
    : {}) as Record<string, unknown>;

  const decryptedHeaders = decryptHeadersForServerExecution(
    rawHeadersObj,
    record.projectId
  );
  const decryptedQueryParams = decryptQueryParamsForServerExecution(
    rawQueryParamsObj,
    record.projectId
  );
  const rawRequestBody =
    "requestBody" in rawBodyObj
      ? rawBodyObj.requestBody
      : "payload" in rawBodyObj
      ? rawBodyObj.payload
      : rawBodyObj.data !== undefined
      ? rawBodyObj.data
      : null;
  const decryptedRequestBody = decryptSensitiveJsonForServerExecution(
    rawRequestBody,
    record.projectId
  );

  return {
    ...safeClientView,
    headers: decryptedHeaders.headers,
    queryParams: decryptedQueryParams.queryParams,
    requestBody: decryptedRequestBody.value,
    secretsToScrub: [
      ...decryptedHeaders.secretsToScrub,
      ...decryptedQueryParams.secretsToScrub,
      ...decryptedRequestBody.secretsToScrub,
    ],
  };
}

/**
 * Computes strictly real statistics from saved test cases.
 * No mock data or fake stats.
 */
export function calculateTestCaseStats(testCases: EnrichedTestCase[]): TestCaseStats {
  const byCategory: Record<string, number> = {
    Functional: 0,
    Validation: 0,
    "Edge Case": 0,
    Authentication: 0,
    Authorization: 0,
  };

  const byMethod: Record<string, number> = {};

  let aiGenerated = 0;
  let manual = 0;

  for (const tc of testCases) {
    if (tc.source === "AI_GENERATED") {
      aiGenerated++;
    } else {
      manual++;
    }

    byCategory[tc.category] = (byCategory[tc.category] || 0) + 1;
    byMethod[tc.method] = (byMethod[tc.method] || 0) + 1;
  }

  const uniqueCategories = Object.keys(byCategory).filter((c) => byCategory[c] > 0);

  return {
    total: testCases.length,
    aiGenerated,
    manual,
    byCategory,
    byMethod,
    categories: uniqueCategories,
  };
}

/**
 * Fetches all test cases for a project, verifying user ownership.
 */
export async function getProjectTestCases(
  projectId: string,
  userId: string
): Promise<{ testCases: EnrichedTestCase[]; stats: TestCaseStats } | null> {
  const project = await getProjectById(projectId, userId);
  if (!project) return null;

  const records = await db.testCase.findMany({
    where: { projectId },
    orderBy: { createdAt: "desc" },
  });

  const enriched = records.map(enrichTestCase);
  const stats = calculateTestCaseStats(enriched);

  return { testCases: enriched, stats };
}

/**
 * Persists AI-generated test cases into the database using Prisma TestCase model.
 */
export async function saveGeneratedTestCases(
  projectId: string,
  userId: string,
  generatedCases: GeneratedTestCase[],
  options: { clearExisting?: boolean; modelName?: string } = {}
): Promise<{ count: number; testCases: EnrichedTestCase[]; stats: TestCaseStats }> {
  const project = await getProjectById(projectId, userId);
  if (!project) {
    throw new Error("Project not found or unauthorized.");
  }

  const createdRecords = await db.$transaction(async (tx) => {
    if (options.clearExisting) {
      await tx.testCase.deleteMany({
        where: { projectId },
      });
    }

    return tx.testCase.createManyAndReturn({
      data: generatedCases.map((tc) => ({
          projectId,
          name: tc.name,
          method: tc.method as HttpMethod,
          endpoint: tc.endpoint,
          category: tc.category,
          expectedStatus: tc.expectedStatus,
          source: "AI_GENERATED",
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
          },
      })),
    });
  });

  await logAudit({
    userId,
    action: "TEST_CASES_GENERATE",
    metadata: {
      projectId,
      count: createdRecords.length,
      model: options.modelName || process.env.AI_MODEL || "gemini-2.5-flash",
      clearedPrevious: !!options.clearExisting,
    },
  });

  // Skip an extra DB round-trip when clearing replaced the full suite
  const allRecords = options.clearExisting
    ? [...createdRecords].sort(
        (a, b) => b.createdAt.getTime() - a.createdAt.getTime()
      )
    : await db.testCase.findMany({
        where: { projectId },
        orderBy: { createdAt: "desc" },
      });

  const enriched = allRecords.map(enrichTestCase);
  const stats = calculateTestCaseStats(enriched);

  return {
    count: createdRecords.length,
    testCases: enriched,
    stats,
  };
}

/**
 * Deletes all test cases for a project.
 */
export async function clearProjectTestCases(
  projectId: string,
  userId: string
): Promise<{ deletedCount: number }> {
  const project = await getProjectById(projectId, userId);
  if (!project) {
    throw new Error("Project not found or unauthorized.");
  }

  const deleted = await db.testCase.deleteMany({
    where: { projectId },
  });

  await logAudit({
    userId,
    action: "TEST_CASES_DELETE_ALL",
    metadata: { projectId, deletedCount: deleted.count },
  });

  return { deletedCount: deleted.count };
}

export interface UpdateTestCaseInput {
  name?: string;
  method?: HttpMethod;
  endpoint?: string;
  expectedStatus?: number;
  category?: string;
  headers?: Record<string, unknown>;
  queryParams?: Record<string, unknown>;
  requestBody?: unknown;
  description?: string;
  expectedBehavior?: string;
  reasoning?: string;
}

/**
 * Safely updates a stored TestCase while preserving existing AES-256-GCM credentials
 * whenever `[REDACTED]` placeholders are returned by client editors.
 */
export async function updateTestCase(
  projectId: string,
  testCaseId: string,
  userId: string,
  updates: UpdateTestCaseInput
): Promise<EnrichedTestCase> {
  const project = await getProjectById(projectId, userId);
  if (!project) {
    throw new Error("Project not found or unauthorized.");
  }

  const existing = await db.testCase.findFirst({
    where: { id: testCaseId, projectId },
  });
  if (!existing) {
    throw new Error("Test case not found in this project.");
  }

  const existingRawHeaders = (existing.headers && typeof existing.headers === "object"
    ? existing.headers
    : {}) as Record<string, unknown>;
  const existingBody = (existing.body && typeof existing.body === "object"
    ? existing.body
    : {}) as Record<string, unknown>;
  const existingRawQueryParams = (existingBody.queryParams &&
  typeof existingBody.queryParams === "object"
    ? existingBody.queryParams
    : {}) as Record<string, unknown>;

  const nextHeaders =
    updates.headers !== undefined
      ? mergeHeadersPreservingMasked(existingRawHeaders, updates.headers, projectId)
      : existingRawHeaders;

  const nextQueryParams =
    updates.queryParams !== undefined
      ? mergeQueryParamsPreservingMasked(
          existingRawQueryParams,
          updates.queryParams,
          projectId
        )
      : existingRawQueryParams;

  const nextBody: Record<string, unknown> = {
    ...existingBody,
    queryParams: nextQueryParams,
  };
  if (updates.requestBody !== undefined) {
    nextBody.requestBody = mergeJsonPreservingMasked(
      existingBody.requestBody,
      updates.requestBody,
      projectId
    );
  }
  if (updates.description !== undefined) nextBody.description = updates.description;
  if (updates.expectedBehavior !== undefined)
    nextBody.expectedBehavior = updates.expectedBehavior;
  if (updates.reasoning !== undefined) nextBody.reasoning = updates.reasoning;

  const updated = await db.testCase.update({
    where: { id: testCaseId },
    data: {
      name: updates.name ?? existing.name,
      method: updates.method ?? existing.method,
      endpoint: updates.endpoint ?? existing.endpoint,
      expectedStatus: updates.expectedStatus ?? existing.expectedStatus,
      category: updates.category ?? existing.category,
      headers: nextHeaders as unknown as Prisma.InputJsonValue,
      body: nextBody as unknown as Prisma.InputJsonValue,
    },
  });

  await logAudit({
    userId,
    action: "TEST_CASE_UPDATE",
    metadata: { projectId, testCaseId },
  });

  return enrichTestCase(updated);
}
