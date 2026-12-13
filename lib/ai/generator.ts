import { NormalizedEndpoint } from "@/lib/openapi";
import { getGeminiClient } from "./gemini";
import {
  buildSafeOpenApiTestGenPrompt,
  validateTestCaseAgainstBatchAllowlist,
} from "./prompt-security";
import { parseRetryAfterMs } from "./batch-queue";
import {
  GeneratedTestCase,
  GeneratedTestCaseSchema,
  GeneratedTestSuiteSchema,
} from "./schema";
import { Schema, SchemaType } from "@google/generative-ai";

export interface GenerateTestCasesOptions {
  apiTitle?: string;
  apiVersion?: string;
  baseUrl?: string;
  maxEndpoints?: number;
  batchSize?: number;
  disableInlineBackoffSleep?: boolean;
}

export interface GenerationResult {
  success: boolean;
  testCases: GeneratedTestCase[];
  totalGenerated: number;
  warnings: string[];
  error?: string;
}

/**
 * Strict JSON schema for Gemini structured output.
 */
const geminiTestCaseResponseSchema: Schema = {
  type: SchemaType.OBJECT,
  description: "Synthesized API test case",
  properties: {
    name: {
      type: SchemaType.STRING,
      description: "Concise descriptive test case name",
    },
    method: {
      type: SchemaType.STRING,
      description: "HTTP method: GET, POST, PUT, DELETE, PATCH, OPTIONS, or HEAD",
    },
    endpoint: {
      type: SchemaType.STRING,
      description: "Endpoint path matching the specification",
    },
    category: {
      type: SchemaType.STRING,
      description: "Exactly one of: Functional, Validation, Edge Case, Authentication, Authorization",
    },
    description: {
      type: SchemaType.STRING,
      description: "1-2 sentence description of the test scenario",
    },
    expectedStatus: {
      type: SchemaType.INTEGER,
      description: "Expected HTTP status code as integer (e.g. 200, 400, 401, 403, 404, 422)",
    },
    expectedBehavior: {
      type: SchemaType.STRING,
      description: "Expected server behavior and response characteristics",
    },
    reasoning: {
      type: SchemaType.STRING,
      description: "Concise rationale explaining why this test is critical",
    },
    requestData: {
      type: SchemaType.OBJECT,
      description: "Request parameters, headers, and payload",
      properties: {
        headers: {
          type: SchemaType.STRING,
          description: "JSON stringified headers object, e.g. {\"Content-Type\": \"application/json\"} or empty string",
        },
        body: {
          type: SchemaType.STRING,
          description: "JSON stringified request payload, or empty string if no body",
        },
        queryParams: {
          type: SchemaType.STRING,
          description: "JSON stringified query parameters, or empty string if none",
        },
        pathParams: {
          type: SchemaType.STRING,
          description: "JSON stringified path parameters, or empty string if none",
        },
      },
    },
  },
  required: [
    "name",
    "method",
    "endpoint",
    "category",
    "description",
    "expectedStatus",
    "expectedBehavior",
    "reasoning",
  ],
};

const geminiTestSuiteResponseSchema: Schema = {
  type: SchemaType.OBJECT,
  properties: {
    testCases: {
      type: SchemaType.ARRAY,
      description: "List of synthesized test cases",
      items: geminiTestCaseResponseSchema,
    },
  },
  required: ["testCases"],
};

/**
 * Safely extracts JSON from raw text without destructive regular expressions.
 * Handles markdown code fences only as a controlled fallback.
 */
function extractJsonFromText(rawText: string): string {
  if (!rawText || typeof rawText !== "string") {
    return "";
  }

  let text = rawText.trim();

  // Controlled fallback for markdown code fences (```json ... ``` or ``` ... ```)
  if (text.startsWith("```")) {
    const firstNewlineIndex = text.indexOf("\n");
    if (firstNewlineIndex !== -1) {
      const lastFenceIndex = text.lastIndexOf("```");
      if (lastFenceIndex > firstNewlineIndex) {
        text = text.slice(firstNewlineIndex + 1, lastFenceIndex).trim();
      }
    }
  }

  // If text contains surrounding commentary, isolate the outer JSON object or array
  const firstBrace = text.indexOf("{");
  const firstBracket = text.indexOf("[");
  let startIdx = -1;
  let endIdx = -1;

  if (firstBrace !== -1 && (firstBracket === -1 || firstBrace < firstBracket)) {
    startIdx = firstBrace;
    endIdx = text.lastIndexOf("}");
  } else if (firstBracket !== -1) {
    startIdx = firstBracket;
    endIdx = text.lastIndexOf("]");
  }

  if (startIdx !== -1 && endIdx > startIdx) {
    text = text.slice(startIdx, endIdx + 1).trim();
  }

  return text;
}

/**
 * Multi-stage safe JSON parser that handles minor formatting quirks without saving partial data.
 */
function safeParseJson(jsonString: string): { success: true; data: unknown } | { success: false; error: string } {
  // Stage 1: Standard parse
  try {
    const data = JSON.parse(jsonString);
    return { success: true, data };
  } catch (err1: unknown) {
    const origError = err1 instanceof Error ? err1.message : "Invalid JSON syntax";

    // Stage 2: Clean trailing commas before closing braces/brackets (common model quirk)
    try {
      const cleaned = jsonString.replace(/,\s*([}\]])/g, "$1");
      const data = JSON.parse(cleaned);
      return { success: true, data };
    } catch {
      // Return clear error without partial save
    }

    return {
      success: false,
      error: `${origError} (content length: ${jsonString.length} characters)`,
    };
  }
}

/**
 * Normalizes stringified subfields from structured output into valid objects for Zod validation.
 */
function normalizeRawTestCase(item: unknown): unknown {
  if (!item || typeof item !== "object") return item;
  const tc = { ...(item as Record<string, unknown>) };

  if (typeof tc.method === "string") tc.method = tc.method.trim().toUpperCase();
  if (typeof tc.expectedStatus === "string") tc.expectedStatus = parseInt(tc.expectedStatus, 10);
  if (typeof tc.category === "string") {
    const c = tc.category.toLowerCase().replace(/[^a-z]/g, "");
    const map: Record<string, string> = {
      functional: "Functional",
      validation: "Validation",
      edgecase: "Edge Case",
      edge: "Edge Case",
      authentication: "Authentication",
      authn: "Authentication",
      authorization: "Authorization",
      authz: "Authorization",
    };
    if (map[c]) tc.category = map[c];
  }
  for (const k of ["description", "expectedBehavior", "reasoning", "name"] as const) {
    if (tc[k] == null || tc[k] === "") tc[k] = k === "name" ? "Unnamed test" : "N/A";
  }

  if (tc.requestData && typeof tc.requestData === "object") {
    const rd = { ...(tc.requestData as Record<string, unknown>) };

    // Normalize headers
    if (typeof rd.headers === "string") {
      const trimmed = rd.headers.trim();
      if (!trimmed || trimmed === "null" || trimmed === "{}") {
        rd.headers = {};
      } else {
        try {
          const parsed = JSON.parse(trimmed);
          rd.headers = typeof parsed === "object" && parsed !== null ? parsed : {};
        } catch {
          rd.headers = {};
        }
      }
    }

    // Normalize request body
    if (typeof rd.body === "string") {
      const trimmed = rd.body.trim();
      if (!trimmed || trimmed === "null") {
        rd.body = null;
      } else if (
        (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
        (trimmed.startsWith("[") && trimmed.endsWith("]"))
      ) {
        try {
          rd.body = JSON.parse(trimmed);
        } catch {
          // Keep as string if parsing fails
        }
      }
    }

    // Normalize queryParams
    if (typeof rd.queryParams === "string") {
      const trimmed = rd.queryParams.trim();
      if (!trimmed || trimmed === "null" || trimmed === "{}") {
        rd.queryParams = {};
      } else {
        try {
          const parsed = JSON.parse(trimmed);
          rd.queryParams = typeof parsed === "object" && parsed !== null ? parsed : {};
        } catch {
          rd.queryParams = {};
        }
      }
    }

    // Normalize pathParams
    if (typeof rd.pathParams === "string") {
      const trimmed = rd.pathParams.trim();
      if (!trimmed || trimmed === "null" || trimmed === "{}") {
        rd.pathParams = {};
      } else {
        try {
          const parsed = JSON.parse(trimmed);
          rd.pathParams = typeof parsed === "object" && parsed !== null ? parsed : {};
        } catch {
          rd.pathParams = {};
        }
      }
    }

    // Zod expects string values in header/param records; coerce numbers/booleans
    for (const key of ["headers", "queryParams", "pathParams"] as const) {
      const rec = rd[key];
      if (rec && typeof rec === "object" && !Array.isArray(rec)) {
        rd[key] = Object.fromEntries(
          Object.entries(rec as Record<string, unknown>).map(([k, v]) => [
            k,
            typeof v === "string" ? v : v == null ? "" : typeof v === "object" ? JSON.stringify(v) : String(v),
          ])
        );
      } else if (rec != null) {
        rd[key] = {};
      }
    }

    tc.requestData = rd;
  }

  return tc;
}


function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err ?? "");
}

export function isQuotaError(err: unknown): boolean {
  const m = errorText(err);
  return /429|RESOURCE_EXHAUSTED|quota|Too Many Requests/i.test(m);
}

export function isModelUnavailableError(err: unknown): boolean {
  return /404|not found|no longer available|not supported/i.test(errorText(err));
}

function isTransientError(err: unknown): boolean {
  return /503|500|overloaded|UNAVAILABLE|ECONNRESET|fetch failed/i.test(errorText(err));
}

function describeAiError(err: unknown): string {
  const m = errorText(err);
  if (isQuotaError(m)) {
    const retry = m.match(/retry in ([0-9hms.]+)/i)?.[1];
    return `Gemini API quota exceeded (free-tier daily limit reached on all configured models)${
      retry ? `; quota resets in about ${retry.replace(/\.\d+/, "")}` : ""
    }. Enable billing on your Google AI key, use a different AI_API_KEY, or set AI_FALLBACK_MODELS to models with remaining quota.`;
  }
  return m.split("\n")[0].slice(0, 300) || "AI generation failed.";
}

/** Primary model first, then comma-separated AI_FALLBACK_MODELS (each model has its own quota). */
export function getModelChain(primary: string): string[] {
  const extra = (process.env.AI_FALLBACK_MODELS || "gemini-3.5-flash-lite,gemini-flash-lite-latest")
    .split(",")
    .map((m) => m.trim())
    .filter(Boolean);
  return Array.from(new Set([primary, ...extra]));
}

async function callModel(
  client: ReturnType<typeof getGeminiClient>["client"],
  model: string,
  systemInstruction: string,
  prompt: string,
  structured: boolean
) {
  const generationConfig: Record<string, unknown> = {
    responseMimeType: "application/json",
    maxOutputTokens: 16384,
    temperature: 0.2,
  };
  if (structured) {
    generationConfig.responseSchema = geminiTestSuiteResponseSchema;
    // Disable "thinking" only on 2.5 models (newer models reject thinkingBudget: 0 with a 400)
    if (/gemini-2\.5/.test(model)) generationConfig.thinkingConfig = { thinkingBudget: 0 };
  }
  const m = client.getGenerativeModel({
    model,
    generationConfig: generationConfig as never,
    systemInstruction,
  });
  return m.generateContent(prompt);
}

/** Run async tasks with a concurrency limit, preserving order. */
async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T, i: number) => Promise<R>): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (next < items.length) {
        const i = next++;
        results[i] = await fn(items[i], i);
      }
    })
  );
  return results;
}

export type SingleBatchGenerationResult =
  | { success: true; testCases: GeneratedTestCase[]; warnings: string[] }
  | {
      success: false;
      error: string;
      testCases: GeneratedTestCase[];
      warnings: string[];
      rateLimited?: boolean;
      retryAfterMs?: number;
      retryable?: boolean;
    };

/**
 * Generates and strictly validates test cases for a single bounded batch of endpoints.
 * Surfaces rate-limit / Retry-After metadata so queued serverless workers can back off cleanly.
 */
export async function generateBatch(
  batchEndpoints: NormalizedEndpoint[],
  options: GenerateTestCasesOptions,
  batchIndex: number,
  totalBatches: number
): Promise<SingleBatchGenerationResult> {
  const { client, modelName } = getGeminiClient();

  const { systemInstruction, userPrompt } = buildSafeOpenApiTestGenPrompt({
    endpoints: batchEndpoints,
    apiTitle: options.apiTitle,
    apiVersion: options.apiVersion,
    baseUrl: options.baseUrl,
    batchIndex,
    totalBatches,
  });

  // Quota-aware generation: never burn extra requests on 429s; rotate to other models instead.
  const modelChain = getModelChain(modelName);
  let response;
  let usedModel = modelName;
  let usedStructuredSchema = true;
  let lastError: unknown;

  for (const candidateModel of modelChain) {
    try {
      response = await callModel(client, candidateModel, systemInstruction, userPrompt, true);
      usedModel = candidateModel;
      usedStructuredSchema = true;
      break;
    } catch (err) {
      lastError = err;
      if (isQuotaError(err) || isModelUnavailableError(err)) {
        console.warn(`[AI Test Gen] ${candidateModel} unavailable (quota/404); trying next model.`);
        continue;
      }
      if (isTransientError(err)) {
        if (options.disableInlineBackoffSleep) {
          return {
            success: false,
            testCases: [],
            warnings: [],
            error: describeAiError(err),
            retryAfterMs: parseRetryAfterMs(err) ?? undefined,
            retryable: true,
          };
        }
        await new Promise((r) => setTimeout(r, 1500));
      }
      // Non-quota failure (e.g. schema unsupported): one retry without schema on the same model
      try {
        response = await callModel(client, candidateModel, systemInstruction, userPrompt, false);
        usedModel = candidateModel;
        usedStructuredSchema = false;
        break;
      } catch (err2) {
        lastError = err2;
        if (isQuotaError(err2) || isModelUnavailableError(err2)) continue;
        return {
          success: false,
          testCases: [],
          warnings: [],
          error: describeAiError(err2),
          rateLimited: isQuotaError(err2),
          retryAfterMs: parseRetryAfterMs(err2) ?? undefined,
          retryable: isQuotaError(err2) || isTransientError(err2),
        };
      }
    }
  }

  if (!response) {
    return {
      success: false,
      testCases: [],
      warnings: [],
      error: describeAiError(lastError),
      rateLimited: isQuotaError(lastError),
      retryAfterMs: parseRetryAfterMs(lastError) ?? undefined,
      retryable: isQuotaError(lastError) || isTransientError(lastError),
    };
  }

  // Safe diagnostics
  const candidate = response.response.candidates?.[0];
  const finishReason = candidate?.finishReason;
  const responseText = response.response.text();

  console.log(
    `[AI Test Gen] Batch ${batchIndex + 1}/${totalBatches}: model=${usedModel}, endpoints=${batchEndpoints.length}, finishReason=${finishReason || "unknown"}, length=${responseText?.length || 0}, structuredSchema=${usedStructuredSchema}`
  );

  if (finishReason === "MAX_TOKENS") {
    return {
      success: false,
      testCases: [],
      warnings: [],
      error: `Gemini response exceeded maximum output token limits and was truncated (length: ${responseText.length} chars). Try reducing endpoints or configuring smaller batches.`,
    };
  }

  if (finishReason === "SAFETY") {
    return {
      success: false,
      testCases: [],
      warnings: [],
      error: "Gemini response was blocked by safety filters.",
    };
  }

  if (!responseText || responseText.trim() === "") {
    return {
      success: false,
      testCases: [],
      warnings: [],
      error: "Gemini returned an empty response.",
      retryable: true,
    };
  }

  // Controlled extraction and parsing
  const extractedJson = extractJsonFromText(responseText);
  const parseResult = safeParseJson(extractedJson);

  if (!parseResult.success) {
    return {
      success: false,
      testCases: [],
      warnings: [],
      error: `Failed to parse AI JSON response: ${parseResult.error}`,
      retryable: true,
    };
  }

  const parsedRaw = parseResult.data;
  let rawList: unknown[] = [];

  if (Array.isArray(parsedRaw)) {
    rawList = parsedRaw;
  } else if (
    parsedRaw &&
    typeof parsedRaw === "object" &&
    "testCases" in parsedRaw &&
    Array.isArray((parsedRaw as { testCases: unknown[] }).testCases)
  ) {
    rawList = (parsedRaw as { testCases: unknown[] }).testCases;
  } else {
    const suiteCheck = GeneratedTestSuiteSchema.safeParse(parsedRaw);
    if (suiteCheck.success) {
      rawList = suiteCheck.data.testCases;
    } else {
      return {
        success: false,
        testCases: [],
        warnings: [],
        error: "AI response did not contain a 'testCases' array.",
      };
    }
  }

  // Validate each item with Zod + prompt-injection allowlist containment
  const validatedCases: GeneratedTestCase[] = [];
  const warnings: string[] = [];

  for (let i = 0; i < rawList.length; i++) {
    const normalized = normalizeRawTestCase(rawList[i]);
    const zodResult = GeneratedTestCaseSchema.safeParse(normalized);
    if (zodResult.success) {
      const allowCheck = validateTestCaseAgainstBatchAllowlist(
        zodResult.data,
        batchEndpoints
      );
      if (allowCheck.allowed) {
        validatedCases.push(allowCheck.sanitized);
      } else {
        warnings.push(
          `Batch ${batchIndex + 1} item #${i + 1} blocked by allowlist: ${allowCheck.reason}`
        );
      }
    } else {
      const msgs = zodResult.error.issues
        .map((iss) => `${iss.path.join(".")}: ${iss.message}`)
        .join("; ");
      warnings.push(`Batch ${batchIndex + 1} item #${i + 1} skipped: ${msgs}`);
    }
  }

  if (validatedCases.length === 0) {
    return {
      success: false,
      testCases: [],
      warnings,
      error: `All ${rawList.length} generated test cases failed validation. ${warnings.slice(0, 2).join(" | ")}`,
    };
  }

  return {
    success: true,
    testCases: validatedCases,
    warnings,
  };
}

/**
 * Generates structured, comprehensive test cases using Google Gemini from normalized OpenAPI endpoints.
 * Batches endpoints into small groups (default 3 endpoints per batch) to guarantee output stays
 * well under token limits, uses structured output schemas, and strictly validates all test cases with Zod.
 */
export async function generateTestCasesFromEndpoints(
  endpoints: NormalizedEndpoint[],
  options: GenerateTestCasesOptions = {}
): Promise<GenerationResult> {
  if (!endpoints || endpoints.length === 0) {
    return {
      success: false,
      testCases: [],
      totalGenerated: 0,
      warnings: [],
      error: "No endpoints provided for test case generation.",
    };
  }

  // Limit endpoints if requested
  const targetEndpoints = options.maxEndpoints
    ? endpoints.slice(0, options.maxEndpoints)
    : endpoints;

  // Batch endpoints (3 endpoints per batch is optimal for token headroom and depth)
  const batchSize = Math.max(1, options.batchSize || 8);
  const batches: NormalizedEndpoint[][] = [];
  for (let i = 0; i < targetEndpoints.length; i += batchSize) {
    batches.push(targetEndpoints.slice(i, i + batchSize));
  }

  const allTestCases: GeneratedTestCase[] = [];
  const allWarnings: string[] = [];

  const results = await mapLimit(batches, 3, (batch, b) =>
    generateBatch(batch, options, b, batches.length)
  );

  for (const batchResult of results) {
    if (!batchResult.success) {
      // Do not save partial test cases if a batch completely fails
      return {
        success: false,
        testCases: [],
        totalGenerated: 0,
        warnings: allWarnings,
        error: batchResult.error,
      };
    }
    allTestCases.push(...batchResult.testCases);
    allWarnings.push(...batchResult.warnings);
  }

  return {
    success: true,
    testCases: allTestCases,
    totalGenerated: allTestCases.length,
    warnings: allWarnings,
  };
}
