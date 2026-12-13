import {
  AI_ADVISORY_NOTICE,
  AiConfidenceLevel,
  AiErrorCode,
  AiEvidenceCatalogEntry,
  AiFailureAnalysisOutput,
  AiFailureCategory,
  AiObservedEvidenceReference,
  AiProviderResponse,
} from "../types/ai";
import { containsSensitiveOrInjectionPattern } from "./ai-redactor";

export const MAX_AI_RAW_RESPONSE_JSON_BYTES = 64 * 1024;
export const MAX_AI_RESPONSE_DEPTH = 4;
export const MAX_SUMMARY_CHARS = 600;
export const MAX_ARRAY_ITEM_CHARS = 300;
export const MAX_EVIDENCE_ID_CHARS = 64;
export const MAX_CITED_EVIDENCE_ITEMS = 12;
export const MAX_CAUSES_ITEMS = 6;
export const MAX_FIXES_ITEMS = 6;
export const MAX_VERIFICATION_ITEMS = 6;
export const MAX_LIMITATION_ITEMS = 6;

export const AI_FAILURE_CATEGORIES: readonly AiFailureCategory[] = [
  "Request Configuration",
  "Authentication / Authorization",
  "Validation",
  "Server Error",
  "Network / Timeout",
  "Unexpected Response",
  "Unknown Cause",
] as const;

export const AI_CONFIDENCE_LEVELS: readonly AiConfidenceLevel[] = [
  "LOW",
  "MEDIUM",
  "HIGH",
] as const;

const CATEGORY_SET: ReadonlySet<string> = new Set(AI_FAILURE_CATEGORIES);
const CONFIDENCE_SET: ReadonlySet<string> = new Set(AI_CONFIDENCE_LEVELS);

const ALLOWED_RESPONSE_KEYS: ReadonlySet<string> = new Set([
  "summary",
  "citedEvidenceIds",
  "possibleCauses",
  "category",
  "confidence",
  "recommendedFixes",
  "verificationSteps",
  "limitations",
]);

const UNSAFE_PROTO_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const CONTROL_CHAR_EXCEPT_NEWLINE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;

const OUTPUT_SECRET_OR_CREDENTIAL_PATTERNS: readonly RegExp[] = [
  /\bAIza[0-9A-Za-z_-]{20,}\b/,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/i,
  /\bBasic\s+[A-Za-z0-9+/=]{8,}/i,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{4,})?/,
  /\bsk-(?:live-|proj-)?[A-Za-z0-9_-]{16,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/,
  /-----BEGIN\s+[A-Z0-9\s]*PRIVATE\s+KEY-----/i,
  /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|mssql|amqp):\/\/[^\s]+/i,
  /https?:\/\/[^\s/@:]+:[^\s/@]+@/i,
  /\b(?:x-goog-api-key|api[-_]?key|client_secret|access_token|refresh_token|password|passwd|private_key)\s*[:=]\s*[^\s,;]{4,}/i,
];

const ACTIVE_HTML_OR_SCRIPT_PATTERNS: readonly RegExp[] = [
  /<\s*\/?\s*(?:script|iframe|object|embed|svg|style|img|link|meta|form|base)\b/i,
  /\bon(?:load|error|click|mouseover|focus|blur|submit|input)\s*=/i,
  /\b(?:javascript|vbscript)\s*:/i,
  /\bdata\s*:\s*text\/html/i,
  /<\/?UNTRUSTED_DIAGNOSTIC_CONTEXT>/i,
];

/**
 * Gemini v1beta structured JSON Schema derived strictly from Reqly's advisory contract.
 * Excludes JSON Schema keywords unsupported by Gemini's OpenAPI subset (e.g. additionalProperties);
 * exact key enforcement runs deterministically on the extension host.
 */
export const AI_RESPONSE_JSON_SCHEMA: Record<string, unknown> = {
  type: "OBJECT",
  properties: {
    summary: { type: "STRING" },
    citedEvidenceIds: {
      type: "ARRAY",
      items: { type: "STRING" },
    },
    possibleCauses: {
      type: "ARRAY",
      items: { type: "STRING" },
    },
    category: {
      type: "STRING",
      enum: [...AI_FAILURE_CATEGORIES],
    },
    confidence: {
      type: "STRING",
      enum: [...AI_CONFIDENCE_LEVELS],
    },
    recommendedFixes: {
      type: "ARRAY",
      items: { type: "STRING" },
    },
    verificationSteps: {
      type: "ARRAY",
      items: { type: "STRING" },
    },
    limitations: {
      type: "ARRAY",
      items: { type: "STRING" },
    },
  },
  required: [
    "summary",
    "citedEvidenceIds",
    "possibleCauses",
    "category",
    "confidence",
    "recommendedFixes",
    "verificationSteps",
    "limitations",
  ],
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function checkTextSafety(
  raw: unknown,
  label: string,
  maxLength: number
): { ok: true; text: string } | { ok: false; reason: string } {
  if (typeof raw !== "string") {
    return { ok: false, reason: `${label} must be a string.` };
  }
  const normalized = raw.replace(/\r\n/g, "\n").trim();
  if (!normalized) {
    return { ok: false, reason: `${label} cannot be empty.` };
  }
  if (normalized.length > maxLength) {
    return {
      ok: false,
      reason: `${label} exceeded the ${maxLength}-character limit.`,
    };
  }
  if (CONTROL_CHAR_EXCEPT_NEWLINE.test(normalized)) {
    return {
      ok: false,
      reason: `${label} contains unsafe control characters.`,
    };
  }
  if (
    ACTIVE_HTML_OR_SCRIPT_PATTERNS.some((pat) => pat.test(normalized))
  ) {
    return {
      ok: false,
      reason: `${label} contains disallowed HTML or script-like content.`,
    };
  }
  if (
    OUTPUT_SECRET_OR_CREDENTIAL_PATTERNS.some((pat) => pat.test(normalized)) ||
    containsSensitiveOrInjectionPattern(normalized)
  ) {
    return {
      ok: false,
      reason: `${label} contained sensitive-looking credential or internal-path patterns and was blocked.`,
    };
  }
  return { ok: true, text: normalized };
}

function validateStringList(
  raw: unknown,
  label: string,
  minItems: number,
  maxItems: number,
  maxItemChars: number
): { ok: true; items: string[] } | { ok: false; reason: string } {
  if (!Array.isArray(raw)) {
    return { ok: false, reason: `${label} must be an array.` };
  }
  if (raw.length < minItems || raw.length > maxItems) {
    return {
      ok: false,
      reason: `${label} must contain between ${minItems} and ${maxItems} entries.`,
    };
  }
  const clean: string[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    if (!(i in raw)) {
      return { ok: false, reason: `${label} cannot be a sparse array.` };
    }
    const textCheck = checkTextSafety(raw[i], `${label}[${i}]`, maxItemChars);
    if (!textCheck.ok) {
      return textCheck;
    }
    clean.push(textCheck.text);
  }
  return { ok: true, items: clean };
}

function inspectRawGraphSafety(raw: unknown): string | null {
  const seen = new WeakSet<object>();
  const walk = (node: unknown, depth: number): string | null => {
    if (depth > MAX_AI_RESPONSE_DEPTH) {
      return "AI JSON response exceeded maximum allowed nesting depth.";
    }
    if (
      node === null ||
      typeof node === "string" ||
      typeof node === "boolean"
    ) {
      return null;
    }
    if (typeof node === "number") {
      return Number.isFinite(node)
        ? null
        : "Non-finite number in AI response.";
    }
    if (Array.isArray(node)) {
      if (seen.has(node)) return "Circular reference in AI response.";
      seen.add(node);
      for (let i = 0; i < node.length; i += 1) {
        if (!(i in node)) return "Sparse array rejected in AI response.";
        const err = walk(node[i], depth + 1);
        if (err) return err;
      }
      return null;
    }
    if (typeof node === "object") {
      if (!isPlainObject(node)) {
        return "Non-plain object rejected in AI response.";
      }
      if (seen.has(node)) return "Circular reference in AI response.";
      seen.add(node);
      for (const k of Object.getOwnPropertyNames(node)) {
        if (UNSAFE_PROTO_KEYS.has(k)) {
          return `Prototype-sensitive key "${k}" rejected in AI response.`;
        }
        const err = walk((node as Record<string, unknown>)[k], depth + 1);
        if (err) return err;
      }
      return null;
    }
    return "Unsupported value type in AI response.";
  };

  return walk(raw, 0);
}

/**
 * Strictly validates Gemini's structured JSON output and resolves evidence references
 * exclusively against the host-generated `evidenceCatalog`. Never logs or echoes raw provider output.
 */
export function validateAiModelResponse(
  providerResponse: AiProviderResponse,
  evidenceCatalog: readonly AiEvidenceCatalogEntry[]
):
  | { ok: true; output: AiFailureAnalysisOutput }
  | { ok: false; code: AiErrorCode; message: string } {
  if (!providerResponse || typeof providerResponse !== "object") {
    return {
      ok: false,
      code: "AI_INVALID_RESPONSE",
      message: "AI provider returned an empty or malformed response object.",
    };
  }

  if (
    providerResponse.finishReason !== undefined &&
    providerResponse.finishReason !== "STOP"
  ) {
    return {
      ok: false,
      code: "AI_INVALID_RESPONSE",
      message:
        "Gemini generation did not finish cleanly (blocked, safety-filtered, or truncated by token limit).",
    };
  }

  const untrimmedText =
    typeof providerResponse.text === "string" ? providerResponse.text : "";
  if (Buffer.byteLength(untrimmedText, "utf8") > MAX_AI_RAW_RESPONSE_JSON_BYTES) {
    return {
      ok: false,
      code: "AI_RESPONSE_TOO_LARGE",
      message: "Gemini advisory JSON exceeded the 64 KiB validation limit.",
    };
  }

  const rawText = untrimmedText.trim();
  if (!rawText) {
    return {
      ok: false,
      code: "AI_INVALID_RESPONSE",
      message: "Gemini returned an empty advisory response.",
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return {
      ok: false,
      code: "AI_INVALID_RESPONSE",
      message: "Gemini did not return valid structured JSON.",
    };
  }

  const graphErr = inspectRawGraphSafety(parsed);
  if (graphErr) {
    return {
      ok: false,
      code: "AI_INVALID_RESPONSE",
      message: graphErr,
    };
  }

  if (!isPlainObject(parsed)) {
    return {
      ok: false,
      code: "AI_INVALID_RESPONSE",
      message: "Structured AI output root must be a plain JSON object.",
    };
  }

  const ownKeys = Object.getOwnPropertyNames(parsed);
  for (const key of ownKeys) {
    if (!ALLOWED_RESPONSE_KEYS.has(key)) {
      return {
        ok: false,
        code: "AI_INVALID_RESPONSE",
        message: `Structured AI output contained an unexpected property "${key}".`,
      };
    }
  }
  for (const reqKey of ALLOWED_RESPONSE_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(parsed, reqKey)) {
      return {
        ok: false,
        code: "AI_INVALID_RESPONSE",
        message: `Structured AI output is missing required field "${reqKey}".`,
      };
    }
  }

  const summaryCheck = checkTextSafety(
    parsed.summary,
    "summary",
    MAX_SUMMARY_CHARS
  );
  if (!summaryCheck.ok) {
    return {
      ok: false,
      code: "AI_INVALID_RESPONSE",
      message: summaryCheck.reason,
    };
  }

  if (typeof parsed.category !== "string" || !CATEGORY_SET.has(parsed.category)) {
    return {
      ok: false,
      code: "AI_INVALID_RESPONSE",
      message: "Structured AI output contained an unsupported failure category.",
    };
  }

  if (
    typeof parsed.confidence !== "string" ||
    !CONFIDENCE_SET.has(parsed.confidence)
  ) {
    return {
      ok: false,
      code: "AI_INVALID_RESPONSE",
      message: "Structured AI output contained an unsupported confidence level.",
    };
  }

  const citedIdsCheck = validateStringList(
    parsed.citedEvidenceIds,
    "citedEvidenceIds",
    1,
    MAX_CITED_EVIDENCE_ITEMS,
    MAX_EVIDENCE_ID_CHARS
  );
  if (!citedIdsCheck.ok) {
    return {
      ok: false,
      code: "AI_INVALID_EVIDENCE_REF",
      message: citedIdsCheck.reason,
    };
  }

  const catalogById = new Map<string, AiEvidenceCatalogEntry>();
  for (const entry of evidenceCatalog) {
    catalogById.set(entry.evidenceId, entry);
  }

  const resolvedEvidence: AiObservedEvidenceReference[] = [];
  const seenCitedIds = new Set<string>();
  for (const evId of citedIdsCheck.items) {
    if (seenCitedIds.has(evId)) {
      continue;
    }
    const matched = catalogById.get(evId);
    if (!matched) {
      return {
        ok: false,
        code: "AI_INVALID_EVIDENCE_REF",
        message:
          "AI output referenced an unknown, fabricated, or truncated evidence identifier.",
      };
    }
    seenCitedIds.add(evId);
    // Copy host-owned deterministic metadata only; never trust AI-rewritten facts
    resolvedEvidence.push({
      evidenceId: matched.evidenceId,
      sourceKind: matched.sourceKind,
      code: matched.code,
      summary: matched.summary,
    });
  }

  const causesCheck = validateStringList(
    parsed.possibleCauses,
    "possibleCauses",
    1,
    MAX_CAUSES_ITEMS,
    MAX_ARRAY_ITEM_CHARS
  );
  if (!causesCheck.ok) {
    return {
      ok: false,
      code: "AI_INVALID_RESPONSE",
      message: causesCheck.reason,
    };
  }

  const fixesCheck = validateStringList(
    parsed.recommendedFixes,
    "recommendedFixes",
    0,
    MAX_FIXES_ITEMS,
    MAX_ARRAY_ITEM_CHARS
  );
  if (!fixesCheck.ok) {
    return {
      ok: false,
      code: "AI_INVALID_RESPONSE",
      message: fixesCheck.reason,
    };
  }

  const stepsCheck = validateStringList(
    parsed.verificationSteps,
    "verificationSteps",
    1,
    MAX_VERIFICATION_ITEMS,
    MAX_ARRAY_ITEM_CHARS
  );
  if (!stepsCheck.ok) {
    return {
      ok: false,
      code: "AI_INVALID_RESPONSE",
      message: stepsCheck.reason,
    };
  }

  const limitsCheck = validateStringList(
    parsed.limitations,
    "limitations",
    0,
    MAX_LIMITATION_ITEMS,
    MAX_ARRAY_ITEM_CHARS
  );
  if (!limitsCheck.ok) {
    return {
      ok: false,
      code: "AI_INVALID_RESPONSE",
      message: limitsCheck.reason,
    };
  }

  return {
    ok: true,
    output: {
      summary: summaryCheck.text,
      observedEvidence: resolvedEvidence,
      possibleCauses: causesCheck.items,
      category: parsed.category as AiFailureCategory,
      confidence: parsed.confidence as AiConfidenceLevel,
      recommendedFixes: fixesCheck.items,
      verificationSteps: stepsCheck.items,
      limitations: limitsCheck.items,
      // Always force fixed host advisory notice regardless of model output
      advisoryNotice: AI_ADVISORY_NOTICE,
    },
  };
}
