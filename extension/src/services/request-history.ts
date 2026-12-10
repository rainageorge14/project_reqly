import * as http from "node:http";
import {
  HTTP_METHODS,
  HttpMethod,
  RequestHistoryEntry,
} from "../types/api";
import {
  computeWorkspaceScopeDigest,
  sanitizeErrorMessage,
} from "./auth-resolver";

export const REQUEST_HISTORY_SCHEMA_VERSION = 1;
export const DEFAULT_MAX_HISTORY_ENTRIES = 100;
export const MANUAL_REQUEST_HISTORY_LABEL = "[Manual request]";

const HTTP_METHOD_SET: ReadonlySet<string> = new Set(HTTP_METHODS);

/**
 * Storage abstraction satisfied by `WorkspaceStorageService` without coupling
 * history logic directly to `vscode` APIs in standalone unit tests.
 */
export interface HistoryStorageBackend {
  readJsonFile<T>(relativeName: string): Promise<T | undefined>;
  writeJsonFile(relativeName: string, data: unknown): Promise<void>;
}

interface StoredHistoryDocument {
  schemaVersion: number;
  workspaceId: string;
  entries: RequestHistoryEntry[];
}

export interface RecordHistoryInput {
  id: string;
  timestamp?: string;
  method: HttpMethod;
  /**
   * Prefer endpoint template path (e.g. `http://localhost:3000/api/users/{id}`)
   * rather than resolved path values which may contain sensitive identifiers.
   */
  sanitizedTemplateUrl: string;
  hasTrustedTemplate?: boolean;
  endpointId?: string;
  status: number | null;
  statusText: string;
  latencyMs: number | null;
  sizeBytes: number | null;
  error?: string;
  hadAuth: boolean;
  headersRedacted: number;
  queryParamsRedacted: number;
  sensitiveValues?: readonly string[];
}

/**
 * Maps numeric HTTP status codes to standard canonical RFC reason phrases so
 * arbitrary server-controlled `statusMessage` strings can never inject secrets
 * into persistent request history.
 */
export function sanitizeHistoryStatusText(
  status: number | null,
  rawStatusText: string
): string {
  if (typeof status === "number" && Number.isInteger(status)) {
    return http.STATUS_CODES[status] || `HTTP ${status}`;
  }
  const safeCode = (rawStatusText || "ERROR")
    .replace(/[^A-Z0-9_ -]/gi, "")
    .trim()
    .slice(0, 64);
  return safeCode || "ERROR";
}

/**
 * Strips credentials, query strings, and URL fragments. When no trusted
 * catalog template exists (`hasTrustedTemplate === false`), replaces the raw
 * manually entered path with the conservative `[Manual request]` label so
 * path-embedded identifiers or tokens are never persisted.
 */
export function sanitizeHistoryTargetUrl(
  urlOrTemplate: string,
  hasTrustedTemplate = true
): string {
  const trimmed = (urlOrTemplate || "").trim();
  if (!trimmed) {
    return hasTrustedTemplate
      ? "http://localhost:3000/"
      : `http://localhost:3000/${MANUAL_REQUEST_HISTORY_LABEL}`;
  }

  try {
    const parsed = new URL(trimmed);
    if (!hasTrustedTemplate) {
      return `${parsed.origin}/${MANUAL_REQUEST_HISTORY_LABEL}`;
    }
    const decodedPath = parsed.pathname
      .replace(/%7B/gi, "{")
      .replace(/%7D/gi, "}");
    return `${parsed.origin}${decodedPath || "/"}`;
  } catch {
    if (!hasTrustedTemplate) {
      return MANUAL_REQUEST_HISTORY_LABEL;
    }
    return trimmed
      .replace(/(https?:\/\/)([^\s/@]+):([^\s/@]+)@/gi, "$1")
      .split("?")[0]
      .split("#")[0];
  }
}

function isValidHistoryEntry(value: unknown): value is RequestHistoryEntry {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  if (
    typeof obj.id !== "string" ||
    !obj.id ||
    typeof obj.timestamp !== "string" ||
    typeof obj.method !== "string" ||
    !HTTP_METHOD_SET.has(obj.method) ||
    typeof obj.url !== "string" ||
    !(obj.status === null || typeof obj.status === "number") ||
    typeof obj.statusText !== "string" ||
    !(obj.latencyMs === null || typeof obj.latencyMs === "number") ||
    !(obj.sizeBytes === null || typeof obj.sizeBytes === "number") ||
    !obj.redactedSummary ||
    typeof obj.redactedSummary !== "object"
  ) {
    return false;
  }

  const summary = obj.redactedSummary as Record<string, unknown>;
  return (
    typeof summary.hadAuth === "boolean" &&
    typeof summary.headersRedacted === "number" &&
    typeof summary.queryParamsRedacted === "number" &&
    summary.bodyOmitted === true
  );
}

function sanitizeStoredEntry(
  raw: RequestHistoryEntry
): RequestHistoryEntry {
  return {
    id: raw.id.slice(0, 128),
    timestamp: raw.timestamp,
    method: raw.method,
    url: sanitizeHistoryTargetUrl(
      raw.url,
      raw.url.includes(`/${MANUAL_REQUEST_HISTORY_LABEL}`) ? false : Boolean(raw.endpointId || raw.url.includes("{"))
    ),
    endpointId: typeof raw.endpointId === "string" ? raw.endpointId.slice(0, 256) : undefined,
    status: raw.status,
    statusText: sanitizeHistoryStatusText(raw.status, raw.statusText),
    latencyMs: raw.latencyMs,
    sizeBytes: raw.sizeBytes,
    error:
      typeof raw.error === "string"
        ? sanitizeErrorMessage(raw.error).slice(0, 256)
        : undefined,
    redactedSummary: {
      hadAuth: raw.redactedSummary.hadAuth,
      headersRedacted: Math.max(0, Math.floor(raw.redactedSummary.headersRedacted)),
      queryParamsRedacted: Math.max(0, Math.floor(raw.redactedSummary.queryParamsRedacted)),
      bodyOmitted: true,
    },
  };
}

/**
 * Manages workspace-isolated, strictly sanitized HTTP request history in
 * extension-managed local storage (`WorkspaceStorageService`).
 */
export class RequestHistoryService {
  private readonly writeQueues = new Map<string, Promise<unknown>>();
  private readonly maxEntries: number;

  constructor(
    private readonly storage: HistoryStorageBackend,
    options?: { maxEntries?: number }
  ) {
    this.maxEntries =
      options?.maxEntries && options.maxEntries > 0
        ? Math.floor(options.maxEntries)
        : DEFAULT_MAX_HISTORY_ENTRIES;
  }

  private getStorageFilename(workspaceId: string): string {
    const digest = computeWorkspaceScopeDigest(workspaceId);
    return `request-history-${digest}.json`;
  }

  private enqueue<T>(workspaceId: string, operation: () => Promise<T>): Promise<T> {
    const key = this.getStorageFilename(workspaceId);
    const previous = this.writeQueues.get(key) ?? Promise.resolve();
    const next = previous.then(operation, operation);
    const tracked = next.then(
      () => undefined,
      () => undefined
    );
    this.writeQueues.set(key, tracked);
    return next;
  }

  private async readNormalizedEntries(workspaceId: string): Promise<RequestHistoryEntry[]> {
    const fileName = this.getStorageFilename(workspaceId);
    let rawDoc: unknown;
    try {
      rawDoc = await this.storage.readJsonFile<unknown>(fileName);
    } catch {
      return [];
    }

    if (!rawDoc || typeof rawDoc !== "object" || Array.isArray(rawDoc)) {
      return [];
    }

    const doc = rawDoc as Partial<StoredHistoryDocument>;
    if (
      doc.schemaVersion !== REQUEST_HISTORY_SCHEMA_VERSION ||
      !Array.isArray(doc.entries)
    ) {
      return [];
    }

    const clean: RequestHistoryEntry[] = [];
    for (const item of doc.entries) {
      if (isValidHistoryEntry(item)) {
        clean.push(sanitizeStoredEntry(item));
      }
      if (clean.length >= this.maxEntries) {
        break;
      }
    }
    return clean;
  }

  public async loadHistory(workspaceId: string): Promise<RequestHistoryEntry[]> {
    return this.enqueue(workspaceId, () => this.readNormalizedEntries(workspaceId));
  }

  public async recordEntry(
    workspaceId: string,
    input: RecordHistoryInput
  ): Promise<{ saved: boolean; entries: RequestHistoryEntry[] }> {
    return this.enqueue(workspaceId, async () => {
      const existing = await this.readNormalizedEntries(workspaceId);

      const entry: RequestHistoryEntry = {
        id: input.id.slice(0, 128),
        timestamp: input.timestamp ?? new Date().toISOString(),
        method: input.method,
        url: sanitizeHistoryTargetUrl(
          input.sanitizedTemplateUrl,
          input.hasTrustedTemplate ?? Boolean(input.endpointId)
        ),
        endpointId: input.endpointId,
        status: input.status,
        statusText: sanitizeHistoryStatusText(input.status, input.statusText),
        latencyMs: input.latencyMs,
        sizeBytes: input.sizeBytes,
        error: input.error
          ? sanitizeErrorMessage(input.error, input.sensitiveValues).slice(0, 256)
          : undefined,
        redactedSummary: {
          hadAuth: input.hadAuth,
          headersRedacted: Math.max(0, input.headersRedacted),
          queryParamsRedacted: Math.max(0, input.queryParamsRedacted),
          bodyOmitted: true,
        },
      };

      const updated = [entry, ...existing].slice(0, this.maxEntries);
      const doc: StoredHistoryDocument = {
        schemaVersion: REQUEST_HISTORY_SCHEMA_VERSION,
        workspaceId,
        entries: updated,
      };

      try {
        await this.storage.writeJsonFile(this.getStorageFilename(workspaceId), doc);
        return { saved: true, entries: updated };
      } catch {
        // History write failure must never break callers or drop HTTP responses
        return { saved: false, entries: updated };
      }
    });
  }

  public async clearHistory(workspaceId: string): Promise<void> {
    await this.enqueue(workspaceId, async () => {
      const emptyDoc: StoredHistoryDocument = {
        schemaVersion: REQUEST_HISTORY_SCHEMA_VERSION,
        workspaceId,
        entries: [],
      };
      await this.storage.writeJsonFile(
        this.getStorageFilename(workspaceId),
        emptyDoc
      );
    });
  }
}
