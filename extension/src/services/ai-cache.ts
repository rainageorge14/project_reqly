import { createHash } from "node:crypto";
import {
  AiAnalysisTargetKind,
  AiFailureAnalysisResult,
  AiProviderId,
} from "../types/ai";

export const MAX_AI_CACHE_ENTRIES = 25;
export const MAX_AI_CACHE_TOTAL_BYTES = 256 * 1024; // 256 KiB total serialized cache cap
export const MAX_AI_CACHE_TTL_MS = 15 * 60 * 1000; // 15 minutes max entry lifetime

export interface AiCacheKeyInput {
  workspaceScope: string;
  targetKind: AiAnalysisTargetKind;
  targetId: string;
  digestFingerprint: string;
  digestSchemaVersion: string;
  promptSchemaVersion: string;
  responseSchemaVersion: string;
  provider: AiProviderId;
  model: string;
  credentialRevision: string;
}

interface StoredAiCacheEntry {
  cacheKey: string;
  meta: AiCacheKeyInput;
  result: AiFailureAnalysisResult;
  sizeBytes: number;
  storedAtMs: number;
  expiresAtMs: number;
}

export interface AiCacheStats {
  entryCount: number;
  totalBytes: number;
  hitCount: number;
  missCount: number;
  evictionCount: number;
}

/**
 * Computes a deterministic cache key bound strictly to non-secret identifiers
 * (workspace scope, target identity, digest fingerprint, schema versions, provider,
 * model, and opaque host credential revision). Never uses raw credentials or key hashes.
 */
export function buildAiCacheKey(input: AiCacheKeyInput): string {
  const canonicalTuple = JSON.stringify([
    input.workspaceScope,
    input.targetKind,
    input.targetId,
    input.digestFingerprint,
    input.digestSchemaVersion,
    input.promptSchemaVersion,
    input.responseSchemaVersion,
    input.provider,
    input.model,
    input.credentialRevision,
  ]);
  return createHash("sha256").update(canonicalTuple).digest("hex");
}

function cloneResult(result: AiFailureAnalysisResult): AiFailureAnalysisResult {
  return JSON.parse(JSON.stringify(result)) as AiFailureAnalysisResult;
}

/**
 * Ephemeral in-memory LRU cache holding ONLY validated advisory AI analysis results.
 * Performs zero disk, WorkspaceStorage, workspaceState, or globalState persistence;
 * contents are discarded automatically when the extension host restarts or disposes.
 */
export class AiAnalysisCache {
  private readonly entries = new Map<string, StoredAiCacheEntry>();
  private totalBytes = 0;
  private hitCount = 0;
  private missCount = 0;
  private evictionCount = 0;

  constructor(
    private readonly options?: {
      maxEntries?: number;
      maxTotalBytes?: number;
      ttlMs?: number;
      nowFn?: () => number;
    }
  ) {}

  private now(): number {
    return this.options?.nowFn ? this.options.nowFn() : Date.now();
  }

  private get maxEntries(): number {
    return Math.max(1, this.options?.maxEntries ?? MAX_AI_CACHE_ENTRIES);
  }

  private get maxTotalBytes(): number {
    return Math.max(1024, this.options?.maxTotalBytes ?? MAX_AI_CACHE_TOTAL_BYTES);
  }

  private get ttlMs(): number {
    const requested = this.options?.ttlMs ?? MAX_AI_CACHE_TTL_MS;
    return Math.max(1_000, Math.min(MAX_AI_CACHE_TTL_MS, requested));
  }

  private pruneExpired(nowMs: number): void {
    for (const [key, entry] of this.entries.entries()) {
      if (nowMs >= entry.expiresAtMs) {
        this.entries.delete(key);
        this.totalBytes = Math.max(0, this.totalBytes - entry.sizeBytes);
      }
    }
  }

  public get(
    keyInput: AiCacheKeyInput,
    context: { isWorkspaceTrusted: boolean; nowMs?: number }
  ): AiFailureAnalysisResult | undefined {
    const nowMs = context.nowMs ?? this.now();
    this.pruneExpired(nowMs);

    // Do not return cached results inside an untrusted workspace
    if (!context.isWorkspaceTrusted) {
      this.missCount += 1;
      return undefined;
    }

    const cacheKey = buildAiCacheKey(keyInput);
    const existing = this.entries.get(cacheKey);
    if (!existing) {
      this.missCount += 1;
      return undefined;
    }

    if (nowMs >= existing.expiresAtMs) {
      this.entries.delete(cacheKey);
      this.totalBytes = Math.max(0, this.totalBytes - existing.sizeBytes);
      this.missCount += 1;
      return undefined;
    }

    // Refresh LRU order (delete & re-insert at end)
    this.entries.delete(cacheKey);
    this.entries.set(cacheKey, existing);
    this.hitCount += 1;

    const copy = cloneResult(existing.result);
    copy.cached = true;
    return copy;
  }

  public set(
    keyInput: AiCacheKeyInput,
    result: AiFailureAnalysisResult,
    context: { isWorkspaceTrusted: boolean; nowMs?: number }
  ): boolean {
    if (!context.isWorkspaceTrusted) {
      return false;
    }
    if (!result || !result.analysis || !result.analysisId) {
      return false;
    }

    const nowMs = context.nowMs ?? this.now();
    this.pruneExpired(nowMs);

    const sanitizedCopy = cloneResult(result);
    sanitizedCopy.cached = false;
    const serializedBytes = Buffer.byteLength(
      JSON.stringify(sanitizedCopy),
      "utf8"
    );

    if (serializedBytes > this.maxTotalBytes) {
      return false;
    }

    const cacheKey = buildAiCacheKey(keyInput);
    const previous = this.entries.get(cacheKey);
    if (previous) {
      this.entries.delete(cacheKey);
      this.totalBytes = Math.max(0, this.totalBytes - previous.sizeBytes);
    }

    while (
      this.entries.size >= this.maxEntries ||
      this.totalBytes + serializedBytes > this.maxTotalBytes
    ) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) break;
      const oldest = this.entries.get(oldestKey);
      this.entries.delete(oldestKey);
      if (oldest) {
        this.totalBytes = Math.max(0, this.totalBytes - oldest.sizeBytes);
        this.evictionCount += 1;
      }
    }

    this.entries.set(cacheKey, {
      cacheKey,
      meta: { ...keyInput },
      result: sanitizedCopy,
      sizeBytes: serializedBytes,
      storedAtMs: nowMs,
      expiresAtMs: nowMs + this.ttlMs,
    });
    this.totalBytes += serializedBytes;
    return true;
  }

  public invalidateForCredentialChange(
    provider: AiProviderId,
    activeRevision?: string
  ): number {
    let removed = 0;
    for (const [key, entry] of this.entries.entries()) {
      if (
        entry.meta.provider === provider &&
        (!activeRevision || entry.meta.credentialRevision !== activeRevision)
      ) {
        this.entries.delete(key);
        this.totalBytes = Math.max(0, this.totalBytes - entry.sizeBytes);
        removed += 1;
      }
    }
    return removed;
  }

  public invalidateForModel(provider: AiProviderId, model?: string): number {
    let removed = 0;
    for (const [key, entry] of this.entries.entries()) {
      if (
        entry.meta.provider === provider &&
        (!model || entry.meta.model === model)
      ) {
        this.entries.delete(key);
        this.totalBytes = Math.max(0, this.totalBytes - entry.sizeBytes);
        removed += 1;
      }
    }
    return removed;
  }

  public invalidateWorkspace(workspaceScope: string): number {
    let removed = 0;
    for (const [key, entry] of this.entries.entries()) {
      if (entry.meta.workspaceScope === workspaceScope) {
        this.entries.delete(key);
        this.totalBytes = Math.max(0, this.totalBytes - entry.sizeBytes);
        removed += 1;
      }
    }
    return removed;
  }

  public invalidateByTargetKind(targetKind: AiAnalysisTargetKind): number {
    let removed = 0;
    for (const [key, entry] of this.entries.entries()) {
      if (entry.meta.targetKind === targetKind) {
        this.entries.delete(key);
        this.totalBytes = Math.max(0, this.totalBytes - entry.sizeBytes);
        removed += 1;
      }
    }
    return removed;
  }

  public clear(): void {
    this.entries.clear();
    this.totalBytes = 0;
  }

  public getStats(): AiCacheStats {
    return {
      entryCount: this.entries.size,
      totalBytes: this.totalBytes,
      hitCount: this.hitCount,
      missCount: this.missCount,
      evictionCount: this.evictionCount,
    };
  }
}
