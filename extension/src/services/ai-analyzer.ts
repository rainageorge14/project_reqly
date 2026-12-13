import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import {
  AI_ADVISORY_NOTICE,
  AI_DIGEST_SCHEMA_VERSION,
  AI_PROMPT_SCHEMA_VERSION,
  AI_RESPONSE_SCHEMA_VERSION,
  AiAnalysisProgressEvent,
  AiAnalysisProgressStage,
  AiConsentApprovalBinding,
  AiConsentTargetBinding,
  AiDiagnosticInput,
  AiErrorCode,
  AiFailureAnalysisResult,
  AiHostIssuedApproval,
  AiPreparedAnalysis,
  AiProvider,
  AiProviderError,
  GroundedAiPromptPackage,
} from "../types/ai";
import { AiAnalysisCache, AiCacheKeyInput } from "./ai-cache";
import { AiCredentialService } from "./ai-credentials";
import {
  createConsentApprovalBinding,
  validateConsentApprovalBinding,
  validatePromptPackage,
  buildGroundedFailurePrompt,
} from "./ai-prompt-builder";
import { AiSecurityContext, DEFAULT_AI_TIMEOUT_MS, MIN_AI_TIMEOUT_MS } from "./ai-provider";
import { buildSanitizedFailureDigest } from "./ai-redactor";
import {
  AI_RESPONSE_JSON_SCHEMA,
  validateAiModelResponse,
} from "./ai-response-validator";

export const MAX_AI_ANALYSIS_DEADLINE_MS = 45_000;
export const MAX_AI_GENERATION_ATTEMPTS = 2;
export const DEFAULT_RETRY_BASE_MS = 600;
export const DEFAULT_RETRY_MAX_MS = 3_000;
export const MAX_PREPARED_SNAPSHOTS = 10;
export const MAX_PREPARED_SNAPSHOT_TTL_MS = 15 * 60 * 1000;
export const MAX_OUTSTANDING_APPROVALS = 10;

export interface AiAnalyzerLogger {
  info: (message: string) => void;
  warn: (message: string) => void;
  error: (message: string) => void;
}

export interface AiPrepareAnalysisRequest {
  workspaceScope: string;
  input: AiDiagnosticInput;
  promptSchemaVersion?: string;
}

export interface AiExecuteAnalysisRequest {
  preparedId: string;
  approval: AiHostIssuedApproval | undefined;
  forceRefresh?: boolean;
  signal?: AbortSignal;
  timeoutMs?: number;
  onProgress?: (event: AiAnalysisProgressEvent) => void;
  currentTargetStillValid?: () => boolean;
}

interface ConsentApprovalRecord {
  approvalId: string;
  preparedId: string;
  binding: AiConsentApprovalBinding;
  seal: string;
  claimedByJobId?: string;
  finalized: boolean;
}

interface PreparedSnapshotRecord {
  prepared: AiPreparedAnalysis;
  sealedPromptPackage: GroundedAiPromptPackage;
  createdAtMs: number;
  expiresAtMs: number;
}

function deepCloneFreeze<T>(value: T): T {
  const cloned = JSON.parse(JSON.stringify(value)) as T;
  const freezeRec = (node: unknown): void => {
    if (!node || typeof node !== "object") return;
    Object.freeze(node);
    if (Array.isArray(node)) {
      for (const item of node) freezeRec(item);
    } else {
      for (const v of Object.values(node as Record<string, unknown>)) {
        freezeRec(v);
      }
    }
  };
  freezeRec(cloned);
  return cloned;
}

function makeCuratedError(
  code: AiErrorCode,
  message: string,
  extra?: { retryable?: boolean; httpStatus?: number; retryAfterSeconds?: number }
): AiProviderError {
  return {
    code,
    provider: "gemini",
    message,
    retryable: Boolean(extra?.retryable),
    httpStatus: extra?.httpStatus,
    retryAfterSeconds: extra?.retryAfterSeconds,
  };
}

function extractHostTargetBinding(
  input: AiDiagnosticInput
): { ok: true; target: AiConsentTargetBinding } | { ok: false; message: string } {
  if (!input || typeof input !== "object") {
    return { ok: false, message: "Analysis input must be an object." };
  }
  if (input.kind === "failed-test") {
    const id = input.testResult?.testCaseId?.trim();
    if (!id) {
      return { ok: false, message: "Test execution result lacks a valid host target ID." };
    }
    return { ok: true, target: { targetKind: "failed-test", targetId: id } };
  }
  if (input.kind === "security-finding") {
    const id = input.finding?.findingId?.trim();
    if (!id) {
      return { ok: false, message: "Security finding lacks a valid host target ID." };
    }
    return { ok: true, target: { targetKind: "security-finding", targetId: id } };
  }
  if (input.kind === "manual-response") {
    const id = input.snapshot?.snapshotId?.trim();
    if (!id) {
      return { ok: false, message: "Manual response snapshot lacks a valid host target ID." };
    }
    return { ok: true, target: { targetKind: "manual-response", targetId: id } };
  }
  return { ok: false, message: "Unsupported AI analysis target kind." };
}

function abortableSleep(
  delayMs: number,
  signal: AbortSignal | undefined,
  sleepImpl?: (ms: number, sig?: AbortSignal) => Promise<void>
): Promise<boolean> {
  if (signal?.aborted) {
    return Promise.resolve(false);
  }
  if (sleepImpl) {
    return sleepImpl(delayMs, signal)
      .then(() => !signal?.aborted)
      .catch(() => false);
  }
  return new Promise<boolean>((resolve) => {
    let settled = false;
    const done = (ok: boolean): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal) {
        signal.removeEventListener("abort", onAbort);
      }
      resolve(ok);
    };
    const onAbort = (): void => done(false);
    const timer = setTimeout(() => done(true), Math.max(0, delayMs));
    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }
  });
}

function isEligibleTransientRetryError(error: AiProviderError): boolean {
  if (!error.retryable) {
    return false;
  }
  // Never auto-retry HTTP 429 (AI_RATE_LIMITED), timeout (AI_TIMEOUT), quota exhaustion,
  // credential errors, unsupported model, malformed responses, redirects, or permanent TLS/destination failures.
  if (error.code === "AI_PROVIDER_UNAVAILABLE") {
    return (
      typeof error.httpStatus === "number" &&
      error.httpStatus >= 500 &&
      error.httpStatus <= 599
    );
  }
  if (error.code === "AI_NETWORK_ERROR") {
    if (error.httpStatus !== undefined) {
      return false;
    }
    if (/\b(tls|certificate|hostname mismatch|redirect|destination|untrusted)\b/i.test(error.message)) {
      return false;
    }
    return true;
  }
  return false;
}

/**
 * Host-owned consent authority issuing unforgeable single-job HMAC-sealed approvals.
 * Arbitrary caller objects shaped like `AiHostIssuedApproval` are rejected, and an approval
 * claimed by one job cannot be replayed by another job.
 */
export class AiConsentAuthority {
  private readonly hmacSecret = randomBytes(32);
  private readonly issuedRecords = new Map<string, ConsentApprovalRecord>();

  constructor(private readonly nowFn?: () => number) {}

  private signRecord(
    approvalId: string,
    preparedId: string,
    binding: AiConsentApprovalBinding
  ): string {
    const canonical = JSON.stringify([
      approvalId,
      preparedId,
      binding.digestFingerprint,
      binding.promptSchemaVersion,
      binding.provider,
      binding.model,
      binding.credentialRevision,
      binding.target.targetKind,
      binding.target.targetId,
      binding.workspaceScope,
      binding.approvedAt,
      binding.expiresAt,
    ]);
    return createHmac("sha256", this.hmacSecret).update(canonical).digest("hex");
  }

  private pruneExpired(nowMs: number = this.nowFn ? this.nowFn() : Date.now()): void {
    for (const [id, rec] of this.issuedRecords.entries()) {
      const expiresMs = Date.parse(rec.binding.expiresAt);
      if (rec.finalized || !Number.isFinite(expiresMs) || nowMs >= expiresMs) {
        this.issuedRecords.delete(id);
      }
    }
  }

  public getActiveRecordCount(nowMs: number = Date.now()): number {
    this.pruneExpired(nowMs);
    return this.issuedRecords.size;
  }

  public declineOrInvalidatePrepared(preparedId: string): void {
    for (const [id, rec] of this.issuedRecords.entries()) {
      if (rec.preparedId === preparedId) {
        this.issuedRecords.delete(id);
      }
    }
  }

  public issueApproval(
    prepared: AiPreparedAnalysis,
    options?: { nowMs?: number; ttlMs?: number }
  ): { ok: true; approval: AiHostIssuedApproval } | { ok: false; error: AiProviderError } {
    if (!prepared || !prepared.preparedId) {
      return {
        ok: false,
        error: makeCuratedError("AI_CONSENT_INVALID", "Cannot issue approval for an invalid preparation record."),
      };
    }

    const nowMs = options?.nowMs ?? (this.nowFn ? this.nowFn() : Date.now());
    this.pruneExpired(nowMs);

    const bindingRes = createConsentApprovalBinding({
      promptPackage: prepared.promptPackage,
      provider: prepared.provider,
      model: prepared.model,
      credentialRevision: prepared.credentialRevision,
      target: prepared.target,
      workspaceScope: prepared.workspaceScope,
      nowMs,
      ttlMs: options?.ttlMs,
    });
    if (!bindingRes.ok) {
      return {
        ok: false,
        error: makeCuratedError("AI_CONSENT_INVALID", bindingRes.reason),
      };
    }

    const approvalId = randomUUID();
    const seal = this.signRecord(approvalId, prepared.preparedId, bindingRes.binding);

    while (this.issuedRecords.size >= MAX_OUTSTANDING_APPROVALS) {
      const oldestKey = this.issuedRecords.keys().next().value;
      if (oldestKey === undefined) break;
      this.issuedRecords.delete(oldestKey);
    }

    this.issuedRecords.set(approvalId, {
      approvalId,
      preparedId: prepared.preparedId,
      binding: deepCloneFreeze(bindingRes.binding),
      seal,
      finalized: false,
    });

    return {
      ok: true,
      approval: deepCloneFreeze({
        approvalId,
        binding: bindingRes.binding,
        seal,
      }),
    };
  }

  public claimForJob(
    approval: unknown,
    expectedPreparedId: string,
    jobId: string,
    current: {
      digestFingerprint: string;
      promptSchemaVersion: string;
      provider: "gemini";
      model: string;
      credentialRevision: string;
      target: AiConsentTargetBinding;
      workspaceScope: string;
      nowMs: number;
    }
  ): { ok: true; recordId: string; binding: AiConsentApprovalBinding } | { ok: false; error: AiProviderError } {
    if (!approval || typeof approval !== "object") {
      return {
        ok: false,
        error: makeCuratedError("AI_CONSENT_INVALID", "Explicit host consent approval is required before contacting Gemini."),
      };
    }
    const candidate = approval as Partial<AiHostIssuedApproval>;
    if (
      typeof candidate.approvalId !== "string" ||
      typeof candidate.seal !== "string" ||
      !candidate.approvalId ||
      !candidate.seal
    ) {
      return {
        ok: false,
        error: makeCuratedError("AI_CONSENT_INVALID", "Malformed or forged AI consent approval."),
      };
    }

    this.pruneExpired(current.nowMs);
    const record = this.issuedRecords.get(candidate.approvalId);
    if (!record) {
      return {
        ok: false,
        error: makeCuratedError("AI_CONSENT_INVALID", "Unrecognized or forged AI consent approval."),
      };
    }

    const expectedBuf = Buffer.from(record.seal, "utf8");
    const candidateBuf = Buffer.from(candidate.seal, "utf8");
    if (
      expectedBuf.length !== candidateBuf.length ||
      !timingSafeEqual(expectedBuf, candidateBuf)
    ) {
      return {
        ok: false,
        error: makeCuratedError("AI_CONSENT_INVALID", "AI consent approval signature mismatch."),
      };
    }

    if (record.preparedId !== expectedPreparedId) {
      return {
        ok: false,
        error: makeCuratedError("AI_CONSENT_INVALID", "Consent approval does not match this prepared analysis payload."),
      };
    }

    if (record.finalized || (record.claimedByJobId && record.claimedByJobId !== jobId)) {
      return {
        ok: false,
        error: makeCuratedError("AI_CONSENT_INVALID", "Consent approval has already been used and cannot be replayed."),
      };
    }

    const validity = validateConsentApprovalBinding(record.binding, current);
    if (!validity.valid) {
      return {
        ok: false,
        error: makeCuratedError("AI_CONSENT_INVALID", validity.reason),
      };
    }

    record.claimedByJobId = jobId;
    return { ok: true, recordId: record.approvalId, binding: record.binding };
  }

  public revalidateForAttempt(
    approvalId: string,
    jobId: string,
    current: {
      digestFingerprint: string;
      promptSchemaVersion: string;
      provider: "gemini";
      model: string;
      credentialRevision: string;
      target: AiConsentTargetBinding;
      workspaceScope: string;
      nowMs: number;
    }
  ): { ok: true } | { ok: false; error: AiProviderError } {
    const record = this.issuedRecords.get(approvalId);
    if (!record || record.finalized || record.claimedByJobId !== jobId) {
      return {
        ok: false,
        error: makeCuratedError("AI_CONSENT_INVALID", "Consent approval is no longer active for this analysis job."),
      };
    }
    const validity = validateConsentApprovalBinding(record.binding, current);
    if (!validity.valid) {
      return {
        ok: false,
        error: makeCuratedError("AI_CONSENT_INVALID", validity.reason),
      };
    }
    return { ok: true };
  }

  public finalizeForJob(approvalId: string | undefined, jobId: string): void {
    if (!approvalId) return;
    const record = this.issuedRecords.get(approvalId);
    if (record && record.claimedByJobId === jobId) {
      record.finalized = true;
      // Delete consumed approval immediately so bounded capacity stays clean and replay is impossible
      this.issuedRecords.delete(approvalId);
    }
  }

  public clear(): void {
    this.issuedRecords.clear();
  }
}

/**
 * Extension-host orchestrator for grounded AI failure analysis.
 * Strictly separates zero-network preparation from host-consented external execution,
 * guarantees immutable approved context, enforces single-job concurrency, 45s deadline,
 * conservative retries, and privacy-scoped ephemeral caching.
 */
export class AiFailureAnalyzer {
  private activeJob:
    | {
        jobId: string;
        controller: AbortController;
      }
    | undefined;

  private readonly preparedSnapshots = new Map<string, PreparedSnapshotRecord>();
  private disposed = false;

  constructor(
    private readonly deps: {
      provider: AiProvider;
      credentialService: AiCredentialService;
      consentAuthority: AiConsentAuthority;
      cache: AiAnalysisCache;
      securityContext: AiSecurityContext;
      logger?: AiAnalyzerLogger;
      requireVerifiedModel?: boolean;
      deadlineMs?: number;
      retryBaseMs?: number;
      retryMaxMs?: number;
      nowFn?: () => number;
      sleepFn?: (ms: number, signal?: AbortSignal) => Promise<void>;
      randomFn?: () => number;
    }
  ) {}

  private now(): number {
    return this.deps.nowFn ? this.deps.nowFn() : Date.now();
  }

  private isTrusted(): boolean {
    try {
      return Boolean(this.deps.securityContext?.isWorkspaceTrusted());
    } catch {
      return false;
    }
  }

  private logSafe(level: "info" | "warn" | "error", msg: string): void {
    this.deps.logger?.[level](msg);
  }

  private emitProgress(
    onProgress: ((event: AiAnalysisProgressEvent) => void) | undefined,
    jobId: string,
    stage: AiAnalysisProgressStage,
    message: string,
    attempt?: number
  ): void {
    onProgress?.({
      jobId,
      stage,
      message,
      attempt,
      maxAttempts: MAX_AI_GENERATION_ATTEMPTS,
    });
  }

  private prunePreparedSnapshots(nowMs: number = this.now()): void {
    for (const [id, rec] of this.preparedSnapshots.entries()) {
      if (nowMs >= rec.expiresAtMs) {
        this.preparedSnapshots.delete(id);
        this.deps.consentAuthority.declineOrInvalidatePrepared(id);
      }
    }
  }

  public getPreparedSnapshot(preparedId: string): AiPreparedAnalysis | undefined {
    this.prunePreparedSnapshots(this.now());
    return this.preparedSnapshots.get(preparedId)?.prepared;
  }

  public getPreparedSnapshotCount(): number {
    this.prunePreparedSnapshots(this.now());
    return this.preparedSnapshots.size;
  }

  public discardPreparedSnapshot(preparedId: string): void {
    this.preparedSnapshots.delete(preparedId);
    this.deps.consentAuthority.declineOrInvalidatePrepared(preparedId);
  }

  public invalidateAllPrepared(): void {
    this.preparedSnapshots.clear();
    this.deps.consentAuthority.clear();
  }

  /**
   * Zero-network analysis preparation. Produces exact context preview, deterministic
   * evidence catalog, and sealed host-side immutable snapshot keyed by `preparedId`.
   */
  public async prepareAnalysis(
    request: AiPrepareAnalysisRequest
  ): Promise<
    | { ok: true; prepared: AiPreparedAnalysis }
    | { ok: false; error: AiProviderError }
  > {
    if (this.disposed) {
      return {
        ok: false,
        error: makeCuratedError("AI_CANCELLED", "AI failure analyzer has been disposed."),
      };
    }

    this.prunePreparedSnapshots(this.now());

    if (!this.isTrusted()) {
      return {
        ok: false,
        error: makeCuratedError(
          "AI_ACCESS_DENIED",
          "AI analysis preparation requires a trusted workspace."
        ),
      };
    }

    const workspaceScope =
      typeof request?.workspaceScope === "string"
        ? request.workspaceScope.trim()
        : "";
    if (!workspaceScope || workspaceScope.length > 512) {
      return {
        ok: false,
        error: makeCuratedError("AI_INVALID_CONTEXT", "Missing or invalid workspace scope."),
      };
    }

    const targetRes = extractHostTargetBinding(request.input);
    if (!targetRes.ok) {
      return {
        ok: false,
        error: makeCuratedError("AI_INVALID_CONTEXT", targetRes.message),
      };
    }

    const digestRes = buildSanitizedFailureDigest(request.input);
    if (!digestRes.ok) {
      return {
        ok: false,
        error: makeCuratedError("AI_INVALID_CONTEXT", digestRes.reason),
      };
    }

    const promptRes = buildGroundedFailurePrompt(digestRes.digest, {
      promptSchemaVersion: request.promptSchemaVersion,
    });
    if (!promptRes.ok) {
      return {
        ok: false,
        error: makeCuratedError("AI_INVALID_CONTEXT", promptRes.reason),
      };
    }

    const status = await this.deps.credentialService.getProviderStatus("gemini");
    const preparedId = randomUUID();
    const nowMs = this.now();
    const createdAt = new Date(nowMs).toISOString();
    const expiresAtMs = nowMs + MAX_PREPARED_SNAPSHOT_TTL_MS;
    const expiresAt = new Date(expiresAtMs).toISOString();

    const sealedPromptPackage = deepCloneFreeze(promptRes.promptPackage);
    const prepared: AiPreparedAnalysis = deepCloneFreeze({
      preparedId,
      workspaceScope,
      target: targetRes.target,
      provider: "gemini",
      model: status.selectedModel,
      credentialRevision: status.credentialRevision,
      modelStatus: status.modelStatus,
      hasApiKey: status.hasApiKey,
      promptPackage: sealedPromptPackage,
      createdAt,
      expiresAt,
    });

    while (this.preparedSnapshots.size >= MAX_PREPARED_SNAPSHOTS) {
      const oldest = this.preparedSnapshots.keys().next().value;
      if (oldest === undefined) break;
      this.preparedSnapshots.delete(oldest);
      this.deps.consentAuthority.declineOrInvalidatePrepared(oldest);
    }
    this.preparedSnapshots.set(preparedId, {
      prepared,
      sealedPromptPackage,
      createdAtMs: nowMs,
      expiresAtMs,
    });

    return { ok: true, prepared };
  }

  public isAnalysisActive(): boolean {
    return this.activeJob !== undefined;
  }

  public cancelActiveAnalysis(): boolean {
    if (!this.activeJob) {
      return false;
    }
    this.activeJob.controller.abort();
    return true;
  }

  public dispose(): void {
    this.disposed = true;
    this.cancelActiveAnalysis();
    this.preparedSnapshots.clear();
    this.deps.consentAuthority.clear();
    this.deps.cache.clear();
  }

  /**
   * Executes host-consented AI failure analysis against the immutable approved prompt
   * snapshot, checking in-memory cache and enforcing deadline, retry, and cancellation limits.
   */
  public async executeAnalysis(
    request: AiExecuteAnalysisRequest
  ): Promise<
    | { ok: true; result: AiFailureAnalysisResult }
    | { ok: false; error: AiProviderError }
  > {
    if (this.disposed) {
      return {
        ok: false,
        error: makeCuratedError("AI_CANCELLED", "AI failure analyzer has been disposed."),
      };
    }

    if (this.activeJob) {
      return {
        ok: false,
        error: makeCuratedError(
          "AI_CONCURRENT_BLOCKED",
          "Another AI failure analysis job is already running. Wait or cancel the active job."
        ),
      };
    }

    const jobId = randomUUID();
    const jobController = new AbortController();
    this.activeJob = { jobId, controller: jobController };

    const onExternalAbort = (): void => {
      jobController.abort();
    };
    if (request.signal) {
      if (request.signal.aborted) {
        jobController.abort();
      } else {
        request.signal.addEventListener("abort", onExternalAbort, { once: true });
      }
    }

    let claimedApprovalId: string | undefined;

    try {
      const jobStartMs = this.now();
      const overallDeadlineMs = Math.max(
        MIN_AI_TIMEOUT_MS,
        Math.min(
          MAX_AI_ANALYSIS_DEADLINE_MS,
          Math.floor(this.deps.deadlineMs ?? MAX_AI_ANALYSIS_DEADLINE_MS)
        )
      );

      this.emitProgress(
        request.onProgress,
        jobId,
        "validating-consent",
        "Validating workspace trust and host consent approval."
      );

      const failResult = (
        err: AiProviderError
      ): { ok: false; error: AiProviderError } => {
        this.emitProgress(
          request.onProgress,
          jobId,
          err.code === "AI_CANCELLED" ? "cancelled" : "error",
          err.message
        );
        return { ok: false, error: err };
      };

      if (jobController.signal.aborted) {
        return failResult(makeCuratedError("AI_CANCELLED", "AI analysis was cancelled."));
      }

      if (!this.isTrusted()) {
        return failResult(
          makeCuratedError(
            "AI_ACCESS_DENIED",
            "External AI analysis is blocked because the workspace is not trusted."
          )
        );
      }

      this.prunePreparedSnapshots(jobStartMs);
      const snapshotRecord = this.preparedSnapshots.get(request.preparedId);
      if (!snapshotRecord) {
        return failResult(
          makeCuratedError(
            "AI_STALE_TARGET",
            "Prepared analysis context is missing or expired. Re-prepare the diagnostic snapshot."
          )
        );
      }

      if (request.currentTargetStillValid && !request.currentTargetStillValid()) {
        return failResult(
          makeCuratedError(
            "AI_STALE_TARGET",
            "The target test or security finding changed before analysis could begin."
          )
        );
      }

      const currentStatus = await this.deps.credentialService.getProviderStatus("gemini");
      if (!currentStatus.hasApiKey) {
        return failResult(
          makeCuratedError(
            "AI_KEY_MISSING",
            "No Gemini API key is configured in VS Code SecretStorage."
          )
        );
      }

      if (currentStatus.modelStatus === "invalid") {
        return failResult(
          makeCuratedError(
            "AI_MODEL_UNSUPPORTED",
            "The selected Gemini model is marked invalid or unsupported for generateContent."
          )
        );
      }

      if (this.deps.requireVerifiedModel && currentStatus.modelStatus !== "verified") {
        return failResult(
          makeCuratedError(
            "AI_MODEL_UNSUPPORTED",
            "Selected Gemini model is unverified. Verify the model before running analysis."
          )
        );
      }

      const { prepared, sealedPromptPackage } = snapshotRecord;

      const pkgCheck = validatePromptPackage(sealedPromptPackage);
      if (!pkgCheck.valid) {
        return failResult(makeCuratedError("AI_INVALID_CONTEXT", pkgCheck.reason));
      }

      const approvalClaim = this.deps.consentAuthority.claimForJob(
        request.approval,
        prepared.preparedId,
        jobId,
        {
          digestFingerprint: sealedPromptPackage.digestFingerprint,
          promptSchemaVersion: sealedPromptPackage.promptSchemaVersion,
          provider: "gemini",
          model: currentStatus.selectedModel,
          credentialRevision: currentStatus.credentialRevision,
          target: prepared.target,
          workspaceScope: prepared.workspaceScope,
          nowMs: this.now(),
        }
      );
      if (!approvalClaim.ok) {
        return failResult(approvalClaim.error);
      }
      claimedApprovalId = approvalClaim.recordId;

      if (currentStatus.selectedModel !== prepared.model) {
        return failResult(
          makeCuratedError(
            "AI_CONSENT_INVALID",
            "Selected Gemini model changed after preparation."
          )
        );
      }
      if (currentStatus.credentialRevision !== prepared.credentialRevision) {
        return failResult(
          makeCuratedError(
            "AI_CONSENT_INVALID",
            "Gemini API credential changed after preparation."
          )
        );
      }

      const cacheKeyInput: AiCacheKeyInput = {
        workspaceScope: prepared.workspaceScope,
        targetKind: prepared.target.targetKind,
        targetId: prepared.target.targetId,
        digestFingerprint: sealedPromptPackage.digestFingerprint,
        digestSchemaVersion: AI_DIGEST_SCHEMA_VERSION,
        promptSchemaVersion: sealedPromptPackage.promptSchemaVersion,
        responseSchemaVersion: AI_RESPONSE_SCHEMA_VERSION,
        provider: "gemini",
        model: currentStatus.selectedModel,
        credentialRevision: currentStatus.credentialRevision,
      };

      this.emitProgress(
        request.onProgress,
        jobId,
        "checking-cache",
        "Checking ephemeral in-memory advisory cache."
      );

      if (!request.forceRefresh) {
        const cached = this.deps.cache.get(cacheKeyInput, {
          isWorkspaceTrusted: this.isTrusted(),
          nowMs: this.now(),
        });
        if (cached) {
          if (jobController.signal.aborted) {
            return failResult(makeCuratedError("AI_CANCELLED", "AI analysis was cancelled."));
          }
          this.logSafe("info", `AI analysis cache hit (${jobId}).`);
          this.emitProgress(
            request.onProgress,
            jobId,
            "completed",
            "Returned cached advisory analysis."
          );
          return { ok: true, result: cached };
        }
      }

      const checkStaleBeforeOrAfterDispatch = async (): Promise<AiProviderError | undefined> => {
        if (jobController.signal.aborted || this.disposed) {
          return makeCuratedError("AI_CANCELLED", "AI analysis was cancelled.");
        }
        if (!this.isTrusted()) {
          return makeCuratedError(
            "AI_ACCESS_DENIED",
            "Workspace Trust was revoked during AI analysis."
          );
        }
        if (request.currentTargetStillValid && !request.currentTargetStillValid()) {
          return makeCuratedError(
            "AI_STALE_TARGET",
            "Analysis target became stale; discarding result."
          );
        }
        const liveStatus = await this.deps.credentialService.getProviderStatus("gemini");
        if (!liveStatus.hasApiKey) {
          return makeCuratedError("AI_KEY_MISSING", "Gemini API key was removed during analysis.");
        }
        if (
          liveStatus.selectedModel !== prepared.model ||
          liveStatus.credentialRevision !== prepared.credentialRevision
        ) {
          return makeCuratedError(
            "AI_CONSENT_INVALID",
            "AI credentials or model changed during active analysis; discarding stale job."
          );
        }
        if (liveStatus.modelStatus === "invalid") {
          return makeCuratedError(
            "AI_MODEL_UNSUPPORTED",
            "Selected model was invalidated during analysis."
          );
        }
        const reval = this.deps.consentAuthority.revalidateForAttempt(
          claimedApprovalId!,
          jobId,
          {
            digestFingerprint: sealedPromptPackage.digestFingerprint,
            promptSchemaVersion: sealedPromptPackage.promptSchemaVersion,
            provider: "gemini",
            model: liveStatus.selectedModel,
            credentialRevision: liveStatus.credentialRevision,
            target: prepared.target,
            workspaceScope: prepared.workspaceScope,
            nowMs: this.now(),
          }
        );
        if (!reval.ok) {
          return reval.error;
        }
        return undefined;
      };

      const retryBaseMs = Math.max(0, this.deps.retryBaseMs ?? DEFAULT_RETRY_BASE_MS);
      const retryMaxMs = Math.max(retryBaseMs, this.deps.retryMaxMs ?? DEFAULT_RETRY_MAX_MS);
      const randomFn = this.deps.randomFn ?? Math.random;

      let finalProviderResponse;
      let lastError: AiProviderError | undefined;

      for (let attempt = 1; attempt <= MAX_AI_GENERATION_ATTEMPTS; attempt += 1) {
        const staleErr = await checkStaleBeforeOrAfterDispatch();
        if (staleErr) {
          return failResult(staleErr);
        }

        const elapsedMs = Math.max(0, this.now() - jobStartMs);
        const remainingMs = overallDeadlineMs - elapsedMs;
        if (remainingMs < MIN_AI_TIMEOUT_MS) {
          return failResult(
            makeCuratedError(
              "AI_DEADLINE_EXCEEDED",
              "Overall 45-second AI analysis deadline exceeded."
            )
          );
        }

        this.emitProgress(
          request.onProgress,
          jobId,
          attempt === 1 ? "contacting-provider" : "retrying",
          attempt === 1
            ? "Requesting structured advisory analysis from Gemini."
            : "Retrying Gemini request after transient error.",
          attempt
        );

        const requestTimeoutMs = Math.min(
          request.timeoutMs ?? DEFAULT_AI_TIMEOUT_MS,
          remainingMs
        );

        const providerRes = await this.deps.provider.generateContent({
          model: prepared.model,
          // Strictly use sealed pre-approved prompt text (immutable since prepareAnalysis)
          systemInstruction: sealedPromptPackage.systemInstruction,
          prompt: sealedPromptPackage.userPrompt,
          responseMimeType: "application/json",
          responseSchema: AI_RESPONSE_JSON_SCHEMA,
          temperature: 0.2,
          timeoutMs: requestTimeoutMs,
          signal: jobController.signal,
        });

        const postCallStaleErr = await checkStaleBeforeOrAfterDispatch();
        if (postCallStaleErr) {
          return failResult(postCallStaleErr);
        }

        if (providerRes.ok) {
          finalProviderResponse = providerRes.response;
          break;
        }

        lastError = providerRes.error;
        if (
          attempt >= MAX_AI_GENERATION_ATTEMPTS ||
          !isEligibleTransientRetryError(lastError)
        ) {
          return failResult(lastError);
        }

        const expDelay = Math.min(retryMaxMs, retryBaseMs * Math.pow(2, attempt - 1));
        const jitter = Math.floor(expDelay * 0.25 * Math.min(1, Math.max(0, randomFn())));
        const backoffMs = expDelay + jitter;

        const remainingBeforeSleep = overallDeadlineMs - Math.max(0, this.now() - jobStartMs);
        if (remainingBeforeSleep - backoffMs < MIN_AI_TIMEOUT_MS) {
          return failResult(
            makeCuratedError(
              "AI_DEADLINE_EXCEEDED",
              "Insufficient remaining budget inside the 45-second deadline for a safe retry."
            )
          );
        }

        this.emitProgress(
          request.onProgress,
          jobId,
          "retrying",
          "Waiting briefly before bounded transient retry.",
          attempt + 1
        );

        const sleptCleanly = await abortableSleep(
          backoffMs,
          jobController.signal,
          this.deps.sleepFn
        );
        if (!sleptCleanly) {
          return failResult(
            makeCuratedError(
              "AI_CANCELLED",
              "AI analysis was cancelled during retry backoff."
            )
          );
        }
      }

      if (!finalProviderResponse) {
        return failResult(
          lastError ??
            makeCuratedError(
              "AI_PROVIDER_UNAVAILABLE",
              "Gemini failed to produce a valid response."
            )
        );
      }

      this.emitProgress(
        request.onProgress,
        jobId,
        "validating-response",
        "Validating structured AI response and deterministic evidence references."
      );

      const validation = validateAiModelResponse(
        finalProviderResponse,
        sealedPromptPackage.evidenceCatalog
      );
      if (!validation.ok) {
        this.logSafe("warn", `AI response validation rejected (${validation.code}).`);
        return failResult(makeCuratedError(validation.code, validation.message));
      }

      const finalStaleErr = await checkStaleBeforeOrAfterDispatch();
      if (finalStaleErr) {
        return failResult(finalStaleErr);
      }

      const result: AiFailureAnalysisResult = {
        analysisId: randomUUID(),
        target: { ...prepared.target },
        workspaceScope: prepared.workspaceScope,
        provider: "gemini",
        model: prepared.model,
        generatedAt: new Date(this.now()).toISOString(),
        digestFingerprint: sealedPromptPackage.digestFingerprint,
        digestSchemaVersion: AI_DIGEST_SCHEMA_VERSION,
        promptSchemaVersion: sealedPromptPackage.promptSchemaVersion,
        responseSchemaVersion: AI_RESPONSE_SCHEMA_VERSION,
        credentialRevision: prepared.credentialRevision,
        cached: false,
        advisoryNotice: AI_ADVISORY_NOTICE,
        deterministicEvidence: deepCloneFreeze(sealedPromptPackage.evidenceCatalog),
        analysis: validation.output,
        usage: {
          promptTokenCount: finalProviderResponse.usageMetadata?.promptTokenCount,
          candidatesTokenCount: finalProviderResponse.usageMetadata?.candidatesTokenCount,
          totalTokenCount: finalProviderResponse.usageMetadata?.totalTokenCount,
          latencyMs: finalProviderResponse.latencyMs,
        },
      };

      this.deps.cache.set(cacheKeyInput, result, {
        isWorkspaceTrusted: this.isTrusted(),
        nowMs: this.now(),
      });

      this.emitProgress(
        request.onProgress,
        jobId,
        "completed",
        "Advisory AI failure analysis completed."
      );

      return { ok: true, result };
    } finally {
      this.deps.consentAuthority.finalizeForJob(claimedApprovalId, jobId);
      if (request.signal) {
        request.signal.removeEventListener("abort", onExternalAbort);
      }
      if (this.activeJob?.jobId === jobId) {
        this.activeJob = undefined;
      }
    }
  }
}
