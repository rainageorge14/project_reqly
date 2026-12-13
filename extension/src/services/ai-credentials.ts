import { randomUUID } from "node:crypto";
import {
  AiModelVerificationState,
  AiProviderId,
  AiProviderStatus,
} from "../types/ai";
import { CredentialPromptProvider, SecretStore } from "./auth-resolver";

/**
 * Dedicated logical SecretStorage key for BYOK Gemini credentials.
 * `SecretStorageService` applies the single `"reqly."` prefix -> `"reqly.ai.gemini.apiKey"`,
 * keeping it strictly separate from workspace/origin-scoped API credentials.
 */
export const AI_GEMINI_SECRET_KEY = "ai.gemini.apiKey";

export const DEFAULT_GEMINI_MODEL = "gemini-2.5-flash";
export const MAX_AI_API_KEY_LENGTH = 512;

const SAFE_KEY_CONTROL_OR_WHITESPACE = /[\r\n\0\s\x00-\x1f\x7f]/;
const SAFE_MODEL_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$/;

export type AiKeyConfigureResult =
  | { status: "saved" }
  | { status: "cancelled"; preserved: boolean }
  | { status: "invalid"; reason: string; preserved: boolean };

/**
 * Validates and trims a raw BYOK AI key before persisting in SecretStorage.
 */
export function validateAiApiKeyInput(
  rawKey: unknown
): { valid: true; normalizedKey: string } | { valid: false; reason: string } {
  if (typeof rawKey !== "string") {
    return { valid: false, reason: "API key must be a non-empty string." };
  }
  const trimmed = rawKey.trim();
  if (trimmed.length === 0) {
    return { valid: false, reason: "API key cannot be empty or whitespace." };
  }
  if (trimmed.length > MAX_AI_API_KEY_LENGTH) {
    return {
      valid: false,
      reason: `API key exceeds the maximum allowed length (${MAX_AI_API_KEY_LENGTH} characters).`,
    };
  }
  if (SAFE_KEY_CONTROL_OR_WHITESPACE.test(trimmed)) {
    return {
      valid: false,
      reason: "API key contains whitespace or unsafe control characters.",
    };
  }
  return { valid: true, normalizedKey: trimmed };
}

/**
 * Normalizes and strictly validates a Gemini model identifier so it cannot inject
 * path traversal (`..`), slashes, query strings, fragments, or foreign hosts.
 */
export function normalizeGeminiModelId(
  rawModel: unknown
): { valid: true; modelId: string } | { valid: false; reason: string } {
  if (typeof rawModel !== "string") {
    return { valid: false, reason: "Model identifier must be a non-empty string." };
  }
  const trimmed = rawModel.trim();
  if (!trimmed) {
    return { valid: false, reason: "Model identifier cannot be empty." };
  }
  if (
    trimmed.includes("..") ||
    trimmed.includes("?") ||
    trimmed.includes("#") ||
    trimmed.includes("\\") ||
    trimmed.includes("%") ||
    trimmed.includes("@") ||
    trimmed.includes("://")
  ) {
    return {
      valid: false,
      reason: "Model identifier contains forbidden URL or path-traversal characters.",
    };
  }

  const candidate = trimmed.startsWith("models/")
    ? trimmed.slice("models/".length)
    : trimmed;

  if (!SAFE_MODEL_ID_PATTERN.test(candidate)) {
    return {
      valid: false,
      reason: "Model identifier contains unsupported characters or exceeds 100 chars.",
    };
  }

  return { valid: true, modelId: candidate };
}

/**
 * Manages global BYOK AI provider credentials inside VS Code SecretStorage and
 * tracks host-side model verification invalidation cleanly without network calls.
 */
export class AiCredentialService {
  private selectedModels: Record<AiProviderId, string> = {
    gemini: DEFAULT_GEMINI_MODEL,
  };

  private verificationStates: Record<
    AiProviderId,
    {
      status: AiModelVerificationState;
      verifiedAt?: string;
      availableModelsCount?: number;
    }
  > = {
    gemini: { status: "unverified" },
  };

  private revisionCounter = 0;

  /**
   * Opaque host-owned credential revisions completely independent of raw API keys or hashes.
   */
  private credentialRevisions: Record<AiProviderId, string> = {
    gemini: this.createOpaqueRevision(),
  };

  constructor(
    private readonly secretStore: SecretStore,
    private readonly onStateInvalidated?: (provider: AiProviderId) => void
  ) {}

  private createOpaqueRevision(): string {
    this.revisionCounter += 1;
    return `credrev_${this.revisionCounter}_${randomUUID()}`;
  }

  private rotateCredentialRevision(provider: AiProviderId = "gemini"): void {
    this.credentialRevisions[provider] = this.createOpaqueRevision();
  }

  public getCredentialRevision(provider: AiProviderId = "gemini"): string {
    return this.credentialRevisions[provider];
  }

  private getLogicalKey(provider: AiProviderId): string {
    if (provider === "gemini") {
      return AI_GEMINI_SECRET_KEY;
    }
    throw new Error(`Unsupported AI provider "${String(provider)}".`);
  }

  public getSelectedModel(provider: AiProviderId = "gemini"): string {
    return this.selectedModels[provider];
  }

  public setSelectedModel(
    provider: AiProviderId,
    rawModel: string
  ): { ok: true; model: string } | { ok: false; reason: string } {
    const check = normalizeGeminiModelId(rawModel);
    if (!check.valid) {
      return { ok: false, reason: check.reason };
    }
    if (this.selectedModels[provider] !== check.modelId) {
      this.selectedModels[provider] = check.modelId;
      this.invalidateVerification(provider);
    }
    return { ok: true, model: check.modelId };
  }

  public invalidateVerification(provider: AiProviderId = "gemini"): void {
    this.verificationStates[provider] = {
      status: "unverified",
      verifiedAt: undefined,
      availableModelsCount: undefined,
    };
    this.onStateInvalidated?.(provider);
  }

  public markModelVerification(
    provider: AiProviderId,
    status: AiModelVerificationState,
    details?: { verifiedAt?: string; availableModelsCount?: number }
  ): void {
    this.verificationStates[provider] = {
      status,
      verifiedAt: status === "verified" ? details?.verifiedAt : undefined,
      availableModelsCount: details?.availableModelsCount,
    };
  }

  public async saveApiKey(
    rawKey: string,
    provider: AiProviderId = "gemini"
  ): Promise<void> {
    const check = validateAiApiKeyInput(rawKey);
    if (!check.valid) {
      throw new Error(check.reason);
    }
    await this.secretStore.setSecret(
      this.getLogicalKey(provider),
      check.normalizedKey
    );
    // Saving or replacing a credential rotates the opaque revision and invalidates prior approvals/verification
    this.rotateCredentialRevision(provider);
    this.invalidateVerification(provider);
  }

  public async configureApiKeyInteractive(
    promptProvider: CredentialPromptProvider,
    options?: { provider?: AiProviderId; mode?: "configure" | "replace" }
  ): Promise<AiKeyConfigureResult> {
    const provider = options?.provider ?? "gemini";
    const existedBefore = await this.hasApiKey(provider);
    const isReplace = options?.mode === "replace" || existedBefore;

    const raw = await promptProvider.promptForSecret({
      title: isReplace
        ? "Reqly AI: Replace Gemini API Key"
        : "Reqly AI: Enter Gemini API Key",
      prompt:
        "Stored globally in encrypted VS Code SecretStorage (reqly.ai.gemini.apiKey). Never saved in workspace files or sent to discovered APIs.",
      placeHolder: "Paste your Gemini API key (input is masked)",
      password: true,
    });

    if (raw === undefined) {
      return { status: "cancelled", preserved: existedBefore };
    }

    const check = validateAiApiKeyInput(raw);
    if (!check.valid) {
      return {
        status: "invalid",
        reason: check.reason,
        preserved: existedBefore,
      };
    }

    await this.secretStore.setSecret(
      this.getLogicalKey(provider),
      check.normalizedKey
    );
    this.rotateCredentialRevision(provider);
    this.invalidateVerification(provider);
    return { status: "saved" };
  }

  /**
   * Retrieves the API key strictly inside the extension host. Never forward
   * the return value to webviews, storage files, URLs, or logs.
   */
  public async getApiKey(
    provider: AiProviderId = "gemini"
  ): Promise<string | undefined> {
    const raw = await this.secretStore.getSecret(this.getLogicalKey(provider));
    if (!raw || typeof raw !== "string") {
      return undefined;
    }
    const check = validateAiApiKeyInput(raw);
    return check.valid ? check.normalizedKey : undefined;
  }

  public async hasApiKey(provider: AiProviderId = "gemini"): Promise<boolean> {
    const key = await this.getApiKey(provider);
    return Boolean(key);
  }

  public async deleteApiKey(provider: AiProviderId = "gemini"): Promise<void> {
    await this.secretStore.deleteSecret(this.getLogicalKey(provider));
    this.rotateCredentialRevision(provider);
    this.invalidateVerification(provider);
  }

  /**
   * Returns strictly non-secret provider status suitable for UI projection.
   */
  public async getProviderStatus(
    provider: AiProviderId = "gemini"
  ): Promise<AiProviderStatus> {
    const hasApiKey = await this.hasApiKey(provider);
    const ver = this.verificationStates[provider];
    return {
      provider,
      hasApiKey,
      selectedModel: this.selectedModels[provider],
      modelStatus: ver.status,
      credentialRevision: this.credentialRevisions[provider],
      availableModelsCount: ver.availableModelsCount,
      lastVerifiedAt: ver.verifiedAt,
    };
  }
}
