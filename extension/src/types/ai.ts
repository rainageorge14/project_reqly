export type AiProviderId = "gemini";

export type AiModelVerificationState = "unverified" | "verified" | "invalid";

export type AiErrorCode =
  | "AI_KEY_MISSING"
  | "AI_KEY_INVALID"
  | "AI_ACCESS_DENIED"
  | "AI_MODEL_UNSUPPORTED"
  | "AI_RATE_LIMITED"
  | "AI_QUOTA_EXHAUSTED"
  | "AI_TIMEOUT"
  | "AI_NETWORK_ERROR"
  | "AI_CANCELLED"
  | "AI_MALFORMED_RESPONSE"
  | "AI_CONCURRENT_BLOCKED"
  | "AI_PROVIDER_UNAVAILABLE"
  | "AI_RESPONSE_TOO_LARGE";

export interface AiProviderError {
  code: AiErrorCode;
  provider: AiProviderId;
  message: string;
  httpStatus?: number;
  retryAfterSeconds?: number;
  retryable: boolean;
}

export interface AiModelMetadata {
  id: string;
  displayName: string;
  description?: string;
  supportedGenerationMethods: string[];
  inputTokenLimit?: number;
  outputTokenLimit?: number;
  supportsGenerateContent: boolean;
  /**
   * Model metadata confirms endpoint/operation support only — never available quota.
   */
  metadataVerifiedOnly: true;
}

export interface AiModelVerificationResult {
  provider: AiProviderId;
  model: string;
  status: AiModelVerificationState;
  verifiedAt?: string;
  modelMetadata?: AiModelMetadata;
  error?: AiProviderError;
}

/**
 * Safe webview-projectable AI provider state. Never contains raw API keys.
 */
export interface AiProviderStatus {
  provider: AiProviderId;
  hasApiKey: boolean;
  selectedModel: string;
  modelStatus: AiModelVerificationState;
  availableModelsCount?: number;
  lastVerifiedAt?: string;
  lastErrorCode?: AiErrorCode;
}

export interface AiProviderRequest {
  model: string;
  systemInstruction: string;
  prompt: string;
  responseMimeType?: "application/json";
  responseSchema?: Record<string, unknown>;
  temperature?: number;
  maxOutputTokens?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface AiProviderResponse {
  provider: AiProviderId;
  model: string;
  text: string;
  finishReason?: string;
  usageMetadata?: {
    promptTokenCount?: number;
    candidatesTokenCount?: number;
    totalTokenCount?: number;
  };
  latencyMs: number;
}

export interface AiProvider {
  readonly providerId: AiProviderId;

  listModels(options?: {
    signal?: AbortSignal;
    timeoutMs?: number;
    maxModels?: number;
  }): Promise<
    | { ok: true; models: AiModelMetadata[] }
    | { ok: false; error: AiProviderError }
  >;

  verifyModel(
    model: string,
    options?: {
      signal?: AbortSignal;
      timeoutMs?: number;
    }
  ): Promise<AiModelVerificationResult>;

  generateContent(
    request: AiProviderRequest
  ): Promise<
    | { ok: true; response: AiProviderResponse }
    | { ok: false; error: AiProviderError }
  >;
}
