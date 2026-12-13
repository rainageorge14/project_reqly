import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { isSensitiveHeaderName, isSensitiveQueryParamName } from "./security";

export { isSensitiveHeaderName, isSensitiveQueryParamName };
export const REDACTED_PLACEHOLDER = "[REDACTED]";

export interface EncryptedCredentialEnvelope {
  __reqlyEnc: "aes-256-gcm-v1";
  keyVersion: 1;
  iv: string;
  tag: string;
  ciphertext: string;
}

export interface CredentialCryptoOptions {
  /** Additional authenticated data binding ciphertext to project & header context */
  aadContext?: string;
  /** Optional explicit 32-byte key override for isolated deterministic testing */
  encryptionKeyOverride?: Buffer;
}

const KEY_LENGTH_BYTES = 32;
const IV_LENGTH_BYTES = 12;
const AUTH_TAG_LENGTH_BYTES = 16;

function assertServerOnly(): void {
  if (typeof window !== "undefined") {
    throw new Error(
      "Target credential cryptography cannot be invoked inside browser contexts."
    );
  }
}

/**
 * Loads the 256-bit AES encryption key from server-only environment variables.
 * Never exposed to client components.
 */
export function resolveTargetCredentialEncryptionKey(
  override?: Buffer
): Buffer {
  assertServerOnly();

  if (override) {
    if (override.length !== KEY_LENGTH_BYTES) {
      throw new Error("Encryption key override must be exactly 32 bytes (256 bits).");
    }
    return override;
  }

  const rawEnvKey = process.env.TARGET_CREDENTIAL_ENCRYPTION_KEY?.trim();
  if (rawEnvKey) {
    if (/^[0-9a-fA-F]{64}$/.test(rawEnvKey)) {
      return Buffer.from(rawEnvKey, "hex");
    }
    const decoded = Buffer.from(rawEnvKey, "base64");
    if (decoded.length === KEY_LENGTH_BYTES) {
      return decoded;
    }
    return createHash("sha256").update(rawEnvKey, "utf8").digest();
  }

  if (process.env.NODE_ENV === "production") {
    throw new Error(
      "TARGET_CREDENTIAL_ENCRYPTION_KEY is missing in production environment."
    );
  }

  // Deterministic non-production key derived with domain separation for local development/tests
  const devSeed =
    process.env.SESSION_SECRET || "reqly-dev-target-credential-key-seed";
  return createHash("sha256")
    .update(`reqly:target-credential-v1:${devSeed}`, "utf8")
    .digest();
}

/** Shared helper to encrypt sensitive entries in any flat map (headers or queryParams). */

export function isEncryptedCredentialEnvelope(
  value: unknown
): value is EncryptedCredentialEnvelope {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const obj = value as Record<string, unknown>;
  return (
    obj.__reqlyEnc === "aes-256-gcm-v1" &&
    obj.keyVersion === 1 &&
    typeof obj.iv === "string" &&
    typeof obj.tag === "string" &&
    typeof obj.ciphertext === "string"
  );
}

/**
 * Encrypts a plaintext credential using authenticated AES-256-GCM encryption.
 */
export function encryptTargetCredential(
  plaintext: string,
  options: CredentialCryptoOptions = {}
): EncryptedCredentialEnvelope {
  assertServerOnly();
  const key = resolveTargetCredentialEncryptionKey(options.encryptionKeyOverride);
  const iv = randomBytes(IV_LENGTH_BYTES);

  const cipher = createCipheriv("aes-256-gcm", key, iv, {
    authTagLength: AUTH_TAG_LENGTH_BYTES,
  });

  if (options.aadContext) {
    cipher.setAAD(Buffer.from(options.aadContext, "utf8"));
  }

  const encrypted = Buffer.concat([
    cipher.update(plaintext, "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();

  return {
    __reqlyEnc: "aes-256-gcm-v1",
    keyVersion: 1,
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    ciphertext: encrypted.toString("base64"),
  };
}

/**
 * Decrypts and authenticates an AES-256-GCM encrypted credential envelope.
 * Throws if ciphertext, IV, authentication tag, or AAD context has been tampered with.
 */
export function decryptTargetCredential(
  envelope: EncryptedCredentialEnvelope,
  options: CredentialCryptoOptions = {}
): string {
  assertServerOnly();
  if (!isEncryptedCredentialEnvelope(envelope)) {
    throw new Error("Invalid encrypted credential envelope.");
  }

  const key = resolveTargetCredentialEncryptionKey(options.encryptionKeyOverride);
  const iv = Buffer.from(envelope.iv, "base64");
  const tag = Buffer.from(envelope.tag, "base64");
  const ciphertext = Buffer.from(envelope.ciphertext, "base64");

  if (iv.length !== IV_LENGTH_BYTES || tag.length !== AUTH_TAG_LENGTH_BYTES) {
    throw new Error("Malformed encrypted credential parameters.");
  }

  const decipher = createDecipheriv("aes-256-gcm", key, iv, {
    authTagLength: AUTH_TAG_LENGTH_BYTES,
  });

  if (options.aadContext) {
    decipher.setAAD(Buffer.from(options.aadContext, "utf8"));
  }

  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final(),
  ]);

  return decrypted.toString("utf8");
}

function encryptSensitiveMapForStorage(
  map: Record<string, unknown> | undefined | null,
  projectId: string,
  aadPrefix: string,
  isSensitiveKey: (key: string) => boolean,
  encryptionKeyOverride?: Buffer
): Record<string, string | EncryptedCredentialEnvelope> {
  assertServerOnly();
  if (!map || typeof map !== "object" || Array.isArray(map)) {
    return {};
  }

  const stored: Record<string, string | EncryptedCredentialEnvelope> = {};
  for (const [key, rawVal] of Object.entries(map)) {
    if (isEncryptedCredentialEnvelope(rawVal)) {
      stored[key] = rawVal;
      continue;
    }
    if (typeof rawVal !== "string") continue;

    if (isSensitiveKey(key) && rawVal.length > 0 && rawVal !== REDACTED_PLACEHOLDER) {
      stored[key] = encryptTargetCredential(rawVal, {
        aadContext: `${projectId}:${aadPrefix}${key.toLowerCase()}`,
        encryptionKeyOverride,
      });
    } else if (rawVal !== REDACTED_PLACEHOLDER) {
      stored[key] = rawVal;
    }
  }

  return stored;
}

function decryptSensitiveMapForServerExecution(
  map: Record<string, unknown> | undefined | null,
  projectId: string,
  aadPrefix: string,
  isSensitiveKey: (key: string) => boolean,
  encryptionKeyOverride?: Buffer
): {
  values: Record<string, string>;
  secretsToScrub: string[];
} {
  assertServerOnly();
  if (!map || typeof map !== "object" || Array.isArray(map)) {
    return { values: {}, secretsToScrub: [] };
  }

  const resolved: Record<string, string> = {};
  const secretsToScrub: string[] = [];

  for (const [key, rawVal] of Object.entries(map)) {
    if (isEncryptedCredentialEnvelope(rawVal)) {
      const plaintext = decryptTargetCredential(rawVal, {
        aadContext: `${projectId}:${aadPrefix}${key.toLowerCase()}`,
        encryptionKeyOverride,
      });
      resolved[key] = plaintext;
      if (plaintext) secretsToScrub.push(plaintext);
    } else if (typeof rawVal === "string") {
      // Safe backward compatibility for legacy stored plaintext credentials
      resolved[key] = rawVal;
      if (isSensitiveKey(key) && rawVal && rawVal !== REDACTED_PLACEHOLDER) {
        secretsToScrub.push(rawVal);
      }
    }
  }

  return { values: resolved, secretsToScrub };
}

function maskSensitiveMapForClient(
  map: Record<string, unknown> | undefined | null,
  isSensitiveKey: (key: string) => boolean
): Record<string, string> {
  if (!map || typeof map !== "object" || Array.isArray(map)) {
    return {};
  }

  const masked: Record<string, string> = {};
  for (const [key, rawVal] of Object.entries(map)) {
    if (isEncryptedCredentialEnvelope(rawVal) || isSensitiveKey(key)) {
      masked[key] = REDACTED_PLACEHOLDER;
    } else if (typeof rawVal === "string") {
      masked[key] = rawVal;
    }
  }

  return masked;
}

function mergeSensitiveMapPreservingMasked(
  existingRaw: Record<string, unknown> | undefined | null,
  incoming: Record<string, unknown> | undefined | null,
  projectId: string,
  aadPrefix: string,
  isSensitiveKey: (key: string) => boolean,
  caseInsensitiveKeys: boolean,
  encryptionKeyOverride?: Buffer
): Record<string, string | EncryptedCredentialEnvelope> {
  assertServerOnly();
  if (!incoming || typeof incoming !== "object" || Array.isArray(incoming)) {
    return {};
  }

  const existingEntries =
    existingRaw && typeof existingRaw === "object" && !Array.isArray(existingRaw)
      ? Object.entries(existingRaw)
      : [];

  const findExisting = (targetKey: string): unknown => {
    const normalizedTarget = caseInsensitiveKeys ? targetKey.toLowerCase() : targetKey;
    for (const [k, v] of existingEntries) {
      const normalizedK = caseInsensitiveKeys ? k.toLowerCase() : k;
      if (normalizedK === normalizedTarget) return v;
    }
    return undefined;
  };

  const merged: Record<string, string | EncryptedCredentialEnvelope> = {};
  for (const [key, rawVal] of Object.entries(incoming)) {
    if (isEncryptedCredentialEnvelope(rawVal)) {
      merged[key] = rawVal;
      continue;
    }
    if (typeof rawVal !== "string") continue;

    if (rawVal === REDACTED_PLACEHOLDER) {
      const prev = findExisting(key);
      if (isEncryptedCredentialEnvelope(prev)) {
        merged[key] = prev;
      } else if (typeof prev === "string" && prev.length > 0 && prev !== REDACTED_PLACEHOLDER) {
        merged[key] = isSensitiveKey(key)
          ? encryptTargetCredential(prev, {
              aadContext: `${projectId}:${aadPrefix}${key.toLowerCase()}`,
              encryptionKeyOverride,
            })
          : prev;
      }
      continue;
    }

    if (isSensitiveKey(key) && rawVal.length > 0) {
      merged[key] = encryptTargetCredential(rawVal, {
        aadContext: `${projectId}:${aadPrefix}${key.toLowerCase()}`,
        encryptionKeyOverride,
      });
    } else {
      merged[key] = rawVal;
    }
  }

  return merged;
}

/**
 * Encrypts sensitive header values before persisting TestCase rows in PostgreSQL.
 * Non-sensitive headers remain plain strings; pre-encrypted envelopes are preserved.
 */
export function encryptSensitiveHeadersForStorage(
  headers: Record<string, unknown> | undefined | null,
  projectId: string,
  encryptionKeyOverride?: Buffer
): Record<string, string | EncryptedCredentialEnvelope> {
  return encryptSensitiveMapForStorage(
    headers,
    projectId,
    "",
    isSensitiveHeaderName,
    encryptionKeyOverride
  );
}

/**
 * Server-execution-only header decryption helper.
 * Supports both new AES-256-GCM encrypted headers and legacy plaintext headers safely.
 * Returns `secretsToScrub` so downstream error/log sanitizers never leak active values.
 */
export function decryptHeadersForServerExecution(
  headers: Record<string, unknown> | undefined | null,
  projectId: string,
  encryptionKeyOverride?: Buffer
): {
  headers: Record<string, string>;
  secretsToScrub: string[];
} {
  const { values, secretsToScrub } = decryptSensitiveMapForServerExecution(
    headers,
    projectId,
    "",
    isSensitiveHeaderName,
    encryptionKeyOverride
  );
  return { headers: values, secretsToScrub };
}

/**
 * Redacts all sensitive and encrypted headers so decrypted credentials and raw ciphertexts
 * are never returned through browser-facing APIs, SSR props, logs, or exports.
 */
export function maskHeadersForClient(
  headers: Record<string, unknown> | undefined | null
): Record<string, string> {
  return maskSensitiveMapForClient(headers, isSensitiveHeaderName);
}

/**
 * Safely updates persisted headers while preserving existing AES-256-GCM credentials
 * when the client returns masked `[REDACTED]` placeholders.
 */
export function mergeHeadersPreservingMasked(
  existingRawHeaders: Record<string, unknown> | undefined | null,
  incomingHeaders: Record<string, unknown> | undefined | null,
  projectId: string,
  encryptionKeyOverride?: Buffer
): Record<string, string | EncryptedCredentialEnvelope> {
  return mergeSensitiveMapPreservingMasked(
    existingRawHeaders,
    incomingHeaders,
    projectId,
    "",
    isSensitiveHeaderName,
    true,
    encryptionKeyOverride
  );
}

/** Encrypts sensitive query parameters (`api_key`, `token`, `auth`, `secret`, etc.) before storage. */
export function encryptSensitiveQueryParamsForStorage(
  queryParams: Record<string, unknown> | undefined | null,
  projectId: string,
  encryptionKeyOverride?: Buffer
): Record<string, string | EncryptedCredentialEnvelope> {
  return encryptSensitiveMapForStorage(
    queryParams,
    projectId,
    "qp:",
    isSensitiveQueryParamName,
    encryptionKeyOverride
  );
}

/** Server-only decryption for stored query parameters (supports encrypted & legacy plaintext). */
export function decryptQueryParamsForServerExecution(
  queryParams: Record<string, unknown> | undefined | null,
  projectId: string,
  encryptionKeyOverride?: Buffer
): {
  queryParams: Record<string, string>;
  secretsToScrub: string[];
} {
  const { values, secretsToScrub } = decryptSensitiveMapForServerExecution(
    queryParams,
    projectId,
    "qp:",
    isSensitiveQueryParamName,
    encryptionKeyOverride
  );
  return { queryParams: values, secretsToScrub };
}

/** Redacts sensitive/encrypted query parameters for browser APIs, SSR props, and exports. */
export function maskQueryParamsForClient(
  queryParams: Record<string, unknown> | undefined | null
): Record<string, string> {
  return maskSensitiveMapForClient(queryParams, isSensitiveQueryParamName);
}

/** Safely updates query parameters while preserving existing credentials sent back as `[REDACTED]`. */
export function mergeQueryParamsPreservingMasked(
  existingRawQueryParams: Record<string, unknown> | undefined | null,
  incomingQueryParams: Record<string, unknown> | undefined | null,
  projectId: string,
  encryptionKeyOverride?: Buffer
): Record<string, string | EncryptedCredentialEnvelope> {
  return mergeSensitiveMapPreservingMasked(
    existingRawQueryParams,
    incomingQueryParams,
    projectId,
    "qp:",
    isSensitiveQueryParamName,
    false,
    encryptionKeyOverride
  );
}

const SENSITIVE_BODY_FIELD_PATTERN =
  /password|secret|token|api[-_]?key|apikey|access[-_]?token|refresh[-_]?token|client[-_]?secret|private[-_]?key|credential|authorization|bearer/i;

export function isSensitiveBodyFieldName(fieldName: string): boolean {
  return SENSITIVE_BODY_FIELD_PATTERN.test(fieldName.trim());
}

/** Recursively encrypts sensitive leaf fields inside request body JSON before storage. */
export function encryptSensitiveJsonForStorage(
  value: unknown,
  projectId: string,
  encryptionKeyOverride?: Buffer,
  parentKey?: string
): unknown {
  assertServerOnly();
  if (value === null || value === undefined) return value;
  if (isEncryptedCredentialEnvelope(value)) return value;
  if (Array.isArray(value)) {
    return value.map((item) =>
      encryptSensitiveJsonForStorage(item, projectId, encryptionKeyOverride, parentKey)
    );
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = encryptSensitiveJsonForStorage(
        v,
        projectId,
        encryptionKeyOverride,
        k
      );
    }
    return out;
  }
  if (
    typeof value === "string" &&
    parentKey &&
    isSensitiveBodyFieldName(parentKey) &&
    value.length > 0 &&
    value !== REDACTED_PLACEHOLDER
  ) {
    return encryptTargetCredential(value, {
      aadContext: `${projectId}:body:${parentKey.toLowerCase()}`,
      encryptionKeyOverride,
    });
  }
  return value;
}

/** Recursively decrypts AES-256-GCM credentials inside request body JSON on the server only. */
export function decryptSensitiveJsonForServerExecution(
  value: unknown,
  projectId: string,
  encryptionKeyOverride?: Buffer
): { value: unknown; secretsToScrub: string[] } {
  assertServerOnly();
  const secretsToScrub: string[] = [];

  const walk = (node: unknown, parentKey?: string): unknown => {
    if (node === null || node === undefined) return node;
    if (isEncryptedCredentialEnvelope(node)) {
      const plaintext = decryptTargetCredential(node, {
        aadContext: parentKey ? `${projectId}:body:${parentKey.toLowerCase()}` : undefined,
        encryptionKeyOverride,
      });
      if (plaintext) secretsToScrub.push(plaintext);
      return plaintext;
    }
    if (Array.isArray(node)) {
      return node.map((item) => walk(item, parentKey));
    }
    if (typeof node === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        out[k] = walk(v, k);
      }
      return out;
    }
    if (
      typeof node === "string" &&
      parentKey &&
      isSensitiveBodyFieldName(parentKey) &&
      node.length > 0 &&
      node !== REDACTED_PLACEHOLDER
    ) {
      secretsToScrub.push(node);
    }
    return node;
  };

  return { value: walk(value), secretsToScrub };
}

/** Recursively masks sensitive fields and encrypted envelopes inside request body JSON for browsers. */
export function maskSensitiveJsonForClient(value: unknown, parentKey?: string): unknown {
  if (value === null || value === undefined) return value;
  if (isEncryptedCredentialEnvelope(value)) return REDACTED_PLACEHOLDER;
  if (Array.isArray(value)) {
    return value.map((item) => maskSensitiveJsonForClient(item, parentKey));
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = maskSensitiveJsonForClient(v, k);
    }
    return out;
  }
  if (
    typeof value === "string" &&
    parentKey &&
    isSensitiveBodyFieldName(parentKey) &&
    value.length > 0
  ) {
    return REDACTED_PLACEHOLDER;
  }
  return value;
}

/** Preserves existing encrypted JSON fields when updates echo back `[REDACTED]`. */
export function mergeJsonPreservingMasked(
  existingValue: unknown,
  incomingValue: unknown,
  projectId: string,
  encryptionKeyOverride?: Buffer,
  parentKey?: string
): unknown {
  assertServerOnly();
  if (incomingValue === undefined) return existingValue;
  if (incomingValue === null) return null;
  if (isEncryptedCredentialEnvelope(incomingValue)) return incomingValue;

  if (incomingValue === REDACTED_PLACEHOLDER) {
    if (isEncryptedCredentialEnvelope(existingValue)) {
      return existingValue;
    }
    if (
      typeof existingValue === "string" &&
      existingValue.length > 0 &&
      existingValue !== REDACTED_PLACEHOLDER &&
      parentKey &&
      isSensitiveBodyFieldName(parentKey)
    ) {
      return encryptTargetCredential(existingValue, {
        aadContext: `${projectId}:body:${parentKey.toLowerCase()}`,
        encryptionKeyOverride,
      });
    }
    return incomingValue;
  }

  if (Array.isArray(incomingValue)) {
    const prevArr = Array.isArray(existingValue) ? existingValue : [];
    return incomingValue.map((item, idx) =>
      mergeJsonPreservingMasked(
        prevArr[idx],
        item,
        projectId,
        encryptionKeyOverride,
        parentKey
      )
    );
  }

  if (typeof incomingValue === "object") {
    const prevObj =
      existingValue && typeof existingValue === "object" && !Array.isArray(existingValue)
        ? (existingValue as Record<string, unknown>)
        : {};
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(incomingValue as Record<string, unknown>)) {
      out[k] = mergeJsonPreservingMasked(
        prevObj[k],
        v,
        projectId,
        encryptionKeyOverride,
        k
      );
    }
    return out;
  }

  if (
    typeof incomingValue === "string" &&
    parentKey &&
    isSensitiveBodyFieldName(parentKey) &&
    incomingValue.length > 0
  ) {
    return encryptTargetCredential(incomingValue, {
      aadContext: `${projectId}:body:${parentKey.toLowerCase()}`,
      encryptionKeyOverride,
    });
  }

  return incomingValue;
}
