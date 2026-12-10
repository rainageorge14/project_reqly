import * as crypto from "node:crypto";
import { AuthenticationConfiguration } from "../types/api";

const TOKEN_HEADER_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/;
const CRLF_OR_NUL_PATTERN = /[\r\n\0]/;
const SAFE_SCOPE_KEY_PATTERN = /^[a-zA-Z0-9._:@/-]{1,96}$/;

export const RESTRICTED_TRANSPORT_HEADERS: ReadonlySet<string> = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "upgrade",
  "te",
  "trailer",
  "proxy-authorization",
  "proxy-authenticate",
  "proxy-connection",
  "accept-encoding",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "forwarded",
  "via",
]);

/**
 * Minimal SecretStorage abstraction satisfied by `SecretStorageService` without
 * coupling unit tests to the VS Code Extension Host runtime.
 */
export interface SecretStore {
  getSecret(key: string): Promise<string | undefined>;
  setSecret(key: string, value: string): Promise<void>;
  deleteSecret(key: string): Promise<void>;
}

/**
 * Masked credential entry interface prepared for Phase 2D native VS Code prompts.
 */
export interface CredentialPromptProvider {
  promptForSecret(options: {
    title: string;
    prompt: string;
    placeHolder?: string;
    password: true;
  }): Promise<string | undefined>;
}

export interface ResolvedAuthentication {
  hadAuth: boolean;
  header?: { name: string; value: string };
  queryParam?: { name: string; value: string };
  sensitiveValues: string[];
}

export type AuthResolutionResult =
  | { ok: true; auth: ResolvedAuthentication }
  | { ok: false; code: "MISSING_CREDENTIALS" | "INVALID_REQUEST"; message: string };

/**
 * Computes a short, deterministic digest for isolating credentials per workspace.
 */
export function computeWorkspaceScopeDigest(workspaceScopeId: string): string {
  const normalized = workspaceScopeId.trim() || "default-workspace";
  return crypto.createHash("sha256").update(normalized).digest("hex").slice(0, 16);
}

export function computeOriginDigest(targetOrigin: string): string {
  const normalized = new URL(targetOrigin).origin.toLowerCase();
  return crypto.createHash("sha256").update(normalized).digest("hex").slice(0, 12);
}

/**
 * Builds a workspace- and optional origin-scoped secret key so credentials never
 * leak or get forwarded across unrelated workspaces, origins, or localhost ports.
 */
export function buildScopedSecretKey(
  workspaceScopeId: string,
  scopeKey: string,
  targetOrigin?: string
): string {
  const trimmed = scopeKey.trim();
  if (!SAFE_SCOPE_KEY_PATTERN.test(trimmed)) {
    throw new Error("Invalid credential scope key identifier.");
  }
  const digest = computeWorkspaceScopeDigest(workspaceScopeId);
  if (targetOrigin) {
    const oriDigest = computeOriginDigest(targetOrigin);
    return `ws.${digest}.ori.${oriDigest}.${trimmed}`;
  }
  return `ws.${digest}.${trimmed}`;
}

/**
 * Strips bearer tokens, Basic auth credentials, URL userinfo, query parameters,
 * and explicit secret values from strings before logging or returning to webviews.
 */
export function sanitizeErrorMessage(
  rawMessage: string,
  extraSecrets: readonly string[] = []
): string {
  let sanitized = (rawMessage || "Unknown error").replace(/[\r\n\0]+/g, " ");

  for (const secret of extraSecrets) {
    if (secret && secret.length >= 4) {
      sanitized = sanitized.split(secret).join("[REDACTED]");
    }
  }

  // Redact Authorization schemes
  sanitized = sanitized.replace(
    /\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*/gi,
    "$1 [REDACTED]"
  );

  // Redact JWTs
  sanitized = sanitized.replace(
    /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g,
    "[REDACTED]"
  );

  // Redact URL embedded credentials (http://user:pass@host)
  sanitized = sanitized.replace(
    /(https?:\/\/)([^\s/@]+):([^\s/@]+)@/gi,
    "$1[REDACTED]@"
  );

  // Redact key-value cookie/token/secret headers or parameters
  sanitized = sanitized.replace(
    /\b(set-cookie2?|cookie|authorization|proxy-authorization|session(?:id)?|access[_-]?token|refresh[_-]?token|api[_-]?key|x-api-key|secret|password)\s*[:=]\s*([^\s;,]+)/gi,
    "$1=[REDACTED]"
  );

  // Redact sensitive query string values
  sanitized = sanitized.replace(
    /([?&](?:api[_-]?key|token|access_token|secret|password|auth|key)=)([^&\s]+)/gi,
    "$1[REDACTED]"
  );

  return sanitized;
}

/**
 * Resolves workspace-scoped authentication secrets inside the extension host.
 * Raw credentials are never returned to webviews or persisted into history/workspaceState.
 */
export class AuthResolver {
  private readonly workspaceDigest: string;

  constructor(
    private readonly secretStore: SecretStore,
    private readonly workspaceScopeId: string
  ) {
    this.workspaceDigest = computeWorkspaceScopeDigest(workspaceScopeId);
  }

  public qualifySecretKey(
    secretKeyId: string,
    targetOrigin?: string
  ): { ok: true; key: string } | { ok: false; message: string } {
    const trimmed = secretKeyId.trim();
    if (!trimmed) {
      return { ok: false, message: "Authentication secret reference key is empty." };
    }

    const expectedWsPrefix = `ws.${this.workspaceDigest}.`;
    if (trimmed.startsWith("ws.")) {
      if (!trimmed.startsWith(expectedWsPrefix)) {
        return {
          ok: false,
          message:
            "Credential key belongs to a different workspace scope and cannot be reused.",
        };
      }
      const afterWs = trimmed.slice(expectedWsPrefix.length);
      if (targetOrigin) {
        const expectedOriPrefix = `ori.${computeOriginDigest(targetOrigin)}.`;
        if (afterWs.startsWith("ori.")) {
          if (!afterWs.startsWith(expectedOriPrefix)) {
            return {
              ok: false,
              message:
                "Credential key is bound to a different origin/port and will not be forwarded.",
            };
          }
          return { ok: true, key: trimmed };
        }
        return { ok: true, key: `${expectedWsPrefix}${expectedOriPrefix}${afterWs}` };
      }
      return { ok: true, key: trimmed };
    }

    if (targetOrigin) {
      const oriDigest = computeOriginDigest(targetOrigin);
      return { ok: true, key: `${expectedWsPrefix}ori.${oriDigest}.${trimmed}` };
    }
    return { ok: true, key: `${expectedWsPrefix}${trimmed}` };
  }

  public async saveSecret(
    scopeKey: string,
    secretValue: string,
    targetOrigin?: string
  ): Promise<void> {
    if (!secretValue || CRLF_OR_NUL_PATTERN.test(secretValue)) {
      throw new Error("Credential value cannot be empty or contain control characters.");
    }
    const scopedKey = buildScopedSecretKey(
      this.workspaceScopeId,
      scopeKey,
      targetOrigin
    );
    await this.secretStore.setSecret(scopedKey, secretValue);
  }

  public async deleteSecret(scopeKey: string, targetOrigin?: string): Promise<void> {
    const scopedKey = buildScopedSecretKey(
      this.workspaceScopeId,
      scopeKey,
      targetOrigin
    );
    await this.secretStore.deleteSecret(scopedKey);
  }

  public async hasSecret(scopeKey: string, targetOrigin?: string): Promise<boolean> {
    const scopedKey = buildScopedSecretKey(
      this.workspaceScopeId,
      scopeKey,
      targetOrigin
    );
    const val = await this.secretStore.getSecret(scopedKey);
    return typeof val === "string" && val.length > 0;
  }

  public async promptAndSaveSecret(
    promptProvider: CredentialPromptProvider,
    options: {
      scopeKey: string;
      title: string;
      prompt: string;
      placeHolder?: string;
      targetOrigin?: string;
    }
  ): Promise<boolean> {
    const entered = await promptProvider.promptForSecret({
      title: options.title,
      prompt: options.prompt,
      placeHolder: options.placeHolder,
      password: true,
    });
    if (entered === undefined || entered.trim() === "") {
      return false;
    }
    await this.saveSecret(options.scopeKey, entered, options.targetOrigin);
    return true;
  }

  /**
   * Checks strictly inside the extension host whether a credential exists in
   * SecretStorage for the supplied configuration & origin without returning the secret value.
   */
  public async hasCredentialForAuth(
    auth: AuthenticationConfiguration,
    targetOrigin?: string
  ): Promise<{ ok: boolean; reason?: string }> {
    if (auth.type === "none") {
      return { ok: true };
    }
    const qualified =
      auth.type === "apiKey"
        ? this.qualifySecretKey(auth.secretKeyId)
        : this.qualifySecretKey(auth.secretKeyId, targetOrigin);
    if (!qualified.ok) {
      return { ok: false, reason: qualified.message };
    }
    const secret = await this.secretStore.getSecret(qualified.key);
    if (typeof secret !== "string" || secret.length === 0) {
      return {
        ok: false,
        reason: "Configured authentication credential is missing from SecretStorage.",
      };
    }
    return { ok: true };
  }

  public async resolve(input: {
    auth: AuthenticationConfiguration;
    customHeaders: ReadonlyArray<{ key: string; value: string }>;
    customQueryParams: ReadonlyArray<{ key: string; value: string }>;
    targetOrigin?: string;
  }): Promise<AuthResolutionResult> {
    const { auth, customHeaders, customQueryParams, targetOrigin } = input;

    if (auth.type === "none") {
      return {
        ok: true,
        auth: { hadAuth: false, sensitiveValues: [] },
      };
    }

    if (auth.type === "bearer") {
      const hasConflict = customHeaders.some(
        (h) => h.key.trim().toLowerCase() === "authorization"
      );
      if (hasConflict) {
        return {
          ok: false,
          code: "INVALID_REQUEST",
          message:
            "Conflicting authentication: custom Authorization header cannot be combined with Bearer authentication.",
        };
      }

      const qualified = this.qualifySecretKey(auth.secretKeyId, targetOrigin);
      if (!qualified.ok) {
        return { ok: false, code: "INVALID_REQUEST", message: qualified.message };
      }

      const token = await this.secretStore.getSecret(qualified.key);
      if (!token) {
        return {
          ok: false,
          code: "MISSING_CREDENTIALS",
          message: "Bearer token credential is missing from extension SecretStorage.",
        };
      }
      if (CRLF_OR_NUL_PATTERN.test(token)) {
        return {
          ok: false,
          code: "INVALID_REQUEST",
          message: "Stored Bearer token contains invalid control characters.",
        };
      }

      return {
        ok: true,
        auth: {
          hadAuth: true,
          header: { name: "Authorization", value: `Bearer ${token}` },
          sensitiveValues: [token, `Bearer ${token}`],
        },
      };
    }

    if (auth.type === "basic") {
      const hasConflict = customHeaders.some(
        (h) => h.key.trim().toLowerCase() === "authorization"
      );
      if (hasConflict) {
        return {
          ok: false,
          code: "INVALID_REQUEST",
          message:
            "Conflicting authentication: custom Authorization header cannot be combined with Basic authentication.",
        };
      }

      if (
        !auth.username ||
        CRLF_OR_NUL_PATTERN.test(auth.username) ||
        auth.username.includes(":")
      ) {
        return {
          ok: false,
          code: "INVALID_REQUEST",
          message:
            "Basic auth username must be non-empty and cannot contain ':' or control characters.",
        };
      }

      const qualified = this.qualifySecretKey(auth.secretKeyId, targetOrigin);
      if (!qualified.ok) {
        return { ok: false, code: "INVALID_REQUEST", message: qualified.message };
      }

      const password = await this.secretStore.getSecret(qualified.key);
      if (!password) {
        return {
          ok: false,
          code: "MISSING_CREDENTIALS",
          message: "Basic authentication password is missing from extension SecretStorage.",
        };
      }
      if (CRLF_OR_NUL_PATTERN.test(password)) {
        return {
          ok: false,
          code: "INVALID_REQUEST",
          message: "Stored Basic password contains invalid control characters.",
        };
      }

      const encoded = Buffer.from(`${auth.username}:${password}`, "utf8").toString(
        "base64"
      );
      return {
        ok: true,
        auth: {
          hadAuth: true,
          header: { name: "Authorization", value: `Basic ${encoded}` },
          sensitiveValues: [password, encoded, `Basic ${encoded}`],
        },
      };
    }

    // API Key (header or query)
    const keyName = auth.headerName.trim();
    if (!keyName || CRLF_OR_NUL_PATTERN.test(keyName)) {
      return {
        ok: false,
        code: "INVALID_REQUEST",
        message: "API key parameter/header name is invalid.",
      };
    }

    if (auth.location === "header") {
      if (!TOKEN_HEADER_PATTERN.test(keyName)) {
        return {
          ok: false,
          code: "INVALID_REQUEST",
          message: `API key header name "${keyName}" contains invalid header characters.`,
        };
      }
      const lowerName = keyName.toLowerCase();
      if (RESTRICTED_TRANSPORT_HEADERS.has(lowerName)) {
        return {
          ok: false,
          code: "INVALID_REQUEST",
          message: `Restricted transport header "${keyName}" cannot be used for API key authentication.`,
        };
      }
      const hasConflict = customHeaders.some(
        (h) => h.key.trim().toLowerCase() === lowerName
      );
      if (hasConflict) {
        return {
          ok: false,
          code: "INVALID_REQUEST",
          message: `Conflicting authentication: custom header "${keyName}" duplicates API key header.`,
        };
      }
    } else {
      const hasQueryConflict = customQueryParams.some(
        (q) => q.key.trim() === keyName
      );
      if (hasQueryConflict) {
        return {
          ok: false,
          code: "INVALID_REQUEST",
          message: `Conflicting authentication: custom query parameter "${keyName}" duplicates API key query parameter.`,
        };
      }
    }

    const qualified = this.qualifySecretKey(auth.secretKeyId);
    if (!qualified.ok) {
      return { ok: false, code: "INVALID_REQUEST", message: qualified.message };
    }

    const apiKey = await this.secretStore.getSecret(qualified.key);
    if (!apiKey) {
      return {
        ok: false,
        code: "MISSING_CREDENTIALS",
        message: "API key credential is missing from extension SecretStorage.",
      };
    }
    if (CRLF_OR_NUL_PATTERN.test(apiKey)) {
      return {
        ok: false,
        code: "INVALID_REQUEST",
        message: "Stored API key contains invalid control characters.",
      };
    }

    if (auth.location === "header") {
      return {
        ok: true,
        auth: {
          hadAuth: true,
          header: { name: keyName, value: apiKey },
          sensitiveValues: [apiKey],
        },
      };
    }

    return {
      ok: true,
      auth: {
        hadAuth: true,
        queryParam: { name: keyName, value: apiKey },
        sensitiveValues: [apiKey],
      },
    };
  }
}
