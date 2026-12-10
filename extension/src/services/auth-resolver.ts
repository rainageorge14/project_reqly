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

/**
 * Builds a workspace-scoped secret key so credentials never leak or collide across
 * unrelated workspaces or repositories.
 */
export function buildScopedSecretKey(workspaceScopeId: string, scopeKey: string): string {
  const trimmed = scopeKey.trim();
  if (!SAFE_SCOPE_KEY_PATTERN.test(trimmed)) {
    throw new Error("Invalid credential scope key identifier.");
  }
  const digest = computeWorkspaceScopeDigest(workspaceScopeId);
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
  let sanitized = rawMessage || "Unknown error";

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

  // Redact URL embedded credentials (http://user:pass@host)
  sanitized = sanitized.replace(
    /(https?:\/\/)([^\s/@]+):([^\s/@]+)@/gi,
    "$1[REDACTED]@"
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
    secretKeyId: string
  ): { ok: true; key: string } | { ok: false; message: string } {
    const trimmed = secretKeyId.trim();
    if (!trimmed) {
      return { ok: false, message: "Authentication secret reference key is empty." };
    }

    const expectedPrefix = `ws.${this.workspaceDigest}.`;
    if (trimmed.startsWith("ws.")) {
      if (!trimmed.startsWith(expectedPrefix)) {
        return {
          ok: false,
          message:
            "Credential key belongs to a different workspace scope and cannot be reused.",
        };
      }
      return { ok: true, key: trimmed };
    }

    return { ok: true, key: `${expectedPrefix}${trimmed}` };
  }

  public async saveSecret(scopeKey: string, secretValue: string): Promise<void> {
    if (!secretValue || CRLF_OR_NUL_PATTERN.test(secretValue)) {
      throw new Error("Credential value cannot be empty or contain control characters.");
    }
    const scopedKey = buildScopedSecretKey(this.workspaceScopeId, scopeKey);
    await this.secretStore.setSecret(scopedKey, secretValue);
  }

  public async deleteSecret(scopeKey: string): Promise<void> {
    const scopedKey = buildScopedSecretKey(this.workspaceScopeId, scopeKey);
    await this.secretStore.deleteSecret(scopedKey);
  }

  public async hasSecret(scopeKey: string): Promise<boolean> {
    const scopedKey = buildScopedSecretKey(this.workspaceScopeId, scopeKey);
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
    await this.saveSecret(options.scopeKey, entered);
    return true;
  }

  public async resolve(input: {
    auth: AuthenticationConfiguration;
    customHeaders: ReadonlyArray<{ key: string; value: string }>;
    customQueryParams: ReadonlyArray<{ key: string; value: string }>;
  }): Promise<AuthResolutionResult> {
    const { auth, customHeaders, customQueryParams } = input;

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

      const qualified = this.qualifySecretKey(auth.secretKeyId);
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

      const qualified = this.qualifySecretKey(auth.secretKeyId);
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
