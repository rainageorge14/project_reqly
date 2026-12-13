export interface SessionUser {
  id: string;
  email: string;
  name: string | null;
}

export const SESSION_COOKIE_NAME = "reqly_session";
export const SESSION_EXPIRY_SECONDS = 60 * 60 * 24 * 7; // 7 days
export const MIN_SESSION_SECRET_LENGTH = 32;

const KNOWN_INSECURE_DEFAULTS = new Set([
  "reqly-fallback-secret-key-that-is-at-least-32-chars-long",
]);

const globalForDevSecret = globalThis as typeof globalThis & {
  __reqlyEphemeralDevSessionKey?: Uint8Array;
};

/**
 * Resolves the HMAC-SHA256 signing key from `SESSION_SECRET`.
 * - In production: fails closed (throws) if missing, too short, or a known insecure default.
 * - Outside production: uses configured `SESSION_SECRET`, or an ephemeral process-local CSPRNG key
 *   (never a predictable hardcoded fallback literal).
 */
export function resolveSessionSecretKey(): Uint8Array {
  const rawSecret = process.env.SESSION_SECRET?.trim();
  const isProd = process.env.NODE_ENV === "production";

  if (rawSecret) {
    if (KNOWN_INSECURE_DEFAULTS.has(rawSecret)) {
      if (isProd) {
        throw new Error(
          "Insecure default SESSION_SECRET value is forbidden in production."
        );
      }
    } else if (isProd && rawSecret.length < MIN_SESSION_SECRET_LENGTH) {
      throw new Error(
        `SESSION_SECRET must be at least ${MIN_SESSION_SECRET_LENGTH} characters long in production.`
      );
    }
    return new TextEncoder().encode(rawSecret);
  }

  if (isProd) {
    throw new Error(
      "SESSION_SECRET environment variable must be configured in production."
    );
  }

  if (!globalForDevSecret.__reqlyEphemeralDevSessionKey) {
    globalForDevSecret.__reqlyEphemeralDevSessionKey = crypto.getRandomValues(
      new Uint8Array(32)
    );
  }
  return globalForDevSecret.__reqlyEphemeralDevSessionKey;
}

function bufferToBase64Url(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function base64UrlToUint8Array(base64url: string): Uint8Array {
  let base64 = base64url.replace(/-/g, "+").replace(/_/g, "/");
  while (base64.length % 4) {
    base64 += "=";
  }
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Signs an HMAC-SHA256 session JWT with explicit `exp` and `iat` numeric claims.
 */
export async function signSessionJwt(payload: SessionUser): Promise<string> {
  const secretKey = resolveSessionSecretKey();
  const header = { alg: "HS256", typ: "JWT" };
  const nowSec = Math.floor(Date.now() / 1000);
  const exp = nowSec + SESSION_EXPIRY_SECONDS;
  const tokenPayload = { ...payload, exp, iat: nowSec };

  const encodedHeader = bufferToBase64Url(
    new TextEncoder().encode(JSON.stringify(header))
  );
  const encodedPayload = bufferToBase64Url(
    new TextEncoder().encode(JSON.stringify(tokenPayload))
  );
  const dataToSign = `${encodedHeader}.${encodedPayload}`;

  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    secretKey as unknown as BufferSource,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    cryptoKey,
    new TextEncoder().encode(dataToSign) as unknown as BufferSource
  );

  return `${dataToSign}.${bufferToBase64Url(signature)}`;
}

/**
 * Verifies an HMAC-SHA256 JWT string, enforcing:
 * - Fail-closed secret loading (returns null if production secret is missing/invalid)
 * - Strict `alg === "HS256"` header check
 * - Cryptographic HMAC-SHA256 signature verification
 * - Mandatory finite positive numeric `exp` claim that has not elapsed
 * - Valid `id` and `email` string claims
 */
export async function verifySessionJwt(
  token: string
): Promise<SessionUser | null> {
  try {
    if (!token || typeof token !== "string") return null;
    const parts = token.split(".");
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) return null;

    const [headerB64, payloadB64, signatureB64] = parts;
    const headerJson = new TextDecoder().decode(base64UrlToUint8Array(headerB64));
    const header = JSON.parse(headerJson) as { alg?: unknown; typ?: unknown };
    if (!header || typeof header !== "object" || header.alg !== "HS256") {
      return null;
    }

    const secretKey = resolveSessionSecretKey();
    const dataToVerify = `${headerB64}.${payloadB64}`;

    const cryptoKey = await crypto.subtle.importKey(
      "raw",
      secretKey as unknown as BufferSource,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const isValid = await crypto.subtle.verify(
      "HMAC",
      cryptoKey,
      base64UrlToUint8Array(signatureB64) as unknown as BufferSource,
      new TextEncoder().encode(dataToVerify) as unknown as BufferSource
    );

    if (!isValid) return null;

    const payloadJson = new TextDecoder().decode(
      base64UrlToUint8Array(payloadB64)
    );
    const payload = JSON.parse(payloadJson) as Record<string, unknown>;
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      return null;
    }

    // Require valid finite numeric `exp` claim and reject expired tokens
    if (
      typeof payload.exp !== "number" ||
      !Number.isFinite(payload.exp) ||
      payload.exp <= 0 ||
      Date.now() / 1000 >= payload.exp
    ) {
      return null;
    }

    if (
      typeof payload.id !== "string" ||
      payload.id.trim().length === 0 ||
      typeof payload.email !== "string" ||
      payload.email.trim().length === 0
    ) {
      return null;
    }

    return {
      id: payload.id,
      email: payload.email,
      name: typeof payload.name === "string" ? payload.name : null,
    };
  } catch {
    return null;
  }
}
