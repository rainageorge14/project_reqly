import bcrypt from "bcryptjs";
import { cache } from "react";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import {
  SESSION_COOKIE_NAME,
  SESSION_EXPIRY_SECONDS,
  SessionUser,
  signSessionJwt,
  verifySessionJwt,
} from "@/lib/session-jwt";

export type { SessionUser };

const COOKIE_NAME = SESSION_COOKIE_NAME;

/**
 * Creates a signed HMAC-SHA256 JWT string.
 */
export async function createSessionToken(payload: SessionUser): Promise<string> {
  return signSessionJwt(payload);
}

/**
 * Verifies an HMAC-SHA256 JWT string and returns payload if valid.
 */
export async function verifySessionToken(
  token: string
): Promise<SessionUser | null> {
  return verifySessionJwt(token);
}

/**
 * Hash password with bcrypt.
 */
export async function hashPassword(password: string): Promise<string> {
  const salt = await bcrypt.genSalt(10);
  return bcrypt.hash(password, salt);
}

/**
 * Verify plaintext password against bcrypt hash.
 */
export async function verifyPassword(
  password: string,
  hash: string
): Promise<boolean> {
  return bcrypt.compare(password, hash);
}

/**
 * Sets session cookie on response in Next.js Server Actions or Route Handlers.
 */
export async function setSessionCookie(user: SessionUser): Promise<void> {
  const token = await createSessionToken(user);
  const cookieStore = await cookies();

  cookieStore.set(COOKIE_NAME, token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: SESSION_EXPIRY_SECONDS,
  });
}

/**
 * Clears session cookie on logout.
 */
export async function clearSessionCookie(): Promise<void> {
  const cookieStore = await cookies();
  cookieStore.set(COOKIE_NAME, "", {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: 0,
  });
}

/**
 * Retrieves the current authenticated user session in Server Components, Actions, or Routes.
 */
export const getSession = cache(async (): Promise<SessionUser | null> => {
  try {
    const cookieStore = await cookies();
    const token = cookieStore.get(COOKIE_NAME)?.value;
    if (!token) return null;
    return await verifySessionToken(token);
  } catch {
    return null;
  }
});

/**
 * Guard that guarantees an authenticated session or redirects to /login.
 */
export async function requireAuth(returnUrl?: string): Promise<SessionUser> {
  const session = await getSession();
  if (!session) {
    const target = returnUrl
      ? `/login?returnUrl=${encodeURIComponent(returnUrl)}`
      : "/login";
    redirect(target);
  }
  return session;
}
