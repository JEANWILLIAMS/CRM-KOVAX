import { jwtVerify, SignJWT } from "jose";
import { db } from "@/lib/database";
import { requireEnv } from "@/lib/env";

const SESSION_DURATION_SECONDS = 60 * 60 * 12;

export function authSecret() { return new TextEncoder().encode(requireEnv("AUTH_SECRET")); }

export type SessionUser = { id: string; email: string; role: "ADMIN" | "ADVISOR"; name: string; authVersion: number };

export async function createSession(user: SessionUser) {
  return new SignJWT({ email: user.email, role: user.role, name: user.name, authVersion: user.authVersion })
    .setSubject(user.id).setProtectedHeader({ alg: "HS256" }).setIssuedAt().setExpirationTime(`${SESSION_DURATION_SECONDS}s`).sign(authSecret());
}

export const sessionMaxAge = SESSION_DURATION_SECONDS;

export async function getSession(request: Request): Promise<SessionUser | null> {
  const token = request.headers.get("cookie")?.match(/(?:^|;\s*)crm_session=([^;]+)/)?.[1];
  if (!token) return null;
  try {
    const { payload } = await jwtVerify(token, authSecret());
    if (typeof payload.sub !== "string" || typeof payload.authVersion !== "number") return null;
    const rows = await db()`SELECT email,display_name AS name,role,auth_version AS "authVersion" FROM users WHERE id=${payload.sub} AND active=true LIMIT 1`;
    const row = rows[0];
    if (!row || Number(row.authVersion) !== payload.authVersion || (row.role !== "ADMIN" && row.role !== "ADVISOR")) return null;
    return { id: payload.sub, email: String(row.email), role: row.role, name: String(row.name), authVersion: Number(row.authVersion) };
  } catch { return null; }
}

export async function canAccessConversation(user: SessionUser, conversationId: string) {
  if (user.role === "ADMIN") return true;
  const rows = await db()`SELECT 1 FROM conversations WHERE id=${conversationId} AND assigned_user_id=${user.id} LIMIT 1`;
  return rows.length > 0;
}
