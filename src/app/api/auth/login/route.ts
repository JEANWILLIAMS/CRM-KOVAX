import crypto from "node:crypto";
import { NextRequest, NextResponse } from "next/server";
import { createSession, sessionMaxAge } from "@/lib/auth";
import { db } from "@/lib/database";
import { decryptSecret, recoveryHash, verifyTotp } from "@/lib/mfa";
import { verifyPassword } from "@/lib/user-auth";

type LoginUser = { id: string; email: string; displayName: string; role: "ADMIN" | "ADVISOR"; mfaSecret: string | null; mfaLastStep: number | null; authVersion: number };

function equal(left: string, right: string) {
  const a = Buffer.from(left); const b = Buffer.from(right);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function failed(email: string) {
  await db()`INSERT INTO auth_login_attempts(email,failures,blocked_until) VALUES (${email},1,NULL)
    ON CONFLICT(email) DO UPDATE SET
      failures=CASE WHEN auth_login_attempts.updated_at < now()-interval '15 minutes' THEN 1 ELSE auth_login_attempts.failures+1 END,
      blocked_until=CASE WHEN auth_login_attempts.updated_at >= now()-interval '15 minutes' AND auth_login_attempts.failures >= 4
        THEN now()+interval '15 minutes' ELSE NULL END,
      updated_at=now()`;
  return NextResponse.json({ error: "Credenciales incorrectas." }, { status: 401, headers: { "Cache-Control": "no-store" } });
}

export async function POST(request: NextRequest) {
  const expectedEmail = process.env.CRM_ADMIN_EMAIL; const expectedPassword = process.env.CRM_ADMIN_PASSWORD;
  if (!expectedEmail || !expectedPassword) return NextResponse.json({ error: "Acceso aún no configurado." }, { status: 503 });
  const body = await request.json().catch(() => null) as { email?: unknown; password?: unknown; code?: unknown } | null;
  const email = typeof body?.email === "string" ? body.email.trim().toLowerCase() : "";
  const password = typeof body?.password === "string" ? body.password : "";
  const code = typeof body?.code === "string" ? body.code.trim() : "";
  if (!/^\S+@\S+\.\S+$/.test(email) || email.length > 254 || password.length > 200 || code.length > 40) {
    return NextResponse.json({ error: "Solicitud inválida." }, { status: 400 });
  }
  try {
    const attempts = await db()`SELECT blocked_until AS "blockedUntil" FROM auth_login_attempts WHERE email=${email}`;
    if (attempts[0]?.blockedUntil && new Date(attempts[0].blockedUntil).getTime() > Date.now()) {
      return NextResponse.json({ error: "Demasiados intentos. Intenta de nuevo en 15 minutos." }, { status: 429, headers: { "Retry-After": "900", "Cache-Control": "no-store" } });
    }
    let user: LoginUser | null = null;
    if (equal(email, expectedEmail.toLowerCase()) && equal(password, expectedPassword)) {
      const rows = await db()`INSERT INTO users(email,display_name,role,active) VALUES (${email},'Administrador','ADMIN',true)
        ON CONFLICT(email) DO UPDATE SET role='ADMIN',active=true,updated_at=now()
        RETURNING id::text AS id,email,display_name AS "displayName",role,mfa_secret AS "mfaSecret",mfa_last_step AS "mfaLastStep",auth_version AS "authVersion"`;
      user = rows[0] as unknown as LoginUser;
    } else {
      const rows = await db()`SELECT id::text AS id,email,display_name AS "displayName",role,password_hash AS "passwordHash",
        mfa_secret AS "mfaSecret",mfa_last_step AS "mfaLastStep",auth_version AS "authVersion"
        FROM users WHERE email=${email} AND active=true LIMIT 1`;
      const candidate = rows[0];
      if (candidate && await verifyPassword(password, candidate.passwordHash)) user = candidate as unknown as LoginUser;
    }
    if (!user) return failed(email);
    if (user.mfaSecret) {
      if (!code) return NextResponse.json({ mfaRequired: true }, { status: 202, headers: { "Cache-Control": "no-store" } });
      const secret = decryptSecret(user.mfaSecret);
      const step = verifyTotp(secret, code, user.mfaLastStep === null ? null : Number(user.mfaLastStep));
      if (step !== null) {
        const updated = await db()`UPDATE users SET mfa_last_step=${step} WHERE id=${user.id}
          AND (mfa_last_step IS NULL OR mfa_last_step < ${step}) RETURNING id`;
        if (!updated.length) return failed(email);
      } else {
        const hash = recoveryHash(code);
        if (!hash) return failed(email);
        const used = await db()`DELETE FROM mfa_recovery_codes WHERE user_id=${user.id} AND code_hash=${hash} RETURNING code_hash`;
        if (!used.length) return failed(email);
      }
    }
    await db()`DELETE FROM auth_login_attempts WHERE email=${email}`;
    const response = NextResponse.json({ ok: true }, { headers: { "Cache-Control": "no-store" } });
    response.cookies.set("crm_session", await createSession({ id: user.id, email: user.email, role: user.role, name: user.displayName, authVersion: Number(user.authVersion) }), { httpOnly: true, secure: process.env.NODE_ENV === "production", sameSite: "strict", maxAge: sessionMaxAge, path: "/" });
    return response;
  } catch (error) {
    console.error("Login failed internally", error);
    return NextResponse.json({ error: "No se pudo iniciar sesión." }, { status: 500 });
  }
}
