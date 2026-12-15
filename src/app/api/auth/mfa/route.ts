import crypto from "node:crypto";
import { NextRequest, NextResponse } from "next/server";
import QRCode from "qrcode";
import { getSession } from "@/lib/auth";
import { db } from "@/lib/database";
import { createRecoveryCodes, createTotpSecret, decryptSecret, encryptSecret, recoveryHash, totpUri, verifyTotp } from "@/lib/mfa";
import { verifyPassword } from "@/lib/user-auth";

const noStore = { "Cache-Control": "no-store" };

function sameOrigin(request: NextRequest) {
  const origin = request.headers.get("origin");
  const base = process.env.APP_BASE_URL;
  return Boolean(origin && base && origin === new URL(base).origin);
}

async function account(request: NextRequest) {
  const session = await getSession(request);
  if (!session) return null;
  const rows = await db()`SELECT id::text AS id,email,password_hash AS "passwordHash",mfa_secret AS "mfaSecret",
    mfa_pending_secret AS "pendingSecret",mfa_pending_expires_at AS "pendingExpiresAt",mfa_last_step AS "lastStep"
    FROM users WHERE id=${session.id} AND active=true LIMIT 1`;
  return rows[0] ?? null;
}

async function passwordValid(user: Record<string, unknown>, password: unknown) {
  if (typeof password !== "string") return false;
  if (user.email === process.env.CRM_ADMIN_EMAIL?.trim().toLowerCase()) {
    const expected = Buffer.from(process.env.CRM_ADMIN_PASSWORD ?? "");
    const actual = Buffer.from(password);
    return expected.length > 0 && expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
  }
  return verifyPassword(password, user.passwordHash as string | null);
}

export async function GET(request: NextRequest) {
  const user = await account(request);
  if (!user) return NextResponse.json({ error: "Sesión requerida." }, { status: 401 });
  const count = await db()`SELECT count(*)::int AS count FROM mfa_recovery_codes WHERE user_id=${user.id}`;
  return NextResponse.json({ enabled: Boolean(user.mfaSecret), recoveryCodesRemaining: count[0]?.count ?? 0 }, { headers: noStore });
}

export async function POST(request: NextRequest) {
  if (!sameOrigin(request)) return NextResponse.json({ error: "Origen inválido." }, { status: 403 });
  const user = await account(request);
  if (!user) return NextResponse.json({ error: "Sesión requerida." }, { status: 401 });
  if (user.mfaSecret) return NextResponse.json({ error: "La verificación en dos pasos ya está activa." }, { status: 409 });
  const body = await request.json().catch(() => null);
  if (!await passwordValid(user, body?.password)) return NextResponse.json({ error: "Contraseña incorrecta." }, { status: 401 });
  const secret = createTotpSecret();
  await db()`UPDATE users SET mfa_pending_secret=${encryptSecret(secret)},mfa_pending_expires_at=now()+interval '10 minutes'
    WHERE id=${user.id} AND mfa_secret IS NULL`;
  const uri = totpUri(String(user.email), secret);
  const qr = await QRCode.toDataURL(uri, { width: 220, margin: 2, errorCorrectionLevel: "M" });
  return NextResponse.json({ qr, secret }, { headers: noStore });
}

export async function PUT(request: NextRequest) {
  if (!sameOrigin(request)) return NextResponse.json({ error: "Origen inválido." }, { status: 403 });
  const user = await account(request);
  if (!user) return NextResponse.json({ error: "Sesión requerida." }, { status: 401 });
  if (user.mfaSecret || !user.pendingSecret || !user.pendingExpiresAt || new Date(user.pendingExpiresAt).getTime() <= Date.now()) {
    return NextResponse.json({ error: "Inicia de nuevo la configuración del autenticador." }, { status: 409 });
  }
  const body = await request.json().catch(() => null);
  const code = typeof body?.code === "string" ? body.code.trim() : "";
  const step = verifyTotp(decryptSecret(String(user.pendingSecret)), code);
  if (step === null) return NextResponse.json({ error: "Código inválido o vencido." }, { status: 400 });
  const codes = createRecoveryCodes();
  const activated = await db().begin(async (sql) => {
    const rows = await sql`UPDATE users SET mfa_secret=mfa_pending_secret,mfa_pending_secret=NULL,mfa_pending_expires_at=NULL,
      mfa_enabled_at=now(),mfa_last_step=${step},auth_version=auth_version+1 WHERE id=${user.id} AND mfa_secret IS NULL
      AND mfa_pending_expires_at>now() RETURNING id`;
    if (!rows.length) return false;
    for (const value of codes) await sql`INSERT INTO mfa_recovery_codes(user_id,code_hash) VALUES (${user.id},${recoveryHash(value)!})`;
    return true;
  });
  if (!activated) return NextResponse.json({ error: "Inicia de nuevo la configuración del autenticador." }, { status: 409 });
  return NextResponse.json({ ok: true, recoveryCodes: codes }, { headers: noStore });
}
