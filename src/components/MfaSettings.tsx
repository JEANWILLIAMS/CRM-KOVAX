"use client";
import { FormEvent, useEffect, useState } from "react";

type Status = { enabled: boolean; recoveryCodesRemaining: number };

export default function MfaSettings() {
  const [status, setStatus] = useState<Status | null>(null);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [qr, setQr] = useState("");
  const [secret, setSecret] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => { fetch("/api/auth/mfa", { cache: "no-store" }).then((response) => response.ok ? response.json() : null).then(setStatus).catch(() => setError("No se pudo consultar la seguridad de la cuenta.")); }, []);

  async function start(event: FormEvent) {
    event.preventDefault(); setBusy(true); setError("");
    try {
      const response = await fetch("/api/auth/mfa", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password }) });
      const data = await response.json();
      if (!response.ok) { setError(data.error || "No se pudo preparar el autenticador."); return; }
      setQr(data.qr); setSecret(data.secret); setPassword("");
    } catch { setError("No se pudo conectar con el CRM."); }
    finally { setBusy(false); }
  }

  async function activate(event: FormEvent) {
    event.preventDefault(); setBusy(true); setError("");
    try {
      const response = await fetch("/api/auth/mfa", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code }) });
      const data = await response.json();
      if (!response.ok) { setError(data.error || "No se pudo activar la verificación."); return; }
      setRecoveryCodes(data.recoveryCodes); setStatus({ enabled: true, recoveryCodesRemaining: data.recoveryCodes.length });
      setQr(""); setSecret(""); setCode("");
    } catch { setError("No se pudo conectar con el CRM."); }
    finally { setBusy(false); }
  }

  return <section className="settings-card mfa-settings"><p>SEGURIDAD DE LA CUENTA</p><h2>Verificación en dos pasos</h2>
    {status?.enabled ? <><span className="mfa-status">Activa con Google Authenticator</span><p>Además de tu contraseña, el ingreso requiere un código de seis dígitos. Te quedan {status.recoveryCodesRemaining} códigos de recuperación.</p></>
      : status && !qr ? <><p>Protege tu cuenta con un código temporal de Google Authenticator.</p><form onSubmit={start}>
        <label>Confirma tu contraseña<input type="password" value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="current-password" required /></label>
        <button className="primary-button" disabled={busy}>Preparar Google Authenticator</button>
      </form></> : null}
    {qr && <form onSubmit={activate}><p>Escanea este QR en Google Authenticator. Después ingresa el código que muestra la aplicación.</p>
      <img className="mfa-qr" src={qr} alt="Código QR para Google Authenticator" />
      <p>Si no puedes escanearlo, ingresa esta clave manualmente: <code>{secret}</code></p>
      <label>Código de seis dígitos<input value={code} onChange={(event) => setCode(event.target.value.replace(/\D/g, "").slice(0, 6))} inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" required /></label>
      <button className="primary-button" disabled={busy}>Activar verificación</button></form>}
    {recoveryCodes.length > 0 && <div className="mfa-recovery" role="status"><h3>Guarda tus códigos de recuperación</h3><p>Se muestran una sola vez. Cada código sirve para un único ingreso si pierdes el autenticador.</p>
      <ul>{recoveryCodes.map((value) => <li key={value}><code>{value}</code></li>)}</ul>
      <button className="secondary-button" type="button" onClick={() => window.location.assign("/login")}>Ya los guardé e iniciaré sesión</button></div>}
    {error && <div className="login-error" role="alert">{error}</div>}
  </section>;
}
