"use client";
import { FormEvent, useState } from "react";
import { useRouter } from "next/navigation";
import { BRAND } from "@/lib/brand";

export default function LoginForm() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [mfaRequired, setMfaRequired] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setLoading(true); setError("");
    try {
      const response = await fetch("/api/auth/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password, code }) });
      const result = await response.json();
      if (response.status === 202 && result.mfaRequired) { setMfaRequired(true); return; }
      if (!response.ok) { setError(result.error ?? "No se pudo iniciar sesión."); return; }
      router.replace("/"); router.refresh();
    } catch { setError("No se pudo conectar con el CRM."); }
    finally { setLoading(false); }
  }

  return <main className="login-page"><form className="login-card" onSubmit={submit}>
    <div className="login-brand-wrap"><img className="login-logo" src="/brand/kovax-logo.png" alt="KOVAX Consultores" /><strong className="login-brand">{BRAND.name}</strong></div>
    <p>CRM · WHATSAPP</p><h1>{mfaRequired ? "Verifica tu identidad" : "Ingresa a tu bandeja"}</h1>
    {!mfaRequired ? <><label>Correo<input type="email" value={email} onChange={(event) => setEmail(event.target.value)} autoComplete="email" required /></label>
      <label>Contraseña<input type="password" value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="current-password" required /></label></>
      : <><p className="login-help">Escribe el código de Google Authenticator o un código de recuperación.</p>
        <label>Código<input value={code} onChange={(event) => setCode(event.target.value)} autoComplete="one-time-code" autoFocus required /></label>
        <button className="login-back" type="button" onClick={() => { setMfaRequired(false); setCode(""); setPassword(""); }}>Usar otra cuenta</button></>}
    {error ? <div className="login-error" role="alert">{error}</div> : null}
    <button disabled={loading}>{loading ? "Verificando..." : mfaRequired ? "Verificar código" : "Ingresar"}</button>
  </form></main>;
}

\n