"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { type FormEvent, useEffect, useState } from "react";
import { api, message } from "../client-api";
import { MfaForm } from "./mfa/mfa-form";

type Flow = "login" | "register" | "verify-email" | "forgot-password" | "reset-password";
type Pending = { status: "MFA_PENDING"; challenge_id: string; ticket: string; purpose: "MFA_ENROLL" | "MFA_LOGIN" };
const actions: Record<Flow, string> = {login:"password", register:"register", "verify-email":"verify-email",
  "forgot-password":"forgot-password", "reset-password":"reset-password"};
const title: Record<Flow, string> = {login:"Welcome back", register:"Create an account", "verify-email":"Check your inbox",
  "forgot-password":"Reset your password", "reset-password":"Choose a new password"};
const mfaPaths = new Map([
  ["/v1/mfa/enroll/start","enroll-start"], ["/v1/mfa/enroll/confirm","enroll-confirm"],
  ["/v1/auth/login/mfa","mfa"], ["/v1/mfa/recovery/verify","recovery"],
]);

export function AuthForm({ initial }: { initial: Flow }) {
  const router = useRouter();
  const [flow, setFlow] = useState(initial), [email, setEmail] = useState("");
  const [pending, setPending] = useState<Pending>();
  const [busy, setBusy] = useState(false), [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState(""), [notice, setNotice] = useState("");
  const [cooldown, setCooldown] = useState(0);
  useEffect(() => {
    if (!cooldown) return;
    const timer = setTimeout(() => setCooldown(cooldown - 1), 1000);
    return () => clearTimeout(timer);
  }, [cooldown]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form), address = String(data.get("email") ?? "").trim();
    const body = Object.fromEntries(data);
    setBusy(true); setError(""); setNotice("");
    try {
      const result = await api<Pending | { status: string }>("/api/auth/" + actions[flow], "POST", body);
      form.reset(); setEmail(address);
      if (flow === "login" && result.status === "MFA_PENDING" && "ticket" in result) setPending(result);
      else if (flow === "register" || result.status === "EMAIL_VERIFICATION_REQUIRED") {
        setFlow("verify-email"); setCooldown(flow === "register" ? 60 : 0);
      } else if (flow === "forgot-password") {
        setFlow("reset-password"); setNotice("If the account can receive a reset email, a token is on its way.");
      } else {
        setNotice(flow === "verify-email" ? "Email verified. Sign in to continue." : "Password updated. Sign in again.");
        setFlow("login");
      }
    } catch (failure) { setError(message(failure)); }
    finally { setBusy(false); }
  }

  async function resend() {
    setBusy(true); setError(""); setNotice("");
    try {
      await api("/api/auth/send-email", "POST", { email });
      setCooldown(60); setNotice("If the address is waiting for verification, a new code is on its way.");
    } catch (failure) { setError(message(failure)); }
    finally { setBusy(false); }
  }

  if (pending) return <div className="stack">
    {error && <p role="alert" className="error">{error}</p>}
    <MfaForm pending={pending} send={(path, body) => api("/api/auth/" + mfaPaths.get(path), "POST", body)}
      onEnrolled={() => { setPending(undefined); setFlow("login"); setNotice("Authenticator set up. Sign in again."); }}
      onVerified={async (proof) => {
        try {
          await api("/api/session", "POST", { challenge_id: proof.challenge_id, ticket: proof.ticket });
          router.replace("/workspace"); router.refresh();
        } catch (failure) {
          setError(message(failure)); setPending(undefined); setFlow("login");
        }
      }} />
    <button type="button" className="secondary" onClick={() => { setError(""); setPending(undefined); }}>Back to sign in</button>
  </div>;

  const password = flow === "login" || flow === "register" || flow === "reset-password";
  return <>
    <h1>{title[flow]}</h1>
    {flow === "verify-email" && <p className="muted">Enter the six-digit code sent to the email address below.</p>}
    {error && <p className="error" role="alert">{error}</p>}
    {notice && <p role="status">{notice}</p>}
    <form key={flow} className="stack" onSubmit={submit}>
      {flow === "register" && <label>Full name<input name="full_name" autoComplete="name" maxLength={120} required /></label>}
      <label>Email address<input name="email" type="email" autoComplete="email" maxLength={254} required
        value={email} onChange={(event) => setEmail(event.target.value)} /></label>
      {flow === "verify-email" && <label>Verification code<input name="code" autoComplete="one-time-code"
        inputMode="numeric" pattern="[0-9]{6}" maxLength={6} required /></label>}
      {flow === "reset-password" && <label>Reset token<input name="token" minLength={43} maxLength={43} required /></label>}
      {password && <>
        <label>Password<input name="password" type={showPassword ? "text" : "password"} required
          autoComplete={flow === "login" ? "current-password" : "new-password"}
          minLength={flow === "login" ? 1 : 12} maxLength={128} /></label>
        <button className="secondary" type="button" onClick={() => setShowPassword(!showPassword)}>{showPassword ? "Hide password" : "Show password"}</button>
      </>}
      <button disabled={busy}>{busy ? "Please wait…" : {
        login:"Sign in", register:"Create account", "verify-email":"Verify email",
        "forgot-password":"Send reset email", "reset-password":"Update password",
      }[flow]}</button>
    </form>
    {flow === "verify-email" && <button className="secondary" type="button" disabled={busy || cooldown > 0 || !email}
      onClick={resend}>{cooldown ? `Resend in ${cooldown}s` : "Resend code"}</button>}
    {flow === "login" ? <div className="row"><Link href="/forgot-password">Forgot password?</Link><Link href="/register">Create account</Link></div>
      : <Link href="/login">Back to sign in</Link>}
  </>;
}
