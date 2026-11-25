"use client";

import Link from "next/link";
import Image from "next/image";
import { useRouter } from "next/navigation";
import { type FormEvent, useEffect, useState } from "react";
import { ApiError, api, message } from "../client-api";
import { MfaForm } from "./mfa/mfa-form";
import { useTourAnchor, useTourScene } from "../cipher/cipher";
import { registration, signIn } from "../cipher/dialogues";
import { PasswordHints } from "../password-hints";
import type { Scene } from "../cipher/dialogues";

const passwordHelp: Scene = { id: "set-password", dialogues: [{ id: "password-help", title: "Choose your password.",
  body: "Your password needs 12–128 characters. A mix of uppercase and lowercase letters, numbers and special characters is recommended. The checks below show what you've included. Don't reuse a password from another website.",
  anchor: "auth.new-password", action: "G03", kind: "end" }] };

type Flow = "login" | "register" | "verify-email" | "forgot-password" | "reset-password";
type Pending = { status: "MFA_PENDING"; challenge_id: string; ticket: string; purpose: "MFA_ENROLL" | "MFA_LOGIN" };
const actions: Record<Flow, string> = {login:"password", register:"register", "verify-email":"verify-email",
  "forgot-password":"forgot-password", "reset-password":"reset-password"};
const title: Record<Flow, string> = {login:"Welcome back", register:"Create account", "verify-email":"Check your inbox",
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
  const [newPassword, setNewPassword] = useState("");
  const passwordAnchor = useTourAnchor<HTMLInputElement>("login.password");
  const newPasswordAnchor = useTourAnchor<HTMLInputElement>("auth.new-password");
  const submitAnchor = useTourAnchor<HTMLButtonElement>("login.submit");
  const registerAnchor = useTourAnchor<HTMLFormElement>("register.form");
  useTourScene(!pending ? flow === "login" ? signIn : flow === "register" ? registration : ["verify-email", "reset-password"].includes(flow) ? passwordHelp : undefined : undefined);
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
      form.reset(); setNewPassword(""); setEmail(address);
      if (flow === "login" && result.status === "MFA_PENDING" && "ticket" in result) setPending(result);
      else if (flow === "register" || result.status === "EMAIL_VERIFICATION_REQUIRED") {
        setFlow("verify-email"); setCooldown(flow === "register" ? 60 : 0);
      } else if (flow === "forgot-password") {
        setFlow("reset-password"); setNotice("If the account can receive a reset email, a token is on its way.");
      } else {
        setNotice(flow === "verify-email" ? "Email verified. Sign in to continue." : "Password updated. Sign in again.");
        setFlow("login");
      }
    } catch (failure) { setError(message(failure)); if (failure instanceof ApiError && failure.retryAfter) setCooldown(failure.retryAfter); }
    finally { setBusy(false); }
  }

  async function resend() {
    setBusy(true); setError(""); setNotice("");
    try {
      await api("/api/auth/send-email", "POST", { email });
      setCooldown(60); setNotice("If the address is waiting for verification, a new code is on its way.");
    } catch (failure) { setError(message(failure)); if (failure instanceof ApiError && failure.retryAfter) setCooldown(failure.retryAfter); }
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

  const password = flow === "login" || flow === "verify-email" || flow === "reset-password";
  return <>
    <h1>{title[flow]}</h1>
    {(flow === "login" || flow === "register") && <><p className="auth-subtitle">{flow === "login" ? "Your SecureFin space is protected." : "Start your SecureFin journey."}</p><div className="auth-accent" aria-hidden="true"><span />›››››</div></>}
    {flow === "register" && <ol className="registration-steps" aria-label="Account setup steps"><li aria-current="step"><span>1</span>Account details</li><li><span>2</span>Email verification</li><li><span>3</span>Security setup</li></ol>}
    {flow === "verify-email" && <p className="muted">Enter the six-digit code sent to the email address below.</p>}
    {error && <p className="error" role="alert">{error}</p>}
    {notice && <p role="status">{notice}</p>}
    <form key={flow} ref={flow === "register" ? registerAnchor : undefined} className="stack" data-flow={flow} onSubmit={submit}>
      {flow === "register" && <label>Full name<input name="full_name" autoComplete="name" maxLength={120} required placeholder="Enter your full name" /></label>}
      <label>Email address<input name="email" type="email" autoComplete="email" maxLength={254} required placeholder="Enter your email"
        value={email} onChange={(event) => setEmail(event.target.value)} /></label>
      {flow === "verify-email" && <label>Verification code<input name="code" autoComplete="one-time-code"
        inputMode="numeric" pattern="[0-9]{6}" maxLength={6} required /></label>}
      {flow === "reset-password" && <label>Reset token<input name="token" minLength={43} maxLength={43} required /></label>}
      {password && <>
        <label>{flow === "login" ? "Password" : "New password"}<span className="password-field"><input ref={flow === "login" ? passwordAnchor : newPasswordAnchor} name="password" type={showPassword ? "text" : "password"} required placeholder="Enter your password" aria-label={flow === "login" ? "Password" : "New password"}
          aria-describedby={flow !== "login" ? "password-guidance" : undefined} onChange={(event) => { if (flow !== "login") setNewPassword(event.target.value); }}
          autoComplete={flow === "login" ? "current-password" : "new-password"}
          minLength={flow === "login" ? 1 : 12} maxLength={128} />
          <button className="password-toggle" type="button" aria-label={showPassword ? "Hide password" : "Show password"} aria-pressed={showPassword} onClick={() => setShowPassword(!showPassword)}>
            <svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z" /><circle cx="12" cy="12" r="3" />{showPassword && <path d="m3 3 18 18" />}</svg>
          </button></span></label>
        {flow !== "login" && <PasswordHints value={newPassword} />}
      </>}
      {flow === "login" && <Link className="forgot-link" href="/forgot-password">Forgot password?</Link>}
      <button ref={flow === "login" ? submitAnchor : undefined} disabled={busy}>{busy ? "Please wait…" : {
        login:"Sign in securely →", register:"Continue →", "verify-email":"Verify email",
        "forgot-password":"Send reset email", "reset-password":"Update password",
      }[flow]}</button>
    </form>
    {flow === "verify-email" && <button className="secondary" type="button" disabled={busy || cooldown > 0 || !email}
      onClick={resend}>{cooldown ? `Resend in ${cooldown}s` : "Resend code"}</button>}
    {flow === "login" ? <><div className="auth-or"><span />or<span /></div>
      <button type="button" className="google-option" disabled aria-describedby="google-availability"><Image src="/assets/brand/google-g.svg" width={24} height={24} alt="" /><span>Continue with Google</span><span aria-hidden="true">→</span></button>
      <small id="google-availability" className="google-availability">Google sign-in is not available yet.</small>
      <div className="auth-signup"><span>New to SecureFin?</span><Link href="/register">Create account <span aria-hidden="true">→</span></Link></div></>
      : flow === "register" ? <div className="auth-signup"><span>Already have an account?</span><Link href="/login">Sign in <span aria-hidden="true">→</span></Link></div> : <Link href="/login">Back to sign in</Link>}
  </>;
}
