"use client";

import Link from "next/link";
import Image from "next/image";
import { useRouter } from "next/navigation";
import { type FormEvent, useEffect, useState } from "react";
import { ApiError, api, message } from "../client-api";
import { MfaForm } from "./mfa/mfa-form";
import { useTourAnchor, useTourScene } from "../cipher/cipher";
import { authSuccess, emailVerification, registration, signIn } from "../cipher/dialogues";
import { PasswordHints } from "../password-hints";
import { OtpInput } from "../otp-input";
import type { Scene } from "../cipher/dialogues";

const passwordHelp: Scene = { id: "set-password", dialogues: [{ id: "password-help", title: "Choose your password.",
  body: "Your password needs 12–128 characters. A mix of uppercase and lowercase letters, numbers and special characters is recommended. The checks below show what you've included. Don't reuse a password from another website.",
  anchor: "auth.new-password", action: "G03", kind: "end" }] };

type Flow = "login" | "register" | "verify-email" | "forgot-password" | "reset-password";
type Pending = { status: "MFA_PENDING"; purpose: "MFA_ENROLL" | "MFA_LOGIN" };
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
  const [verified, setVerified] = useState(false);
  const [emailCode, setEmailCode] = useState("");
  const passwordAnchor = useTourAnchor<HTMLInputElement>("login.password");
  const newPasswordAnchor = useTourAnchor<HTMLInputElement>("auth.new-password");
  const submitAnchor = useTourAnchor<HTMLButtonElement>("login.submit");
  const registerAnchor = useTourAnchor<HTMLFormElement>("register.form");
  const emailAnchor = useTourAnchor<HTMLInputElement>("email-verify.code");
  const continueAnchor = useTourAnchor<HTMLButtonElement>("mfa.continue");
  useTourScene(verified ? authSuccess : pending ? undefined : flow === "login" ? signIn : flow === "register" ? registration : flow === "verify-email" ? emailVerification : flow === "reset-password" ? passwordHelp : undefined);
  // I turn off scroll restoring here. Otherwise a reload jumps back to the old scroll position and the card looks pushed up.
  useEffect(() => {
    history.scrollRestoration = "manual";
    scrollTo(0, 0);
    return () => { history.scrollRestoration = "auto"; };
  }, []);
  useEffect(() => {
    if (!cooldown) return;
    const timer = setTimeout(() => setCooldown(cooldown - 1), 1000);
    return () => clearTimeout(timer);
  }, [cooldown]);
  useEffect(() => {
    if (initial !== "login") return;
    let live = true;
    api<Pending | { status: "NONE" | "MFA_VERIFIED" }>("/api/sign-in/state").then(async (state) => {
      if (!live) return;
      if (state.status === "MFA_PENDING") setPending(state);
    }).catch(() => {});
    return () => { live = false; };
  }, [initial]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form), address = String(data.get("email") ?? "").trim();
    const body = Object.fromEntries(data);
    if (["verify-email", "reset-password"].includes(flow) && data.get("confirm_password") !== data.get("password")) {
      setError("Check the fields and try again."); return;
    }
    delete body.confirm_password;
    setBusy(true); setError(""); setNotice("");
    try {
      const result = await api<Pending | { status: string }>((flow === "login" ? "/api/sign-in/" : "/api/auth/") + actions[flow], "POST", body);
      form.reset(); setNewPassword(""); setEmailCode(""); setEmail(address);
      if (flow === "login" && result.status === "MFA_PENDING" && "purpose" in result) setPending(result);
      else if (flow === "register" || result.status === "EMAIL_VERIFICATION_REQUIRED") {
        setFlow("verify-email"); setCooldown(flow === "register" ? 60 : 0);
      } else if (flow === "forgot-password") {
        setFlow("reset-password"); setNotice("If the account can receive a reset email, a token is on its way.");
      } else {
        setNotice(flow === "verify-email" ? "Email verified. Sign in to continue." : "Password updated. Sign in again.");
        setFlow("login");
      }
    } catch (failure) { setError(flow === "login" && failure instanceof ApiError && failure.status === 401
      ? "The account or password is incorrect." : message(failure)); if (failure instanceof ApiError && failure.retryAfter) setCooldown(failure.retryAfter); }
    finally { setBusy(false); }
  }

  async function resend() {
    if (busy || cooldown > 0 || !email) return;
    setBusy(true); setError(""); setNotice("");
    try {
      await api("/api/auth/send-email", "POST", { email });
      setCooldown(60); setNotice("If the address is waiting for verification, a new code is on its way.");
    } catch (failure) { setError(message(failure)); if (failure instanceof ApiError && failure.retryAfter) setCooldown(failure.retryAfter); }
    finally { setBusy(false); }
  }

  if (verified) return <div className="verification-content stack" data-auth-view="verification">
    <Image src="/assets/pixel/shield-success.png" width={92} height={92} alt="" className="verification-art" />
    <h1>Verification successful</h1><p>Both checks are complete.</p>
    <button ref={continueAnchor} onClick={() => { router.replace("/workspace"); router.refresh(); }}>Continue to dashboard →</button>
  </div>;
  if (pending) return <div className="stack verification-content" data-auth-view="verification">
    {error && <p role="alert" className="error">{error}</p>}
    <MfaForm pending={pending} send={(path, body) => api("/api/sign-in/" + mfaPaths.get(path), "POST", body)}
      cancel={async () => { await api("/api/sign-in/cancel", "POST", {}); setError(""); setPending(undefined); }}
      onEnrolled={() => { setPending(undefined); setFlow("login"); setNotice("Authenticator set up. Sign in again."); }}
      onVerified={async () => {
        try {
          await api("/api/sign-in/exchange", "POST", {});
          setPending(undefined); setVerified(true);
        } catch (failure) {
          setError(message(failure)); setPending(undefined); setFlow("login");
        }
      }} />
  </div>;

  const password = flow === "login" || flow === "verify-email" || flow === "reset-password";
  return <>
    {["verify-email", "reset-password"].includes(flow) && <span hidden data-auth-view="verification" />}
    {flow === "verify-email" && <Image className="verification-art" src="/assets/pixel/mail.png" width={76} height={76} alt="" />}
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
      {flow === "verify-email" && <label>Verification code<OtpInput value={emailCode} change={setEmailCode} disabled={busy} anchor={emailAnchor} /></label>}
      {flow === "verify-email" && <div className="verification-resend">
        <div><span>Didn&apos;t receive a code?</span><button className="secondary" type="button" disabled={busy || cooldown > 0 || !email}
          onClick={resend}>{cooldown ? `Resend verification code in ${cooldown}s` : "Resend verification code"}</button></div>
        <small className="muted">Email may take a little time. Check your spam folder too. After resending, use the latest code.</small>
      </div>}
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
        {flow !== "login" && <label>Confirm password<input name="confirm_password" type={showPassword ? "text" : "password"} autoComplete="new-password" minLength={12} maxLength={128} required /></label>}
      </>}
      {flow === "login" && <Link className="forgot-link" href="/forgot-password">Forgot password?</Link>}
      <button ref={flow === "login" ? submitAnchor : undefined} disabled={busy}>{busy ? "Please wait…" : {
        login:"Sign in securely →", register:"Continue →", "verify-email":"Verify email",
        "forgot-password":"Send reset email", "reset-password":"Update password",
      }[flow]}</button>
    </form>
    {flow === "login" ? <><div className="auth-or"><span />or<span /></div>
      <button type="button" className="google-option" disabled aria-describedby="google-availability"><Image src="/assets/brand/google-g.svg" width={24} height={24} alt="" /><span>Continue with Google</span><span aria-hidden="true">→</span></button>
      <small id="google-availability" className="google-availability">Google sign-in is not available yet.</small>
      <div className="auth-signup"><span>New to SecureFin?</span><Link href="/register">Create account <span aria-hidden="true">→</span></Link></div></>
      : flow === "register" ? <div className="auth-signup"><span>Already have an account?</span><Link href="/login">Sign in <span aria-hidden="true">→</span></Link></div> : <Link href="/login">Back to sign in</Link>}
  </>;
}
