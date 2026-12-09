"use client";

import Image from "next/image";
import { useState, type FormEvent } from "react";
import { useTourAnchor, useTourScene } from "../../cipher/cipher";
import { backup, enrollment as enrollmentScene, mfa, recoverySaved } from "../../cipher/dialogues";
import { OtpInput } from "../../otp-input";

type Pending = { purpose: "MFA_ENROLL" | "MFA_LOGIN" };
type Proof = { status: "MFA_VERIFIED" };
type Setup = { secret: string; qr_png_base64: string };
type Body = { code?: string };
type Send = <T>(path: string, body: Body) => Promise<T>;

function SetupSteps({ current }: { current: number }) {
  return <ol className="registration-steps" aria-label="Authenticator setup">
    {["Scan QR code", "Confirm code", "Save recovery codes"].map((label, index) => (
      <li key={label} aria-current={current === index + 1 ? "step" : undefined}><span>{index + 1}</span>{label}</li>
    ))}
  </ol>;
}

export function MfaForm({ pending, send, onVerified, onEnrolled, cancel }: {
  pending: Pending;
  send: Send;
  onVerified: (proof: Proof) => void | Promise<void>;
  onEnrolled: () => void;
  cancel: () => Promise<void>;
}) {
  const [setup, setSetup] = useState<Setup>();
  const [showKey, setShowKey] = useState(false);
  const [recovery, setRecovery] = useState(false);
  const [codes, setCodes] = useState<string[]>();
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const enrollment = pending.purpose === "MFA_ENROLL";
  const codeAnchor = useTourAnchor<HTMLInputElement>("mfa.code");
  const submitAnchor = useTourAnchor<HTMLButtonElement>("mfa.submit");
  const setupAnchor = useTourAnchor<HTMLDivElement>("mfa-setup.qr");
  const noticeAnchor = useTourAnchor<HTMLParagraphElement>("recovery-codes.notice");
  useTourScene(codes ? recoverySaved : enrollment ? enrollmentScene : recovery ? backup : mfa);
  const body = {};

  async function start() {
    setBusy(true);
    setError("");
    try {
      setSetup(await send<Setup>("/v1/mfa/enroll/start", body));
    } catch {
      setError("Couldn’t open setup. Sign in again if your request has expired.");
    } finally {
      setBusy(false);
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      if (enrollment) {
        const result = await send<{ recovery_codes: string[] }>("/v1/mfa/enroll/confirm", { ...body, code });
        setSetup(undefined);
        setShowKey(false);
        setCodes(result.recovery_codes);
      } else {
        const path = recovery ? "/v1/mfa/recovery/verify" : "/v1/auth/login/mfa";
        await onVerified(await send<Proof>(path, { ...body, code }));
      }
    } catch {
      setError("That code didn’t work. Try a new code or sign in again if the request has expired.");
    } finally {
      setCode("");
      setBusy(false);
    }
  }

  if (codes) return (
    <section className="stack">
      <Image className="verification-art" src="/assets/pixel/recovery-codes.png" width={76} height={76} alt="" />
      <h2>Save your recovery codes</h2>
      <SetupSteps current={3} />
      <p ref={noticeAnchor}>Each code works once. Save them somewhere safe.</p>
      <ul className="recovery-code-grid">{codes.map((value) => <li key={value}><code>{value}</code></li>)}</ul>
      <button type="button" onClick={() => { setCodes(undefined); onEnrolled(); }}>I&apos;ve saved my codes</button>
    </section>
  );

  return (
    <section className="stack">
      <Image className="verification-art" src={enrollment ? "/assets/pixel/authenticator.png" : recovery ? "/assets/pixel/recovery-codes.png" : "/assets/pixel/shield-lock.png"} width={76} height={76} alt="" />
      <h1>{enrollment ? "Set up your authenticator" : recovery ? "Use a recovery code" : "Enter your authenticator code"}</h1>
      {enrollment && <>
        <SetupSteps current={setup ? 2 : 1} />
        <p className="muted">Scan the QR code with your authenticator app, then enter its six-digit code to confirm the setup. Scanning alone does not link your authenticator.</p>
      </>}
      {!enrollment && !recovery && <p className="muted">Open the authenticator app you linked earlier and enter the six-digit code for SecureFin. This step does not send an email. If your authenticator is temporarily unavailable, use a saved recovery code.</p>}
      {error && <p role="alert">{error}</p>}
      {enrollment && !setup ? (
        <div ref={setupAnchor} className="setup-start"><button type="button" disabled={busy} onClick={start}>Show setup QR code</button></div>
      ) : (
        <>
          {setup && (
            <>
              <div ref={setupAnchor} className="qr-wrap"><Image className="authenticator-qr" src={`data:image/png;base64,${setup.qr_png_base64}`} unoptimized
                width={240} height={240} alt="Scan this QR code with your authenticator app." /></div>
              <button className="text-button" type="button" aria-expanded={showKey} onClick={() => setShowKey(!showKey)}>
                {showKey ? "Hide setup key" : "Enter setup key manually"}
              </button>
              {showKey && <p className="manual-secret"><code>{setup.secret}</code></p>}
            </>
          )}
          <form onSubmit={submit}>
            <label>
              {recovery ? "Recovery code" : "Authenticator code"}
              {recovery ? <input ref={codeAnchor} required value={code} disabled={busy} autoCapitalize="none" spellCheck={false}
                autoComplete="off" maxLength={35} pattern="[0-9a-fA-F]{8}(?:\x2d[0-9a-fA-F]{8}){3}" onChange={(event) => setCode(event.target.value)} />
                : <OtpInput value={code} change={setCode} disabled={busy} anchor={codeAnchor} />}
            </label>
            <button ref={submitAnchor} type="submit" disabled={busy}>{enrollment ? "Confirm authenticator" : "Verify securely"}</button>
          </form>
          {!enrollment && (
            <button type="button" className="text-button" disabled={busy} onClick={() => { setRecovery(!recovery); setCode(""); setError(""); }}>
              {recovery ? "Use an authenticator code" : "Use a recovery code"}
            </button>
          )}
        </>
      )}
      <button type="button" className="text-button" disabled={busy} onClick={async () => {
        setBusy(true);
        try { await cancel(); } catch { setError("Couldn’t close this sign-in. Try again."); setBusy(false); }
      }}>Back to sign in</button>
    </section>
  );
}
