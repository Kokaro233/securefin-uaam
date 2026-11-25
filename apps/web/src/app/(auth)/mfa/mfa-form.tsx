"use client";

import Image from "next/image";
import { useState, type FormEvent } from "react";
import { useTourAnchor, useTourScene } from "../../cipher/cipher";
import { mfa } from "../../cipher/dialogues";

type Pending = { challenge_id: string; ticket: string; purpose: "MFA_ENROLL" | "MFA_LOGIN" };
type Proof = { status: "MFA_VERIFIED"; challenge_id: string; ticket: string };
type Setup = { secret: string; qr_png_base64: string };
type Body = { challenge_id: string; ticket: string; code?: string };
type Send = <T>(path: string, body: Body) => Promise<T>;

export function MfaForm({ pending, send, onVerified, onEnrolled }: {
  pending: Pending;
  send: Send;
  onVerified: (proof: Proof) => void | Promise<void>;
  onEnrolled: () => void;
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
  useTourScene(!enrollment && !recovery ? mfa : undefined);
  const body = { challenge_id: pending.challenge_id, ticket: pending.ticket };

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
    <section>
      <h2>Save your recovery codes</h2>
      <p>Each code works once. Save them somewhere safe before continuing.</p>
      <ul>{codes.map((value) => <li key={value}><code>{value}</code></li>)}</ul>
      <button type="button" onClick={() => { setCodes(undefined); onEnrolled(); }}>Done</button>
    </section>
  );

  return (
    <section>
      <h2>{enrollment ? "Set up your authenticator" : "Verify your sign-in"}</h2>
      {error && <p role="alert">{error}</p>}
      {enrollment && !setup ? (
        <button type="button" disabled={busy} onClick={start}>Show setup QR code</button>
      ) : (
        <>
          {setup && (
            <>
              <Image src={`data:image/png;base64,${setup.qr_png_base64}`} unoptimized
                width={240} height={240} alt="Scan this QR code with your authenticator app." />
              <button type="button" aria-expanded={showKey} onClick={() => setShowKey(!showKey)}>
                {showKey ? "Hide setup key" : "Enter setup key manually"}
              </button>
              {showKey && <p><code>{setup.secret}</code></p>}
            </>
          )}
          <form onSubmit={submit}>
            <label>
              {recovery ? "Recovery code" : "Six-digit code"}
              <input ref={codeAnchor} required value={code} disabled={busy} autoCapitalize="none" spellCheck={false}
                inputMode={recovery ? "text" : "numeric"} autoComplete={recovery ? "off" : "one-time-code"}
                maxLength={recovery ? 35 : 6} pattern={recovery ? "[0-9a-fA-F]{8}(?:\\x2d[0-9a-fA-F]{8}){3}" : "[0-9]{6}"}
                onChange={(event) => setCode(event.target.value)} />
            </label>
            <button ref={submitAnchor} type="submit" disabled={busy}>Verify securely</button>
          </form>
          {!enrollment && (
            <button type="button" disabled={busy} onClick={() => { setRecovery(!recovery); setCode(""); setError(""); }}>
              {recovery ? "Use an authenticator code" : "Use a recovery code"}
            </button>
          )}
        </>
      )}
    </section>
  );
}
