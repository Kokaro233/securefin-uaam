"use client";

import { type FormEvent, useState } from "react";
import { api, message } from "./client-api";

export type Proof = { challenge_id: string; ticket: string };
export type StepUpRequest = { action: "change_role" | "change_status" | "revoke_sessions" | "change_password" | "google_unlink" | "regenerate_recovery_codes"; target_id: string; value?: string };

export function Reauth({ request, submit, cancel, onBusyChange }: { request: StepUpRequest; submit: (proof: Proof) => Promise<void>; cancel: () => void; onBusyChange?: (busy: boolean) => void }) {
  const [error, setError] = useState(""), [busy, setBusy] = useState(false);
  async function next(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget, fields = new FormData(form);
    if (busy) return;
    setBusy(true); onBusyChange?.(true); setError("");
    try {
      const proof = await api<Proof>("/api/portal/me/step-up", "POST", { ...request, password: fields.get("password"), code: fields.get("code") });
      form.reset();
      await submit(proof);
    } catch (failure) { setError(message(failure)); }
    finally { setBusy(false); onBusyChange?.(false); }
  }
  return <form className="stack" onSubmit={next}>
    <h2>Confirm it’s really you</h2>
    {error && <p className="error" role="alert">{error}</p>}
    <label>Current password<input name="password" type="password" autoComplete="current-password" maxLength={128} required disabled={busy} /></label>
    <label>Authenticator code<input name="code" autoComplete="one-time-code" inputMode="numeric"
      pattern="[0-9]{6}" maxLength={6} required disabled={busy} /></label>
    <div className="row"><button disabled={busy}>{busy ? "Checking…" : "Continue"}</button>
      <button type="button" className="secondary" disabled={busy} onClick={cancel}>Cancel</button></div>
  </form>;
}
