"use client";

import { type FormEvent, useState } from "react";
import { api, message } from "./client-api";

export type Proof = { challenge_id: string; ticket: string };

export function Reauth({ email, submit, cancel }: { email: string; submit: (proof: Proof) => Promise<void>; cancel: () => void }) {
  const [pending, setPending] = useState<Proof>(), [error, setError] = useState(""), [busy, setBusy] = useState(false);
  async function next(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    setBusy(true); setError("");
    try {
      if (!pending) {
        const result = await api<Proof & { purpose?: string }>("/api/auth/password", "POST", { email, password: fields.get("password") });
        if (result.purpose !== "MFA_LOGIN") throw new Error("MFA required");
        setPending({ challenge_id: result.challenge_id, ticket: result.ticket });
      } else {
        const result = await api<Proof>("/api/auth/mfa", "POST", { ...pending, code: fields.get("code") });
        await submit({ challenge_id: result.challenge_id, ticket: result.ticket });
      }
    } catch (failure) { setError(message(failure)); setPending(undefined); }
    finally { setBusy(false); }
  }
  return <form className="stack" key={pending ? "code" : "password"} onSubmit={next}>
    <h2>Confirm it’s really you</h2>
    {error && <p className="error" role="alert">{error}</p>}
    {pending ? <label>Authenticator code<input name="code" autoComplete="one-time-code" inputMode="numeric"
      pattern="[0-9]{6}" maxLength={6} required /></label> :
      <label>Current password<input name="password" type="password" autoComplete="current-password" maxLength={128} required /></label>}
    <div className="row"><button disabled={busy}>{busy ? "Checking…" : "Continue"}</button>
      <button type="button" className="secondary" disabled={busy} onClick={cancel}>Cancel</button></div>
  </form>;
}
