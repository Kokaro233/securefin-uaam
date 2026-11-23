"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { type FormEvent, useEffect, useState } from "react";
import { ApiError, api, message } from "../client-api";
import { type Person, Portal } from "../portal";
import { Reauth } from "../reauth";

type Tab = "overview" | "sign-in-methods" | "sessions" | "activity";
type Summary = { email_verified: boolean; mfa_enabled: boolean; google_linked: boolean; active_sessions: number };
type Session = { id: string; expires_at: number; current: boolean };
type Event = { event_type: string; result: string; occurred_at: string };
type Data = Summary | Session[] | Event[];
const labels = {overview:"Account security", "sign-in-methods":"Sign-in methods", sessions:"Sessions", activity:"Security activity"};
const paths = {overview:"security-summary", "sign-in-methods":"security-summary", sessions:"sessions", activity:"security-events"};

export function SecurityPanel({ tab = "overview" }: { tab?: Tab }) {
  return <Portal>{({ person }) => <Panel key={tab} person={person} tab={tab} />}</Portal>;
}

function Panel({ tab, person }: { tab: Tab; person: Person }) {
  const router = useRouter();
  const [data, setData] = useState<Data>(), [error, setError] = useState(""), [revision, setRevision] = useState(0);
  const [revoke, setRevoke] = useState<string>(), [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false), [notice, setNotice] = useState("");
  useEffect(() => {
    let live = true;
    api<Data>("/api/portal/me/" + paths[tab]).then((value) => { if (live) setData(value); }, (failure) => {
      if (!live) return;
      if (failure instanceof ApiError && failure.status === 401) router.replace("/login");
      else setError(message(failure));
    });
    return () => { live = false; };
  }, [router, tab, revision]);

  async function signOutSessions() {
    setBusy(true); setError("");
    try {
      await api("/api/portal/me/sessions" + (revoke === "others" ? "" : "/" + revoke), "DELETE");
      setData(undefined); setRevoke(undefined); setRevision(revision + 1); setNotice("Session access removed.");
    } catch (failure) { setError(message(failure)); }
    finally { setBusy(false); }
  }

  function newPassword(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPassword(String(new FormData(event.currentTarget).get("password")));
    event.currentTarget.reset();
  }

  return <>
    <h1>{labels[tab]}</h1>
    <nav className="row" aria-label="Account security sections">
      <Link href="/security">Overview</Link><Link href="/security/sign-in-methods">Sign-in methods</Link>
      <Link href="/security/sessions">Sessions</Link><Link href="/security/activity">Security activity</Link>
    </nav>
    {notice && <p role="status">{notice}</p>}
    {error && <p className="error" role="alert">{error}</p>}
    {!data && !error && <p role="status">Loading security details…</p>}
    {data && !Array.isArray(data) && <section className="panel stack">
      <p>Email: {data.email_verified ? "Verified" : "Pending"}</p>
      <p>Authenticator: {data.mfa_enabled ? "Enabled" : "Not set up"}</p>
      <p>Google account: {data.google_linked ? "Linked" : "Not linked"}</p>
      <p>Active sessions: {data.active_sessions}</p>
    </section>}
    {tab === "sign-in-methods" && (password ? <section className="panel">
      <Reauth email={person.email} cancel={() => setPassword("")} submit={async (proof) => {
        await api("/api/portal/me/change-password", "POST", { ...proof, password });
        setPassword(""); router.replace("/login"); router.refresh();
      }} />
    </section> : <form className="panel stack" onSubmit={newPassword}>
      <h2>Change password</h2><label>New password<input name="password" type="password" autoComplete="new-password"
        minLength={12} maxLength={128} required /></label><button>Continue</button>
    </form>)}
    {tab === "sessions" && Array.isArray(data) && <>
      {data.length === 0 && <p>No sessions to display.</p>}
      {(data as Session[]).map((session) => <div className="panel row" key={session.id}>
        <span>{session.current ? "Current session" : "Another session"}</span>
        <span className="muted">Expires {new Date(session.expires_at * 1000).toLocaleTimeString()}</span>
        {!session.current && <button className="secondary" onClick={() => setRevoke(session.id)}>Sign out this session</button>}
      </div>)}
      {(data as Session[]).some((session) => !session.current) && <button className="secondary"
        onClick={() => setRevoke("others")}>Sign out other sessions</button>}
      {revoke && <section className="panel stack"><h2>Confirm sign out</h2><p>The selected sessions will lose access.</p>
        <div className="row"><button className="danger" disabled={busy} onClick={signOutSessions}>Sign out</button>
          <button className="secondary" disabled={busy} onClick={() => setRevoke(undefined)}>Cancel</button></div></section>}
    </>}
    {tab === "activity" && Array.isArray(data) && (data.length === 0 ? <p>No security events yet.</p> :
      <div className="table-wrap"><table><thead><tr><th>Event</th><th>Result</th><th>Time</th></tr></thead>
        <tbody>{(data as Event[]).map((event, index) => <tr key={event.occurred_at + index}>
          <td>{event.event_type.replaceAll("_", " ")}</td><td>{event.result}</td>
          <td>{new Date(event.occurred_at).toLocaleString()}</td></tr>)}</tbody>
      </table></div>)}
  </>;
}
