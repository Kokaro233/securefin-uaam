"use client";

import Image from "next/image";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { type FormEvent, type ReactNode, useEffect, useMemo, useState } from "react";
import { ApiError, api, message } from "../client-api";
import { type Person, Portal } from "../portal";
import { Reauth, type Proof, type StepUpRequest } from "../reauth";
import { Modal } from "../modal";
import { PasswordHints } from "../password-hints";
import { useTourAnchor, useTourScene } from "../cipher/cipher";
import { activityScene, methodsScene, sessionsScene } from "../cipher/security-scenes";

type Tab = "sign-in-methods" | "sessions" | "activity";
type Summary = { email_verified: boolean; mfa_enabled: boolean; google_linked: boolean; active_sessions: number; google_available: boolean; mfa_replacement_available: boolean; recovery_regeneration_available: boolean; demo?: boolean; authentication_scope?: string };
type Session = { id: string; issued_at: number; expires_at: number; current: boolean };
type SecurityEvent = { event_type: string; result: string; occurred_at: string };
type Data = Summary | Session[] | SecurityEvent[];
const paths = { "sign-in-methods": "security-summary", sessions: "sessions", activity: "security-events" };
const time = (value: string | number) => new Date(typeof value === "number" ? value * 1000 : value).toLocaleString();
const clock = (value: number) => new Date(value * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

export function SecurityPanel({ tab = "sign-in-methods" }: { tab?: Tab }) {
  return <Portal>{({ person, mode }) => <Panel key={person.id + tab} person={person} tab={tab} demo={mode === "demo"} />}</Portal>;
}

function Panel({ person, tab, demo }: { person: Person; tab: Tab; demo: boolean }) {
  const router = useRouter();
  const [revision, setRevision] = useState(0);
  const [result, setResult] = useState<{ revision: number; data?: Data; error?: string }>();
  const [notice, setNotice] = useState(""), [failure, setFailure] = useState("");
  const [sessionRevoked, setSessionRevoked] = useState(false);
  const [action, setAction] = useState<"password" | "recovery" | "unlink">();
  const [candidate, setCandidate] = useState(""), [draft, setDraft] = useState("");
  const [codes, setCodes] = useState<string[]>(), [revoke, setRevoke] = useState<Session | "others">();
  const [event, setEvent] = useState<SecurityEvent>(), [busy, setBusy] = useState(false);
  const methodsAnchor = useTourAnchor<HTMLElement>("security.methods");
  const recoveryAnchor = useTourAnchor<HTMLDivElement>("security.recovery-codes");
  const sessionsTabAnchor = useTourAnchor<HTMLAnchorElement>("security.tab.sessions");
  const activityTabAnchor = useTourAnchor<HTMLAnchorElement>("security.tab.activity");
  const sessionsAnchor = useTourAnchor<HTMLElement>("sessions.list");
  const timelineAnchor = useTourAnchor<HTMLElement>("activity.timeline");
  const data = result?.revision === revision ? result.data : undefined;
  const error = result?.revision === revision ? result.error : undefined;
  const scene = useMemo(() => {
    if (!data) return undefined;
    const base = tab === "sign-in-methods" ? methodsScene : tab === "sessions" ? sessionsScene : activityScene;
    // In Demo Mode, Ethan and Belle get here after Nat's tour, so I just show a short reminder instead of the whole thing again.
    if (demo && person.role !== "Customer") {
      const workspace = person.role === "Support_Staff" ? "Identity Lookup" : "Access Management";
      return { id: "security-repeat", dialogues: [{ id: "security-same", title: "Same as before.", anchor: base.dialogues[0].anchor, action: "G03", kind: "act" as const,
        body: `Account Security works the same for every role, just like you saw with Nat. Click ${workspace} on the left to continue the tour.` }] };
    }
    if (tab === "activity" && demo) return { ...base, dialogues: [...base.dialogues.map((dialogue) => ({ ...dialogue, kind: "read" as const })),
      { id: "switch-staff", title: "Switch demo account", body: "That wraps up the customer section! Click the avatar at the top right and switch to Belle to see what an administrator can do.", anchor: "portal.avatar", action: "G03", kind: "act" as const }] };
    if (tab !== "sessions" || !Array.isArray(data)) return base;
    const canRevoke = (data as Session[]).some((session) => !session.current);
    return { ...base, dialogues: [...base.dialogues.map((dialogue) => dialogue.id === "05B" ? {
      ...dialogue, kind: "read" as const,
      body: sessionRevoked ? "That session has lost access. You don't need to remove every other session. Click Next to continue."
        : !canRevoke ? "Only the current session remains. There's nothing else to revoke. Click Next to continue."
        : demo ? "Try Revoke on any one other session and confirm it. You don't need to remove them all. The current session stays active. You can also click Next to skip this example."
        : "Revoke only a session you don't recognise or no longer use. You don't need to remove them all. The current session stays active. Click Next to continue.",
    } : dialogue), { id: "05C", title: "See the record", body: "Click Security Activity to review your security history.", anchor: "security.tab.activity", action: "G03", kind: "act" as const }] };
  }, [data, tab, demo, sessionRevoked, person.role]);
  useTourScene(scene);

  useEffect(() => {
    let live = true;
    api<Data>("/api/portal/me/" + paths[tab]).then((data) => {
      if (live) setResult({ revision, data });
    }, (error) => {
      if (live) setResult({ revision, error: message(error) });
    });
    return () => { live = false; };
  }, [tab, revision]);

  function close() { if (!busy) { setAction(undefined); setCandidate(""); setDraft(""); setRevoke(undefined); } }
  function password(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget, fields = new FormData(form);
    if (fields.get("password") !== fields.get("confirmation")) { setFailure("The passwords do not match."); return; }
    setCandidate(String(fields.get("password"))); setDraft(""); setFailure(""); form.reset();
  }
  const summary = data && !Array.isArray(data) ? data : undefined;
  const request: StepUpRequest | undefined = action ? { target_id: person.id,
    action: action === "password" ? "change_password" : action === "recovery" ? "regenerate_recovery_codes" : "google_unlink",
    ...(action === "password" ? { value: candidate } : {}),
  } : undefined;

  async function apply(proof: Proof) {
    if (!action) return;
    const path = action === "password" ? "change-password" : action === "recovery" ? "recovery-codes/regenerate" : "google/unlink";
    try {
      const result = await api<{ recovery_codes: string[] }>("/api/portal/me/" + path, "POST", { ...proof, ...(action === "password" ? { password: candidate } : {}) });
      if (action === "password") { setCandidate(""); setAction(undefined); router.replace("/session-ended"); router.refresh(); return; }
      if (action === "recovery") setCodes(result.recovery_codes);
      setAction(undefined); setRevision((v) => v + 1);
    } catch (error) {
      if (error instanceof ApiError && error.status >= 500) setRevision((v) => v + 1);
      throw error;
    }
  }
  async function revokeSessions() {
    if (!revoke || busy) return;
    setBusy(true); setFailure("");
    try {
      await api("/api/portal/me/sessions" + (revoke === "others" ? "" : "/" + revoke.id), "DELETE");
      setNotice("Session access removed."); setSessionRevoked(true); setRevoke(undefined); setRevision((v) => v + 1);
    } catch (error) {
      setFailure(message(error)); setRevoke(undefined); setRevision((v) => v + 1);
    } finally { setBusy(false); }
  }

  return <>
    <div className="security-heading"><h1>Account Security</h1><p className="muted">Manage how you sign in and protect your identity.</p></div>
    <nav className="security-tabs" aria-label="Account security sections">
      <Link href="/security/sign-in-methods" aria-current={tab === "sign-in-methods" ? "page" : undefined}>Sign-in Methods</Link>
      <Link ref={sessionsTabAnchor} href="/security/sessions" aria-current={tab === "sessions" ? "page" : undefined}>Active Sessions</Link>
      <Link ref={activityTabAnchor} href="/security/activity" aria-current={tab === "activity" ? "page" : undefined}>Security Activity</Link>
    </nav>
    {notice && <p role="status">{notice}</p>}{failure && <p className="error" role="alert">{failure}</p>}
    {error && <div className="stack"><p className="error" role="alert">{error}</p><button className="secondary" onClick={() => setRevision((v) => v + 1)}>Try again</button></div>}
    {!data && !error && <p role="status">Loading security details…</p>}
    {summary && <div className="security-columns">
      <section className="security-illustration"><Image src="/assets/pixel/shield-lock.png" width={230} height={280} alt="" />
        <h2>Your security methods</h2><p>Multiple layers of protection</p><span className="art-accent" aria-hidden="true" /></section>
      <section ref={methodsAnchor} className="security-methods" aria-label="Sign-in methods">
        <Method icon="key" title="Password" description="Manage your account password." status="Configured" positive><button className="text-button" disabled={summary.demo} onClick={() => setAction("password")}>Change password →</button></Method>
        <Method icon="authenticator" title="Authenticator app" description="Time-based one-time passwords." status={summary.mfa_enabled ? "Enabled" : "Not set up"} positive={summary.mfa_enabled}>
          <button className="text-button" disabled title="Authenticator replacement is not available">Manage →</button>
        </Method>
        <Method icon="google" title="Google account" description="Linked sign-in method." status={summary.google_linked ? "Linked" : "Not linked"} positive={summary.google_linked}>
          <button className="text-button" disabled={!summary.google_linked || !summary.google_available} onClick={() => setAction("unlink")} title={!summary.google_available ? "Google sign-in is unavailable" : !summary.google_linked ? "Google connection is not available here yet" : undefined}>{summary.google_linked ? "Unlink →" : "Connect →"}</button>
        </Method>
        <div ref={recoveryAnchor}><Method icon="recovery-codes" title="Recovery codes" description="Backup access to your account." status="Backup codes">
          <button className="text-button" disabled={!summary.recovery_regeneration_available} onClick={() => setAction("recovery")}>Manage →</button>
        </Method></div>
        {summary.demo && <p className="method-note">Demo Mode · Authentication was completed on the real account. Manage personal credentials in Normal Mode.</p>}
        <p className="method-note">{person.email} · {summary.email_verified ? "Verified" : "Pending"}</p>
      </section>
    </div>}
    {tab === "sessions" && Array.isArray(data) && <div className="security-columns">
      <section className="security-illustration"><Image src="/assets/pixel/session-hub.png" width={250} height={230} alt="" /><h2>Your connected devices</h2><p>Review active account access.</p><span className="art-accent" aria-hidden="true" /></section>
      <section ref={sessionsAnchor} className="session-list" aria-label="Active sessions"><div className="row"><h2>Active sessions</h2><span className="badge">{data.length}</span></div>
        {data.length === 0 && <p>No sessions to display.</p>}
        {(data as Session[]).map((session) => <div className="session-row" key={session.id}><Image src="/assets/pixel/laptop.png" width={44} height={44} alt="" />
          <div><h3>{session.current ? "Current session (this browser)" : `Other session · signed in ${clock(session.issued_at)}`}</h3><p>Signed in {time(session.issued_at)}</p><p>Expires {time(session.expires_at)}</p></div>
          {session.current ? <span className="method-status">Current session</span> : <button className="text-button" onClick={() => setRevoke(session)}>Revoke →</button>}
        </div>)}
        {(data as Session[]).some((session) => !session.current) ? <button className="secondary" onClick={() => setRevoke("others")}>Revoke other sessions</button> : data.length === 1 && <p className="method-note">You&apos;re only signed in on this device.</p>}
      </section>
    </div>}
    {tab === "activity" && Array.isArray(data) && <section ref={timelineAnchor} className="security-timeline" aria-label="Security activity">
      <header className="timeline-heading"><Image src="/assets/pixel/audit-archive.png" width={66} height={66} alt="" /><div><h2>Your security timeline</h2><p className="muted">Review important security events on your account.</p></div></header>
      {data.length === 0 ? <p>No security activity yet.</p> : (data as SecurityEvent[]).map((item, i) => <article className="timeline-event" key={item.occurred_at + i}>
        <Image src="/assets/pixel/receipt.png" width={36} height={36} alt="" /><div><h3>{item.event_type.replaceAll("_", " ")}</h3><p>{time(item.occurred_at)}</p></div><span className="badge">{item.result}</span><button className="text-button" onClick={() => setEvent(item)}>Details →</button>
      </article>)}
    </section>}
    {action && <Modal title={action === "password" ? "Change password" : action === "recovery" ? "Update recovery codes" : "Unlink Google account"} close={close} dismissible={!busy}>
      {action === "password" && !candidate ? <form className="stack" onSubmit={password}>
        <label>New password<input name="password" type="password" autoComplete="new-password" minLength={12} maxLength={128} required onChange={(event) => setDraft(event.target.value)} aria-describedby="password-guidance" /></label>
        <PasswordHints value={draft} /><label>Confirm password<input name="confirmation" type="password" autoComplete="new-password" minLength={12} maxLength={128} required /></label>
        <div className="actions"><button type="button" className="secondary" onClick={close}>Cancel</button><button>Continue</button></div>
      </form> : <><p className="muted">{action === "password" ? "Previous sessions will lose access if the change succeeds." : action === "recovery" ? "Existing recovery codes will stop working when new codes are issued." : "Password and authenticator sign-in remain required."}</p>
        <Reauth request={request!} cancel={close} submit={apply} onBusyChange={setBusy} /></>}
    </Modal>}
    {codes && <Modal title="Save your recovery codes" close={() => setCodes(undefined)}><p>Each code works once. Save them somewhere safe.</p><ul className="recovery-code-grid">{codes.map((code) => <li key={code}><code>{code}</code></li>)}</ul><button onClick={() => setCodes(undefined)}>I&apos;ve saved my codes</button></Modal>}
    {revoke && <Modal title={revoke === "others" ? "Revoke other sessions?" : "Revoke this session?"} close={close} dismissible={!busy}>
      <p>The selected sessions will lose access. The current session remains active.</p>{revoke !== "others" && <p className="muted">Signed in {time(revoke.issued_at)}</p>}
      <div className="actions"><button className="secondary" disabled={busy} onClick={close}>Cancel</button><button className="danger" disabled={busy} onClick={revokeSessions}>{busy ? "Please wait…" : "Revoke session"}</button></div>
    </Modal>}
    {event && <Modal title="Security event details" close={() => setEvent(undefined)}><dl className="event-details"><dt>Event type</dt><dd>{event.event_type.replaceAll("_", " ")}</dd><dt>Time</dt><dd>{time(event.occurred_at)}</dd><dt>Result</dt><dd>{event.result}</dd></dl><button onClick={() => setEvent(undefined)}>Done</button></Modal>}
  </>;
}

function Method({ icon, title, description, status, positive = false, children }: { icon: string; title: string; description: string; status: string; positive?: boolean; children: ReactNode }) {
  return <div className="method-row"><Image src={icon === "google" ? "/assets/brand/google-g.svg" : `/assets/pixel/${icon}.png`} width={46} height={46} alt="" /><div><h3>{title}</h3><p>{description}</p></div><span className="method-status" data-positive={positive}>{status}</span>{children}</div>;
}
