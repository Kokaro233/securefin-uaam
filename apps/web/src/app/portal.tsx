"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { type ReactNode, useEffect, useState } from "react";
import { ApiError, api, message } from "./client-api";
import { Shell } from "./ui";
import { Modal } from "./modal";
import { LoadFailure } from "./load-failure";
import { useTourAnchor, useTourContext } from "./cipher/cipher";
import type { Experience } from "./experience-state";
import Image from "next/image";

export type Person = { id: string; email: string; full_name: string; email_verified: boolean; role: "Customer" | "Support_Staff" | "System_Admin" };
export type Access = Experience & { kind: "Customer" | "Support" | "Administration" };

export async function loadAccess(): Promise<Access> {
  const result = await api<Experience>("/api/experience");
  return { ...result, kind: result.person.role === "System_Admin" ? "Administration" : result.person.role === "Support_Staff" ? "Support" : "Customer" };
}

export function Portal({ needs, children }: { needs?: string; children: (access: Access) => ReactNode }) {
  const router = useRouter();
  const [access, setAccess] = useState<Access>(), [error, setError] = useState("");
  const [busy, setBusy] = useState(false), [loadError, setLoadError] = useState<unknown>();
  const [revision, setRevision] = useState(0), [accountMenu, setAccountMenu] = useState(false);
  const [modeMenu, setModeMenu] = useState(false), [choice, setChoice] = useState<"normal" | "demo">("normal");
  const [tourAfter, setTourAfter] = useState(false);
  const avatarAnchor = useTourAnchor<HTMLButtonElement>("portal.avatar");
  useTourContext(access?.kind, access?.mode);
  useEffect(() => {
    let live = true;
    loadAccess().then((data) => { if (live) { setAccess(data); if (data.choose) setModeMenu(true); } }, (failure) => {
      if (!live) return;
      if (failure instanceof ApiError && failure.status === 401) router.replace("/session-ended");
      else setLoadError(failure);
    });
    return () => { live = false; };
  }, [router, revision]);
  useEffect(() => {
    function ended() { setAccess(undefined); router.replace("/session-ended"); }
    function restored(event: PageTransitionEvent) { if (event.persisted) { setAccess(undefined); setRevision((value) => value + 1); } }
    window.addEventListener("securefin:session-ended", ended);
    window.addEventListener("pageshow", restored);
    return () => { window.removeEventListener("securefin:session-ended", ended); window.removeEventListener("pageshow", restored); };
  }, [router]);
  useEffect(() => {
    function chooseExperience(event: Event) {
      setTourAfter(Boolean((event as CustomEvent).detail?.tour)); setChoice("demo"); setModeMenu(true);
    }
    window.addEventListener("securefin:choose-experience", chooseExperience);
    return () => window.removeEventListener("securefin:choose-experience", chooseExperience);
  }, []);
  async function changeExperience(action: "normal" | "demo" | "switch", actor_id?: string) {
    if (busy) return;
    setBusy(true); setError("");
    try {
      await api("/api/experience", "POST", { action, ...(actor_id && { actor_id }) });
      setAccountMenu(false); setModeMenu(false); setAccess(undefined); setLoadError(undefined);
      router.replace("/workspace"); router.refresh(); setRevision((value) => value + 1);
      if (tourAfter) window.dispatchEvent(new Event("securefin:start-tour"));
      setTourAfter(false);
    } catch (failure) { setError(failure instanceof ApiError && failure.status === 401
      ? "Switching demo identities requires a valid verified sign-in. Sign in again when the session expires." : message(failure)); }
    finally { setBusy(false); }
  }
  if (!access) return <main className="shell-main" id="main">{loadError ? <LoadFailure key={revision} error={loadError}
    retry={() => { setLoadError(undefined); setRevision((value) => value + 1); }} /> : <p role="status">Loading workspace…</p>}</main>;
  const links: [string, string][] = access.kind === "Customer"
    ? [["/customer", "My Workspace"]]
    : access.kind === "Support" ? [["/staff/customers", "Identity Lookup"]] : [["/admin/users", "Access Management"]];
  links.push(["/security", "Account Security"]);

  async function signOut() {
    setBusy(true); setError("");
    try { await api("/api/session", "DELETE"); router.replace("/login"); router.refresh(); }
    catch (failure) { setError(message(failure)); }
    finally { setBusy(false); }
  }

  const initials = access.person.full_name.trim().split(/\s+/).slice(0, 2).map((word) => [...word][0] ?? "").join("").toUpperCase();
  const footer = <div className="sidebar-account"><div className="identity-heading"><span className="account-avatar" aria-hidden="true">{initials}</span>
    <div><strong>{access.person.full_name}</strong><p className="muted">{access.person.role.replaceAll("_", " ")}</p></div></div>
    <button className="text-button" disabled={busy} onClick={signOut}>Sign out</button></div>;
  return <Shell workspace={access.kind} links={links} footer={footer}
    account={<><span className="demo-badge">{access.mode === "demo" ? "DEMO MODE" : ""}</span><button ref={avatarAnchor} className="account-trigger" aria-label={access.person.full_name} aria-haspopup="dialog" onClick={() => setAccountMenu(true)}><span className="account-avatar">{initials}</span><span aria-hidden="true">⌄</span></button></>}>
    {accountMenu && <Modal title={access.person.full_name} close={() => setAccountMenu(false)}><p className="muted">{access.person.role.replaceAll("_", " ")}</p>
      <p>{access.mode === "demo" ? "Demo Mode" : "Normal Mode"} · {access.real_name}</p>
      <button className="secondary" disabled={busy} onClick={() => { setAccountMenu(false); setChoice(access.mode); setModeMenu(true); }}>Choose your experience</button>
      {access.mode === "demo" && <div className="stack"><h3>Switch demo account</h3>{access.actors.map((actor) => <button className="secondary" key={actor.id} disabled={busy || actor.id === access.person.id} onClick={() => changeExperience("switch", actor.id)}>{actor.full_name} · {actor.role.replaceAll("_", " ")}</button>)}
        <button className="secondary" disabled={busy} onClick={() => changeExperience("normal")}>Normal Mode</button></div>}
      {error && <p role="alert">{error}</p>}
      <Link href="/security" onClick={() => setAccountMenu(false)}>Account Security</Link><button className="secondary" disabled={busy} onClick={signOut}>Sign out</button></Modal>}
    {modeMenu && <Modal title="Choose your experience" close={() => { if (!busy) changeExperience("normal"); }} dismissible={!busy}>
      <p>How would you like to use SecureFin today?</p>
      <div className="experience-options">{(["normal", "demo"] as const).map((mode) => <label key={mode} data-selected={choice === mode}>
        <Image src={`/assets/pixel/${mode}-mode.png`} width={110} height={90} alt="" />
        <input type="radio" name="experience" checked={choice === mode} disabled={busy} onChange={() => setChoice(mode)} />
        <strong>{mode === "normal" ? "Normal Mode" : "Demo Mode"}</strong><span>{mode === "normal" ? "Manage your own account and security settings." : "Explore three roles in an isolated sandbox."}</span>
      </label>)}</div>
      <p className="muted">Demo Mode uses sample data and does not affect your personal account.</p>
      <p className="muted">Switching demo identities requires a valid verified sign-in. Sign in again when the session expires.</p>
      {error && <p role="alert">{error}</p>}
      <button disabled={busy} onClick={() => changeExperience(choice)}>{busy ? "Please wait…" : "Continue →"}</button>
    </Modal>}
    {error && <p className="error" role="alert">{error}</p>}
    <div className="stack" key={access.context_id}>{needs && !access.permissions.includes(needs) ?
      <><h1>Access denied</h1><p>This account doesn’t have access to this page.</p><Link href="/workspace">Return to workspace</Link></>
      : children(access)}</div>
  </Shell>;
}
