"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { type ReactNode, useEffect, useState } from "react";
import { ApiError, api, message } from "./client-api";
import { Shell } from "./ui";
import { Modal } from "./modal";
import { LoadFailure } from "./load-failure";
import { useTourContext } from "./cipher/cipher";

export type Person = { id: string; email: string; full_name: string; email_verified: boolean; role: "Customer" | "Support_Staff" | "System_Admin" };
export type Access = { person: Person; permissions: string[]; kind: "Customer" | "Support" | "Administration" };

export async function loadAccess(): Promise<Access> {
  const [person, result] = await Promise.all([
    api<Person>("/api/session"), api<{ permissions: string[] }>("/api/portal/me/permissions"),
  ]);
  const p = result.permissions;
  return { person, permissions: p, kind: person.role === "System_Admin" ? "Administration" : person.role === "Support_Staff" ? "Support" : "Customer" };
}

export function Portal({ needs, children }: { needs?: string; children: (access: Access) => ReactNode }) {
  const router = useRouter();
  const [access, setAccess] = useState<Access>(), [error, setError] = useState("");
  const [busy, setBusy] = useState(false), [loadError, setLoadError] = useState<unknown>();
  const [revision, setRevision] = useState(0), [accountMenu, setAccountMenu] = useState(false);
  useTourContext(access?.kind);
  useEffect(() => {
    let live = true;
    loadAccess().then((data) => { if (live) setAccess(data); }, (failure) => {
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
    account={<button className="account-trigger" aria-label={access.person.full_name} aria-haspopup="dialog" onClick={() => setAccountMenu(true)}><span className="account-avatar">{initials}</span><span aria-hidden="true">⌄</span></button>}>
    {accountMenu && <Modal title={access.person.full_name} close={() => setAccountMenu(false)}><p className="muted">{access.person.role.replaceAll("_", " ")}</p>
      <Link href="/security" onClick={() => setAccountMenu(false)}>Account Security</Link><button className="secondary" disabled={busy} onClick={signOut}>Sign out</button></Modal>}
    {error && <p className="error" role="alert">{error}</p>}
    <div className="stack">{needs && !access.permissions.includes(needs) ?
      <><h1>Access denied</h1><p>This account doesn’t have access to this page.</p><Link href="/workspace">Return to workspace</Link></>
      : children(access)}</div>
  </Shell>;
}
