"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { type ReactNode, useEffect, useState } from "react";
import { ApiError, api, message } from "./client-api";
import { Shell } from "./ui";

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
  const [busy, setBusy] = useState(false);
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    let live = true;
    loadAccess().then((data) => { if (live) setAccess(data); }, (failure) => {
      if (!live) return;
      if (failure instanceof ApiError && failure.status === 401) router.replace("/session-ended");
      else setError(message(failure));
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
  if (!access) return <main className="shell-main" id="main"><p role={error ? "alert" : "status"}>{error || "Loading workspace…"}</p></main>;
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

  return <Shell workspace={access.kind} links={links}>
    <div className="row"><span className="muted">{access.person.full_name}</span>
      <button className="secondary" disabled={busy} onClick={signOut}>Sign out</button></div>
    {error && <p className="error" role="alert">{error}</p>}
    <div className="stack spaced">{needs && !access.permissions.includes(needs) ?
      <><h1>Access denied</h1><p>This account doesn’t have access to this page.</p><Link href="/workspace">Return to workspace</Link></>
      : children(access)}</div>
  </Shell>;
}
