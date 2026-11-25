"use client";

import Image from "next/image";
import Link from "next/link";
import { useEffect, useState } from "react";
import { ApiError, api, message } from "../client-api";
import { type Person, Portal } from "../portal";
import { Modal } from "../modal";
import { useTourAnchor, useTourScene } from "../cipher/cipher";
import { customerScene } from "../cipher/security-scenes";

type Account = { id: string; masked_account_no: string; demo_balance: string };
type Protection = { email_verified: boolean; mfa_enabled: boolean; active_sessions: number };
type Result = { account?: Account; protection: Protection };

export function Customer({ detail = false }: { detail?: boolean }) {
  return <Portal needs="view_demo_account">{({ person }) => <AccountView key={person.id} person={person} detail={detail} />}</Portal>;
}

function AccountView({ person, detail }: { person: Person; detail: boolean }) {
  const [data, setData] = useState<Result>(), [error, setError] = useState("");
  const [expanded, setExpanded] = useState(detail), [revision, setRevision] = useState(0);
  const roleAnchor = useTourAnchor<HTMLSpanElement>("customer.role");
  const accountAnchor = useTourAnchor<HTMLElement>("customer.account-summary");
  const manageAnchor = useTourAnchor<HTMLAnchorElement>("customer.manage-security");
  useTourScene(data ? customerScene : undefined);
  useEffect(() => {
    let live = true;
    const account = api<Account>("/api/portal/me/demo-account").catch((error) => {
      if (error instanceof ApiError && error.status === 404) return undefined;
      throw error;
    });
    Promise.all([account, api<Protection>("/api/portal/me/security-summary")]).then(([account, protection]) => {
      if (live) { setData({ account, protection }); setError(""); }
    }, (error) => { if (live) { setData(undefined); setError(message(error)); } });
    return () => { live = false; };
  }, [revision]);
  return <>
    <header className="workspace-heading"><div className="row"><h1>Welcome, {person.full_name}.</h1><span ref={roleAnchor} className="badge">Customer</span></div><p className="muted">Your personal account and secure access.</p><span className="art-accent" aria-hidden="true" /></header>
    {error && <div className="stack"><p className="error" role="alert">{error}</p><button className="secondary" onClick={() => setRevision((v) => v + 1)}>Try again</button></div>}
    {!data && !error && <p role="status">Loading account…</p>}
    {data && <div className="customer-columns">
      <section ref={accountAnchor} className="customer-account" aria-label="Sample account summary"><div className="account-balance"><Image src="/assets/pixel/bank-card.png" width={130} height={120} alt="" /><div><h2>Available balance</h2>
        {data.account ? <><p className="balance">{new Intl.NumberFormat("en-MY", { style: "currency", currency: "MYR" }).format(Number(data.account.demo_balance))}</p><p className="muted">{data.account.masked_account_no}</p></> : <p>No sample account available.</p>}
        <small>Sample data · Not real funds</small></div></div>
        {data.account && <button className="text-button" onClick={() => setExpanded(true)}>View account details →</button>}
        <div className="recent-activity"><h2>Recent activity</h2><p className="muted">No sample activity is available.</p></div>
      </section>
      <section className="account-protection"><h2>Account protection</h2>
        <ProtectionRow icon="identity-card" label="Email verified" confirmed={data.protection.email_verified} />
        <ProtectionRow icon="shield-lock" label="MFA enabled" confirmed={data.protection.mfa_enabled} />
        <ProtectionRow icon="session-success" label="Session active" confirmed={data.protection.active_sessions > 0} />
        <Link ref={manageAnchor} className="button" href="/security/sign-in-methods">Manage security →</Link>
      </section>
    </div>}
    {expanded && data?.account && <Modal title="Account details" close={() => setExpanded(false)}><p className="muted">Sample data · Not real funds</p><dl className="event-details"><dt>Account</dt><dd>{data.account.masked_account_no}</dd><dt>Available balance</dt><dd>{new Intl.NumberFormat("en-MY", { style: "currency", currency: "MYR" }).format(Number(data.account.demo_balance))}</dd></dl><button onClick={() => setExpanded(false)}>Done</button></Modal>}
  </>;
}

function ProtectionRow({ icon, label, confirmed }: { icon: string; label: string; confirmed: boolean }) {
  return <div className="protection-row"><Image src={`/assets/pixel/${icon}.png`} width={38} height={40} alt="" /><span>{label}</span><span className="method-status" data-positive={confirmed}>{confirmed ? "✓" : "Pending"}<span className="sr-only">{confirmed ? "Confirmed" : "Not confirmed"}</span></span></div>;
}
