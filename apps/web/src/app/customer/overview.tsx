"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { ApiError, api, message } from "../client-api";
import { Portal } from "../portal";

type Account = { id: string; masked_account_no: string; demo_balance: string };

export function Customer({ detail = false }: { detail?: boolean }) {
  const [data, setData] = useState<Account>(), [error, setError] = useState("");
  return <Portal needs="view_demo_account">{({ person }) => <AccountView name={person.full_name} detail={detail}
    data={data} error={error} onLoad={setData} onError={setError} />}</Portal>;
}

function AccountView({ name, detail, data, error, onLoad, onError }: {
  name: string; detail: boolean; data?: Account; error: string; onLoad: (data: Account) => void; onError: (message: string) => void;
}) {
  useEffect(() => {
    let live = true;
    api<Account>("/api/portal/me/demo-account").then(
      (account) => { if (live) onLoad(account); },
      (failure) => { if (live) onError(failure instanceof ApiError && failure.status === 404 ? "No demo account assigned." : message(failure)); },
    );
    return () => { live = false; };
  }, [onLoad, onError]);
  return <>
    <h1>{detail ? "My account" : `Welcome, ${name}`}</h1>
    <p className="muted">Demo data. Balances are fictional.</p>
    {error ? <p role="status">{error}</p> : data ? <section className="panel stack">
      <h2>Available balance</h2><p className="balance">{data.demo_balance}</p><p>{data.masked_account_no}</p>
    </section> : <p role="status">Loading account…</p>}
    <div className="row"><Link href={detail ? "/customer" : "/customer/account"}>{detail ? "Overview" : "View account"}</Link>
      <Link href="/security">Account security</Link></div>
  </>;
}
