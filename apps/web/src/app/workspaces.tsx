"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { type FormEvent, type ReactNode, useEffect, useRef, useState } from "react";
import { ApiError, api, message } from "./client-api";
import { Portal } from "./portal";
import { type Proof, type StepUpRequest, Reauth } from "./reauth";

type User = { id: string; email: string; full_name: string; status: string; role: string };
type Customer = { id: string; masked_email: string; masked_name: string; status: string };
type Audit = { event_id: string; request_id: string; event_type: string; result: string; occurred_at: string };
type Page<T> = { data: T[]; page: number; size: number; total: number };

function useData<T>(path: string) {
  const router = useRouter();
  const [result, setResult] = useState<{ path: string; data?: T; error?: string }>();
  useEffect(() => {
    let live = true;
    api<T>(path).then((data) => { if (live) setResult({ path, data }); }, (failure) => {
      if (!live) return;
      if (failure instanceof ApiError && failure.status === 401) router.replace("/session-ended");
      else setResult({ path, error: failure instanceof ApiError && failure.status === 404 ? "No matching record." : message(failure) });
    });
    return () => { live = false; };
  }, [path, router]);
  return result?.path === path ? result : undefined;
}

function Table({ labels, children }: { labels: string[]; children: ReactNode }) {
  return <div className="table-wrap"><table><thead><tr>{labels.map((label) => <th scope="col" key={label}>{label}</th>)}</tr></thead>
    <tbody>{children}</tbody></table></div>;
}

function Directory<T>({ path, columns, row }: { path: string; columns: string[]; row: (data: T) => ReactNode }) {
  const [page, setPage] = useState(1);
  const result = useData<Page<T>>(path + (path.includes("?") ? "&" : "?") + "page=" + page);
  if (!result) return <p role="status">Loading records…</p>;
  if (result.error || !result.data) return <p className="error" role="alert">{result.error}</p>;
  const { data, total, size } = result.data;
  return <>
    {data.length ? <Table labels={columns}>{data.map(row)}</Table> : <p>No matching records.</p>}
    <div className="row">
      <button className="secondary" disabled={page === 1} onClick={() => setPage(page - 1)}>Previous</button>
      <span>Page {page} of {Math.max(1, Math.ceil(total / size))}</span>
      <button className="secondary" disabled={page * size >= total} onClick={() => setPage(page + 1)}>Next</button>
    </div>
  </>;
}

export function StaffWorkspace({ section, id }: { section?: string; id?: string }) {
  return <Portal needs="lookup_customers">{() => id ? <CustomerDetail id={id} /> : section === "customers" ?
    <><h1>Customer lookup</h1><p className="muted">Only masked customer details are shown here.</p>
      <Directory<Customer> path="/api/portal/staff/customers" columns={["Customer","Email","Status"]} row={(item) =>
        <tr key={item.id}><td><Link href={"/staff/customers/" + item.id}>{item.masked_name}</Link></td>
          <td>{item.masked_email}</td><td>{item.status}</td></tr>} /></>
    : <><h1>Internal support workspace</h1><p>Look up limited customer information.</p><Link href="/staff/customers">View customers</Link></>
  }</Portal>;
}

function CustomerDetail({ id }: { id: string }) {
  const result = useData<Customer>("/api/portal/staff/customers/" + id);
  return <><h1>Customer details</h1><Link href="/staff/customers">Back to customers</Link>
    {result?.error ? <p role="alert">{result.error}</p> : result?.data ?
      <section className="panel stack"><h2>{result.data.masked_name}</h2>
        <p>{result.data.masked_email}</p><p>{result.data.status}</p></section> : <p role="status">Loading customer…</p>}</>;
}

export function AdminWorkspace({ section, id }: { section?: string; id?: string }) {
  return <Portal needs="list_users">{({ person }) => id ? <UserDetail id={id} email={person.email} />
    : section === "audit" ? <AuditLog />
    : section === "users" || section === "sessions" ? <>
      <h1>{section === "users" ? "Users" : "Session controls"}</h1>
      <Directory<User> path="/api/portal/admin/users" columns={["User","Email","Role","Status"]} row={(user) =>
        <tr key={user.id}><td><Link href={"/admin/users/" + user.id}>{user.full_name}</Link></td>
          <td>{user.email}</td><td>{user.role.replaceAll("_", " ")}</td><td>{user.status}</td></tr>} /></>
    : <><h1>Administration</h1><div className="row"><Link href="/admin/users">Manage users</Link>
      <Link href="/admin/sessions">Manage sessions</Link><Link href="/admin/audit">View audit log</Link></div></>
  }</Portal>;
}

function AuditLog() {
  const [filter, setFilter] = useState("");
  function search(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFilter(String(new FormData(event.currentTarget).get("request_id") ?? "").trim());
  }
  return <><h1>Audit log</h1><form className="row" onSubmit={search}>
    <label>Request ID<input name="request_id" maxLength={36} /></label><button>Filter</button>
  </form>
    <Directory<Audit> key={filter} path={"/api/portal/admin/audit-events" + (filter ? "?request_id=" + encodeURIComponent(filter) : "")}
      columns={["Action","Result","Time","Request ID"]} row={(entry) => <tr key={entry.event_id}>
        <td>{entry.event_type.replaceAll("_", " ")}</td><td>{entry.result}</td>
        <td>{new Date(entry.occurred_at).toLocaleString()}</td><td><code>{entry.request_id}</code></td></tr>} />
  </>;
}

type Change = { field: "role" | "status" | "sessions"; value: string };

function UserDetail({ id }: { id: string; email: string }) {
  const result = useData<User>("/api/portal/admin/users/" + id);
  const [updated, setUpdated] = useState<User>(), [action, setAction] = useState<Change>(), [notice, setNotice] = useState("");
  const user = updated ?? result?.data;
  if (result?.error) return <p role="alert">{result.error}</p>;
  if (!user) return <p role="status">Loading user…</p>;

  async function apply(proof: Proof) {
    if (!action) return;
    const session = action.field === "sessions";
    const url = "/api/portal/admin/users/" + id + (session ? "/sessions/revoke" : "/" + action.field);
    const data = await api<User>(url, session ? "POST" : "PATCH",
      { step_up: proof, ...(!session && { [action.field]: action.value }) });
    setUpdated(data); setAction(undefined); setNotice("Change saved. Previous sessions for this account have lost access.");
  }

  return <><h1>{user.full_name}</h1><p>{user.email}</p>
    <div className="row"><span className="badge">{user.role.replaceAll("_", " ")}</span><span>{user.status}</span></div>
    {notice && <p role="status">{notice}</p>}
    <form className="panel stack" onSubmit={(event) => {
      event.preventDefault();
      const role = String(new FormData(event.currentTarget).get("role"));
      if (role !== user.role) setAction({ field:"role", value:role });
    }}>
      <label>Role<select name="role" key={user.role} defaultValue={user.role}>
        <option value="Customer">Customer</option><option value="Support_Staff">Internal support</option>
        <option value="System_Admin">System administrator</option>
      </select></label><button>Change role</button>
    </form>
    <div className="row">
      <button className="secondary" onClick={() => setAction({ field:"status", value:user.status === "DISABLED" ? "ACTIVE" : "DISABLED" })}>
        {user.status === "DISABLED" ? "Enable account" : "Disable account"}</button>
      <button className="danger" onClick={() => setAction({ field:"sessions", value:"" })}>Revoke sessions</button>
    </div>
    {action && <Confirm request={{ action: action.field === "role" ? "change_role" : action.field === "status" ? "change_status" : "revoke_sessions", target_id: id, ...(action.field === "sessions" ? {} : { value: action.value }) }} apply={apply} close={() => setAction(undefined)} />}
  </>;
}

function Confirm({ request, apply, close }: { request: StepUpRequest; apply: (proof: Proof) => Promise<void>; close: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => { ref.current?.showModal(); }, []);
  return <dialog ref={ref} aria-label="Confirm account change" onCancel={close}>
    <p className="muted">Existing sessions for this account will lose access if the change succeeds.</p>
    <Reauth request={request} submit={apply} cancel={close} />
  </dialog>;
}
