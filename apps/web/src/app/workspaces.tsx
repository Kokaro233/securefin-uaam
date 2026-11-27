"use client";

import Link from "next/link";
import Image from "next/image";
import { useRouter } from "next/navigation";
import { type FormEvent, type ReactNode, useEffect, useRef, useState } from "react";
import { ApiError, api, message } from "./client-api";
import { Portal } from "./portal";
import { Modal } from "./modal";
import { LoadFailure } from "./load-failure";
import { useTourAnchor, useTourScene } from "./cipher/cipher";
import type { Scene } from "./cipher/dialogues";
import { type Proof, type StepUpRequest, Reauth } from "./reauth";

const staffScene: Scene = { id: "staff-lookup", step: 10, dialogues: [
  { id: "staff-search", title: "Identity Lookup", body: "This is the customer directory. Staff only see masked names. Click any customer ID to see the details, or type one such as CUS-1001 and click Search.", anchor: "staff.search", action: "G03", kind: "act" },
] };
const adminScene: Scene = { id: "admin-users", step: 8, dialogues: [
  { id: "admin-search", title: "User directory", body: "Filter users by email, role and account status. Try a filter and click Search, or click Next to move on.", anchor: "admin.search", action: "G03", kind: "read" },
  { id: "admin-audit-tab", title: "Check the audit logs", body: "Every sign-in and account change is recorded. Click Audit Logs to see the records.", anchor: "admin.tab.audit", action: "G03", kind: "act" },
] };
const auditScene: Scene = { id: "admin-audit", step: 9, dialogues: [
  { id: "audit-list", title: "System audit logs", body: "Archive status comes from the records returned by the backend.", anchor: "audit.list", action: "G07", kind: "read" },
  { id: "switch-support", title: "Now the support side", body: "That's the administrator section! Click the avatar at the top right and switch to Ethan to see what support staff can view.", anchor: "portal.avatar", action: "G03", kind: "act" },
] };

type User = { id: string; email: string; full_name: string; status: string; role: string };
type Customer = { id: string; code?: string; masked_email: string; masked_name: string; status: string };
type Audit = { event_id: string; request_id: string; event_type: string; result: string; occurred_at: string; actor_id: string | null; subject_id: string | null; archive_status: string };
type AuditDetail = Audit & { archive_checksum: string | null; version_id: string | null; retention_mode: string | null; retain_until: string | null };
type Page<T> = { data: T[]; page: number; size: number; total: number };

function useData<T>(path: string, revision = 0) {
  const router = useRouter();
  const [result, setResult] = useState<{ path: string; revision: number; data?: T; error?: unknown }>();
  useEffect(() => {
    let live = true;
    api<T>(path).then((data) => { if (live) setResult({ path, revision, data }); }, (failure) => {
      if (!live) return;
      if (failure instanceof ApiError && failure.status === 401) router.replace("/session-ended");
      else setResult({ path, revision, error: failure });
    });
    return () => { live = false; };
  }, [path, router, revision]);
  return result?.path === path && result.revision === revision ? result : undefined;
}

function Table({ labels, children }: { labels: string[]; children: ReactNode }) {
  return <div className="table-wrap"><table><thead><tr>{labels.map((label) => <th scope="col" key={label}>{label}</th>)}</tr></thead>
    <tbody>{children}</tbody></table></div>;
}

function Directory<T>({ path, columns, row }: { path: string; columns: string[]; row: (data: T, number: number) => ReactNode }) {
  const [page, setPage] = useState(1), [revision, setRevision] = useState(0);
  const result = useData<Page<T>>(path + (path.includes("?") ? "&" : "?") + "page=" + page, revision);
  if (!result) return <p role="status">Loading records…</p>;
  if (result.error || !result.data) return <LoadFailure key={revision} error={result.error} retry={() => setRevision((value) => value + 1)} />;
  const { data, total, size } = result.data;
  return <>
    {data.length ? <Table labels={columns}>{data.map((item, index) => row(item, (page - 1) * size + index + 1))}</Table> : <p>No matching records.</p>}
    <div className="row">
      <button className="secondary" disabled={page === 1} onClick={() => setPage(page - 1)}>Previous</button>
      <span>Page {page} of {Math.max(1, Math.ceil(total / size))}</span>
      <button className="secondary" disabled={page * size >= total} onClick={() => setPage(page + 1)}>Next</button>
    </div>
  </>;
}

export function StaffWorkspace({ id }: { section?: string; id?: string }) {
  return <Portal needs="lookup_customers">{() => <IdentityLookup key={id ?? "search"} initial={id} />}</Portal>;
}

function IdentityLookup({ initial }: { initial?: string }) {
  const [selected, setSelected] = useState(initial ?? "");
  const [revision, setRevision] = useState(0);
  const searchAnchor = useTourAnchor<HTMLFormElement>("staff.search");
  const detail = useRef<HTMLDivElement>(null);
  useTourScene(selected ? undefined : staffScene);
  // The details open below the list, so I scroll down to them after a customer is picked.
  useEffect(() => { if (selected) detail.current?.scrollIntoView({ behavior: "smooth", block: "start" }); }, [selected, revision]);
  return <>
    <div className="management-heading"><h1>Identity Lookup</h1><span className="badge">Support Staff</span></div>
    <p className="muted">Enter a customer ID to look up permitted details. Only authorised, masked identity information is shown.</p>
    <div className="management-columns">
      <section className="stack">
        <form ref={searchAnchor} className="management-filters" onSubmit={(event) => {
          event.preventDefault(); setRevision((value) => value + 1);
          setSelected(String(new FormData(event.currentTarget).get("customer_id") ?? "").trim());
        }}><label>Customer ID<input name="customer_id" defaultValue={initial} required maxLength={36}
          pattern="([0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|CUS-[0-9]{4})" /></label><button>Search</button></form>
        <h2>Customer directory</h2>
        <Directory<Customer> path="/api/portal/staff/customers" columns={["No.", "Customer ID", "Name", "Status"]} row={(customer, number) =>
          <tr key={customer.id}><td>{String(number).padStart(2, "0")}</td><td><button className="text-button" onClick={() => {
            setRevision((value) => value + 1); setSelected(customer.code ?? customer.id); }}>{customer.code ?? customer.id} →</button></td><td>{customer.masked_name}</td><td>{customer.status}</td></tr>} />
        <div ref={detail}>{selected && <CustomerDetail key={selected + revision} id={selected} />}</div>
      </section>
    </div>
  </>;
}

const staffDetails: Scene = { id: "staff-details", step: 11, dialogues: [
  { id: "staff-read-only", title: "Read only", body: "Staff only see masked details: part of the name and email, the account status, and no balance. They can't change anything either. That's the end of the tour!", anchor: "staff.details", action: "G07", kind: "end" },
] };

function CustomerDetail({ id }: { id: string }) {
  const result = useData<Customer>("/api/portal/staff/customers/" + id);
  const detailsAnchor = useTourAnchor<HTMLElement>("staff.details");
  useTourScene(result?.data ? staffDetails : undefined);
  if (result?.error) return <p role="alert">{result.error instanceof ApiError && result.error.status === 404 ? "No matching record." : message(result.error)}</p>;
  if (!result?.data) return <p role="status">Loading customer…</p>;
  const customer = result.data;
  return <div className="management-columns">
    <Table labels={["Customer ID", "Name", "Account status"]}><tr><td><code>{customer.id}</code></td><td>{customer.masked_name}</td><td>{customer.status}</td></tr></Table>
    <section ref={detailsAnchor} className="identity-details stack"><h2>Identity details</h2>
      <div className="identity-heading"><Image src="/assets/pixel/identity-card.png" width={100} height={80} alt="" /><h3>{customer.masked_name}</h3></div>
      <dl className="identity-fields"><div><dt>Customer ID</dt><dd>{customer.id}</dd></div><div><dt>Email</dt><dd>{customer.masked_email}</dd></div>
        <div><dt>Account status</dt><dd>{customer.status}</dd></div><div><dt>Access level</dt><dd>Read only</dd></div></dl>
    </section>
  </div>;
}

export function AdminWorkspace({ section = "users", id }: { section?: string; id?: string }) {
  const auditTab = useTourAnchor<HTMLAnchorElement>("admin.tab.audit");
  return <Portal needs="list_users">{() => <>
    <div className="management-heading"><h1>Access Management</h1><span className="badge">System Admin</span></div>
    <p className="muted">Manage user access, active sessions and security audit records.</p>
    <nav className="management-tabs" aria-label="Access management">
      {[["users", "Users"], ["sessions", "Sessions"], ["audit", "Audit Logs"]].map(([path, label]) =>
        <Link key={path} ref={path === "audit" ? auditTab : undefined} href={"/admin/" + path} aria-current={section === path ? "page" : undefined}>{label}</Link>)}
    </nav>
    {section === "audit" ? <AuditLog /> : id ? <UserDetail key={id} id={id} /> : <AdminDirectory sessions={section === "sessions"} />}
  </>}</Portal>;
}

function AdminDirectory({ sessions }: { sessions: boolean }) {
  const [filter, setFilter] = useState("");
  const [selected, setSelected] = useState(""), [revision, setRevision] = useState(0);
  const searchAnchor = useTourAnchor<HTMLFormElement>("admin.search");
  useTourScene(adminScene);
  return <>
    <p className="muted">Filter users by email, role and account status.</p>
    {sessions && <p className="muted">This page can revoke all sessions for the selected user. The current API does not provide a list of that user&apos;s individual sessions.</p>}
    <form ref={searchAnchor} className="management-filters" onSubmit={(event) => {
      event.preventDefault();
      const query = new URLSearchParams();
      for (const [key, value] of new FormData(event.currentTarget)) if (String(value).trim()) query.set(key, String(value).trim());
      setFilter(query.toString()); setSelected(""); setRevision((value) => value + 1);
    }}>
      <label>Email address<input name="email" type="email" maxLength={254} /></label>
      <label>Role<select name="role"><option value="">All roles</option><option>Customer</option><option value="Support_Staff">Support Staff</option><option value="System_Admin">System Admin</option></select></label>
      <label>Account status<select name="status"><option value="">All statuses</option>{["PENDING_EMAIL", "MFA_ENROLLMENT_REQUIRED", "ACTIVE", "DISABLED"].map((status) => <option key={status}>{status}</option>)}</select></label>
      <button>Search</button>
    </form>
    <div className="management-columns"><section className="stack"><h2>{sessions ? "User sessions" : "User directory"}</h2>
      <Directory<User> key={filter + revision} path={"/api/portal/admin/users" + (filter ? "?" + filter : "")}
        columns={["User", "Role", "Status"]} row={(user) => <tr key={user.id}>
          <td><button className="text-button" onClick={() => setSelected(user.id)}>{user.full_name}</button><small className="muted">{user.email}</small></td>
          <td>{user.role.replaceAll("_", " ")}</td><td>{user.status}</td></tr>} />
    </section>
    {selected && <section className="identity-details stack"><UserDetail key={selected} id={selected} changed={() => setRevision((value) => value + 1)} /></section>}
    </div>
  </>;
}

function AuditLog() {
  const [filter, setFilter] = useState("");
  const [selected, setSelected] = useState<string>(), [revision, setRevision] = useState(0);
  const listAnchor = useTourAnchor<HTMLDivElement>("audit.list");
  useTourScene(auditScene);
  function search(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFilter(String(new FormData(event.currentTarget).get("request_id") ?? "").trim()); setSelected(undefined); setRevision((value) => value + 1);
  }
  return <><h2>System audit logs</h2><p className="muted">Archive status comes from the records returned by the backend.</p><form className="row" onSubmit={search}>
    <label>Request ID<input name="request_id" maxLength={36} /></label><button>Filter</button>
  </form>
    <div ref={listAnchor}><Directory<Audit> key={filter + revision} path={"/api/portal/admin/audit-events" + (filter ? "?request_id=" + encodeURIComponent(filter) : "")}
      columns={["Action","Result","Time","Archive status","Details"]} row={(entry) => <tr key={entry.event_id}>
        <td>{entry.event_type.replaceAll("_", " ")}</td><td>{entry.result}</td>
        <td>{new Date(entry.occurred_at).toLocaleString()}</td><td>{entry.archive_status}</td><td><button className="text-button" onClick={() => setSelected(entry.event_id)}>Details →</button></td></tr>} /></div>
    {selected && <AuditRecord id={selected} close={() => setSelected(undefined)} />}
  </>;
}

function AuditRecord({ id, close }: { id: string; close: () => void }) {
  const result = useData<AuditDetail>("/api/portal/admin/audit-events/" + id);
  const event = result?.data;
  return <Modal title="Audit details" close={close}>
    {result?.error ? <p role="alert">{message(result.error)}</p> : !event ? <p role="status">Loading records…</p> : <>
      <Image src="/assets/pixel/audit-archive.png" width={76} height={76} alt="" />
      <dl className="identity-fields">{[
        ["Event", event.event_type], ["Result", event.result], ["Time", new Date(event.occurred_at).toLocaleString()],
        ["Request ID", event.request_id], ["Actor", event.actor_id], ["Target", event.subject_id],
        ["Archive status", event.archive_status], ["Object version ID", event.version_id],
        ["SHA-256", event.archive_checksum], ["Retention mode", event.retention_mode],
        ["Retain until", event.retain_until ? new Date(event.retain_until).toLocaleString() : null],
      ].filter(([, value]) => value).map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
    </>}
    <button onClick={close}>Done</button>
  </Modal>;
}

type Change = { field: "role" | "status" | "sessions"; value: string };

function UserDetail({ id, changed }: { id: string; changed?: () => void }) {
  const result = useData<User>("/api/portal/admin/users/" + id);
  const [updated, setUpdated] = useState<User>(), [action, setAction] = useState<Change>(), [notice, setNotice] = useState("");
  const user = updated ?? result?.data;
  if (result?.error) return <p role="alert">{result.error instanceof ApiError && result.error.status === 404 ? "No matching record." : message(result.error)}</p>;
  if (!user) return <p role="status">Loading user…</p>;

  async function apply(proof: Proof) {
    if (!action) return;
    const session = action.field === "sessions";
    const url = "/api/portal/admin/users/" + id + (session ? "/sessions/revoke" : "/" + action.field);
    const data = await api<User>(url, session ? "POST" : "PATCH",
      { step_up: proof, ...(!session && { [action.field]: action.value }) });
    setUpdated(data); changed?.(); setAction(undefined); setNotice("Change saved. Previous sessions for this account have lost access.");
  }

  return <><h2>User details</h2><div className="identity-heading"><Image src="/assets/pixel/identity-card.png" width={100} height={80} alt="" /><h3>{user.full_name}</h3></div><p>{user.email}</p><code>{user.id}</code>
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
      {["ACTIVE", "DISABLED"].includes(user.status) && <button className="secondary" onClick={() => setAction({ field:"status", value:user.status === "DISABLED" ? "ACTIVE" : "DISABLED" })}>
        {user.status === "DISABLED" ? "Enable account" : "Disable account"}</button>}
      <button className="danger" onClick={() => setAction({ field:"sessions", value:"" })}>Revoke sessions</button>
    </div>
    {action && <Confirm request={{ action: action.field === "role" ? "change_role" : action.field === "status" ? "change_status" : "revoke_sessions", target_id: id, ...(action.field === "sessions" ? {} : { value: action.value }) }} apply={apply} close={() => setAction(undefined)} />}
  </>;
}

function Confirm({ request, apply, close }: { request: StepUpRequest; apply: (proof: Proof) => Promise<void>; close: () => void }) {
  const [busy, setBusy] = useState(false);
  return <Modal title="Confirm account change" close={close} dismissible={!busy}>
    <p className="muted">Existing sessions for this account will lose access if the change succeeds.</p>
    <Reauth request={request} submit={apply} cancel={close} onBusyChange={setBusy} />
  </Modal>;
}
