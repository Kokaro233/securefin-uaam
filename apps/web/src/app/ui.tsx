import Link from "next/link";
import type { ReactNode } from "react";

export function Brand() {
  return <Link className="brand" href="/"><span className="mark" aria-hidden="true" />SecureFin</Link>;
}

export function AuthFrame({ children }: { children: ReactNode }) {
  return <div className="auth-layout">
    <aside className="auth-intro"><Brand /><h2>Secure access to your account</h2><p>SecureFin demonstration environment</p></aside>
    <main id="main" className="auth-main"><div className="auth-form stack">{children}</div></main>
  </div>;
}

export function Shell({ workspace, links, children }: { workspace: string; links: [string, string][]; children: ReactNode }) {
  return <div className="shell">
    <aside className="sidebar"><Brand /><nav aria-label={workspace}>
      {links.map(([href, label]) => <Link key={href} href={href}>{label}</Link>)}
    </nav></aside>
    <main id="main" className="shell-main"><header><span className="badge">{workspace}</span></header>{children}</main>
  </div>;
}
