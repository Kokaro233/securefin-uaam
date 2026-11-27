"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState, useSyncExternalStore, type ReactNode } from "react";
import { useTourAnchor } from "./cipher/cipher";
import { Modal } from "./modal";

export function Brand() {
  const anchor = useTourAnchor<HTMLAnchorElement>("brand.logo");
  return <Link ref={anchor} className="brand" href="/" aria-label="SecureFin home"><span className="brand-symbol" aria-hidden="true" /><span>SECUREFIN</span></Link>;
}

export function HeaderDivider() {
  return <div className="header-divider" aria-hidden="true"><span /><i /><span /></div>;
}

const subscribe = () => () => {};
function AuthHeader({ profile }: { profile?: ReactNode }) {
  const [help, setHelp] = useState<"Security" | "Support">();
  const secure = useSyncExternalStore(subscribe, () => location.protocol === "https:", () => false);
  return <><header className="topbar"><Brand /><HeaderDivider /><nav className="header-links" aria-label="Information">
    <button className="header-link" onClick={() => setHelp("Security")}>Security</button><button className="header-link" onClick={() => setHelp("Support")}>Support</button>
    <span className="connection-status"><svg viewBox="0 0 24 24" width="17" height="17" aria-hidden="true"><path d="M7 10V7a5 5 0 0 1 10 0v3M5 10h14v11H5zM12 14v3" /></svg>{secure ? "Secure connection" : "Local preview"}</span>
  </nav>{profile}</header>
    {help && <Modal title={help} close={() => setHelp(undefined)}>{help === "Security" ?
      <p>Password verification, multi-factor authentication and session controls protect account access.</p> :
      <div className="stack"><Link href="/forgot-password" onClick={() => setHelp(undefined)}>Reset a forgotten password</Link><Link href="/login" onClick={() => setHelp(undefined)}>Sign in with an authenticator or recovery code</Link></div>}
      <div className="actions"><button onClick={() => setHelp(undefined)}>Close</button></div></Modal>}
  </>;
}

export function AuthFrame({ children, flow }: { children: ReactNode; flow?: string }) {
  return <div className="auth-layout">
    <AuthHeader />
    <main id="main" className="auth-main" data-route={flow}><div className="auth-form stack">{children}</div></main>
    <footer className="auth-footer">SecureFin · User Authentication &amp; Authorisation</footer>
  </div>;
}

export function Shell({ workspace, links, children, account, footer }: { workspace: string; links: [string, string][]; children: ReactNode; account?: ReactNode; footer?: ReactNode }) {
  const path = usePathname();
  const [menu, setMenu] = useState(false);
  function navigation() {
    return <nav aria-label={workspace}>{links.map(([href, label]) => <Link key={href} href={href} onClick={() => setMenu(false)}
      aria-current={(path === href || path.startsWith(href + "/")) ? "page" : undefined}>{label}</Link>)}</nav>;
  }
  return <div className="shell">
    <AuthHeader profile={account} />
    <aside className="sidebar">{navigation()}{footer}</aside>
    <main id="main" className="shell-main"><div className="mobile-navigation"><button className="secondary" onClick={() => setMenu(true)}>☰ {workspace}</button></div>{children}</main>
    {menu && <Modal title={workspace} close={() => setMenu(false)}><div className="drawer-navigation">{navigation()}</div>{footer}</Modal>}
  </div>;
}
