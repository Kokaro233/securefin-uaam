import type { Scene } from "./dialogues";

export const customerScene: Scene = { id: "customer", step: 3, dialogues: [
  { id: "03A", title: "You're in!", body: "See the Customer label? We use role-based access control (RBAC) to determine what you can access based on your assigned role.", anchor: "customer.role", action: "G03", kind: "read" },
  { id: "03B", title: "Your data stays yours.", body: "We also check who owns the account data. Other customers can't simply access your private information.", anchor: "customer.account-summary", action: "G07", kind: "read" },
  { id: "03C", title: "Let's check your protection.", body: "Click Manage security to see the different ways you can protect and manage access to your account.", anchor: "customer.manage-security", action: "G03", kind: "act" },
] };

export const methodsScene: Scene = { id: "security-methods", step: 4, dialogues: [
  { id: "04A", title: "More than one layer.", body: "See these security settings? We use defence in depth, so your account doesn't depend on just one security measure.", anchor: "security.methods", action: "G07", kind: "read" },
  { id: "04B", title: "A backup when you need it.", body: "If you lose your authenticator, recovery codes give you another way to verify your identity without simply bypassing security.", anchor: "security.recovery-codes", action: "G03", kind: "read" },
  { id: "04C", title: "Where are you signed in?", body: "Your account can have multiple active sessions. Open Active Sessions and I'll show you how to control them.", anchor: "security.tab.sessions", action: "G03", kind: "act" },
] };
export const sessionsScene: Scene = { id: "security-sessions", step: 5, dialogues: [
  { id: "05A", title: "A session is more than a login.", body: "Each sign-in has its own session. We check your JWT and its session status in Redis whenever you request protected resources.", anchor: "sessions.list", action: "G03", kind: "read" },
  { id: "05B", title: "Don't recognise a session?", body: "You can revoke another session here. Session revocation stops that session from accessing your account, even if its token hasn't expired. Review the session before confirming.", anchor: "sessions.list", action: "G07", kind: "act" },
] };
export const activityScene: Scene = { id: "security-activity", step: 7, dialogues: [
  { id: "07A", title: "Your security history.", body: "See these security events? They're part of your audit trail, helping you understand what happened to your account and when.", anchor: "activity.timeline", action: "G03", kind: "read" },
  { id: "07B", title: "A record you can trust.", body: "These are your own security records. You can review the details, but you can't edit or delete them. That helps keep your security history reliable.", anchor: "activity.timeline", action: "G07", kind: "end" },
] };
