export type Dialogue = { id: string; title: string; body: string; anchor: string; action: string; kind: "read" | "act" | "end" };
export type Scene = { id: string; step?: number; dialogues: Dialogue[] };

export const registration: Scene = { id: "register", dialogues: [
  { id: "register-help", title: "Let's get started!", body: "First, enter your name and email. Next, verify your email, then set up your password and authenticator.", anchor: "register.form", action: "G03", kind: "act" },
] };

export const signIn: Scene = { id: "sign-in", step: 1, dialogues: [
  { id: "01A", title: "Hi, I'm Cipher!", body: "I'm your personal security guide. I'll show you around and help you understand how we protect your account.", anchor: "brand.logo", action: "G02", kind: "read" },
  { id: "01B", title: "Let's start with your password.", body: "We verify your password on the server. But a password alone isn't enough — that's why we use multi-factor authentication (MFA).", anchor: "login.password", action: "G03", kind: "read" },
  { id: "01C", title: "Ready to sign in?", body: "Enter your email and password, then click Sign in securely. I'll meet you at the next security check.", anchor: "login.submit", action: "G03", kind: "act" },
] };
export const mfa: Scene = { id: "mfa", step: 2, dialogues: [
  { id: "02A", title: "One more check.", body: "Your password checks out! This six-digit code is called a time-based one-time password (TOTP). It changes regularly to help keep your login safe.", anchor: "mfa.code", action: "G03", kind: "read" },
  { id: "02B", title: "Let's verify it's you.", body: "Even if someone knows your password, they still need a valid second factor. Open your authenticator app, enter the code and click Verify securely.", anchor: "mfa.submit", action: "G07", kind: "act" },
] };
