export type Dialogue = { id: string; title: string; body: string; anchor: string; action: string; kind: "read" | "act" | "end" };
export type Scene = { id: string; step?: number; dialogues: Dialogue[]; welcome?: { title: string; body: string } };

export const emailVerification: Scene = { id: "email-verification", welcome: { title: "Check your inbox.", body: "Open your email, enter the six-digit verification code, then set your password. The checks below show which characters your password includes." }, dialogues: [
  { id: "email-help", title: "Check your inbox.", body: "Open your email, enter the six-digit verification code, then set your password. The checks below show which characters your password includes.", anchor: "email-verify.code", action: "G03", kind: "act" },
] };
export const enrollment: Scene = { id: "enrollment", welcome: { title: "Set up your authenticator.", body: "Scan this QR code with your authenticator app, then enter the app's six-digit code. Only open the manual setup key if needed." }, dialogues: [
  { id: "enrollment-help", title: "Set up your authenticator.", body: "Scan this QR code with your authenticator app, then enter the app's six-digit code. Only open the manual setup key if needed.", anchor: "mfa-setup.qr", action: "G07", kind: "act" },
] };
export const recoverySaved: Scene = { id: "recovery-saved", welcome: { title: "Save your recovery codes.", body: "These are your backup recovery codes. Each one works once. Save them somewhere safe." }, dialogues: [
  { id: "recovery-saved-help", title: "Save your recovery codes.", body: "These are your backup recovery codes. Each one works once. Save them somewhere safe.", anchor: "recovery-codes.notice", action: "G03", kind: "act" },
] };
export const backup: Scene = { id: "recovery-login", welcome: { title: "One more check.", body: "Open the authenticator app you linked earlier and enter the six-digit code for SecureFin. This step does not send an email. If your authenticator is temporarily unavailable, use a saved recovery code." }, dialogues: [
  { id: "recovery-login-help", title: "Use your backup code.", body: "Enter one of your saved recovery codes. Once accepted, that code can't be used again.", anchor: "mfa.code", action: "G07", kind: "act" },
] };
export const authSuccess: Scene = { id: "auth-success", welcome: { title: "You're verified!", body: "Verification passed! Click Continue to open your workspace." }, dialogues: [
  { id: "auth-success-help", title: "You're verified!", body: "Verification passed! Click Continue to open your workspace.", anchor: "mfa.continue", action: "G05", kind: "act" },
] };

export const registration: Scene = { id: "register", dialogues: [
  { id: "register-help", title: "Let's get started!", body: "First, enter your name and email. Next, verify your email, then set up your password and authenticator.", anchor: "register.form", action: "G03", kind: "act" },
] };

export const signIn: Scene = { id: "sign-in", step: 1, dialogues: [
  { id: "01A", title: "Hi, I'm Cipher!", body: "I'm your personal security guide. I'll show you around and help you understand how we protect your account.", anchor: "brand.logo", action: "G02", kind: "read" },
  { id: "01B", title: "Let's start with your password.", body: "We verify your password on the server. But a password alone isn't enough — that's why we use multi-factor authentication (MFA).", anchor: "login.password", action: "G03", kind: "read" },
  { id: "01C", title: "Ready to sign in?", body: "Enter your email and password, then click Sign in securely. I'll meet you at the next security check.", anchor: "login.submit", action: "G03", kind: "act" },
] };
export const mfa: Scene = { id: "mfa", step: 2, welcome: backup.welcome, dialogues: [
  { id: "02A", title: "One more check.", body: "Your password checks out! This six-digit code is called a time-based one-time password (TOTP). It changes regularly to help keep your login safe.", anchor: "mfa.code", action: "G03", kind: "read" },
  { id: "02B", title: "Let's verify it's you.", body: "Even if someone knows your password, they still need a valid second factor. Open your authenticator app, enter the code and click Verify securely.", anchor: "mfa.submit", action: "G07", kind: "act" },
] };
