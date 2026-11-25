import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

export const transactionCookie = "__Host-securefin-auth";
export const cookieOptions = { httpOnly: true, secure: true, sameSite: "strict", path: "/" } as const;
type Purpose = "MFA_LOGIN" | "MFA_ENROLL" | "MFA_VERIFIED";
export type Transaction = { challenge_id: string; ticket: string; purpose: Purpose; expires_at: number };
const purposes = ["MFA_LOGIN", "MFA_ENROLL", "MFA_VERIFIED"];
const uuid = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

function key() {
  const value = process.env.BFF_TRANSACTION_KEY;
  if (!value || !/^[0-9a-f]{64}$/i.test(value)) throw new Error("Authentication transaction key unavailable");
  return Buffer.from(value, "hex");
}
function context() { return Buffer.from(transactionCookie + ":v1:" + process.env.SECUREFIN_WEB_ORIGIN); }
export function validProof(value: unknown): boolean {
  if (!value || typeof value !== "object") return false;
  const data = value as Record<string, unknown>;
  return typeof data.challenge_id === "string" && uuid.test(data.challenge_id) && typeof data.ticket === "string" && /^[A-Za-z0-9_-]{43}$/.test(data.ticket);
}
export function seal(proof: { challenge_id: string; ticket: string }, purpose: Purpose) {
  if (!validProof(proof) || !purposes.includes(purpose)) throw new Error("Invalid authentication transaction");
  const age = purpose === "MFA_VERIFIED" ? 60 : 300;
  const value: Transaction = { challenge_id: proof.challenge_id, ticket: proof.ticket, purpose, expires_at: Math.floor(Date.now() / 1000) + age };
  const iv = randomBytes(12), cipher = createCipheriv("aes-256-gcm", key(), iv);
  cipher.setAAD(context());
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(value)), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString("base64url");
}
export function open(value: string | undefined): Transaction | null {
  if (!value || value.length > 2048 || !/^[A-Za-z0-9_-]+$/.test(value)) return null;
  try {
    const bytes = Buffer.from(value, "base64url");
    if (bytes.length < 29) return null;
    const decipher = createDecipheriv("aes-256-gcm", key(), bytes.subarray(0, 12));
    decipher.setAAD(context()); decipher.setAuthTag(bytes.subarray(12, 28));
    const result = JSON.parse(Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]).toString());
    const now = Math.floor(Date.now() / 1000);
    if (!validProof(result) || !purposes.includes(result.purpose) || !Number.isSafeInteger(result.expires_at) ||
        result.expires_at <= now || result.expires_at > now + (result.purpose === "MFA_VERIFIED" ? 60 : 300)) return null;
    return result;
  } catch { return null; }
}
