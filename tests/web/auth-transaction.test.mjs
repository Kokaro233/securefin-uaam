import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { open, seal } from "../../apps/web/src/app/auth-transaction.ts";

process.env.BFF_TRANSACTION_KEY = randomBytes(32).toString("hex");
process.env.SECUREFIN_WEB_ORIGIN = "https://127.0.0.1:3000";
const proof = { challenge_id: randomUUID(), ticket: randomBytes(32).toString("base64url") };

test("the encrypted cookie hides the proof and uses a fresh nonce", () => {
  const first = seal(proof, "MFA_LOGIN"), second = seal(proof, "MFA_LOGIN");
  assert.notEqual(first, second);
  assert.equal(first.includes(proof.ticket), false);
  assert.equal(open(first)?.ticket, proof.ticket);
  assert.equal(open(first)?.purpose, "MFA_LOGIN");
});
test("tampering, truncation and malformed input fail closed", () => {
  const sealed = seal(proof, "MFA_ENROLL");
  const bytes = Buffer.from(sealed, "base64url"); bytes[35] ^= 1;
  for (const candidate of [bytes.toString("base64url"), sealed.slice(10), "invalid", "a".repeat(2049), undefined]) assert.equal(open(candidate), null);
});
test("a cookie is bound to its origin and independent key", () => {
  const sealed = seal(proof, "MFA_LOGIN");
  const origin = process.env.SECUREFIN_WEB_ORIGIN, key = process.env.BFF_TRANSACTION_KEY;
  process.env.SECUREFIN_WEB_ORIGIN = "https://other.invalid";
  assert.equal(open(sealed), null);
  process.env.SECUREFIN_WEB_ORIGIN = origin;
  process.env.BFF_TRANSACTION_KEY = randomBytes(32).toString("hex");
  assert.equal(open(sealed), null);
  process.env.BFF_TRANSACTION_KEY = key;
});
test("verified proofs expire after sixty seconds and pending proofs after five minutes", (t) => {
  const now = Date.now(), verified = seal(proof, "MFA_VERIFIED"), pending = seal(proof, "MFA_LOGIN");
  t.mock.method(Date, "now", () => now + 61000);
  assert.equal(open(verified), null); assert.ok(open(pending));
  t.mock.method(Date, "now", () => now + 301000);
  assert.equal(open(pending), null);
});
