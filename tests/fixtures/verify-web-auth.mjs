import assert from "node:assert/strict";
import { createHmac, randomUUID, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import https from "node:https";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const account = JSON.parse(readFileSync(root + ".secrets/live-email-v2.json", "utf8"));
const ca = readFileSync(root + ".secrets/ingress-ca.pem");
const origin = "https://127.0.0.1:3000", jar = new Map();
const report = [];
function cookie() { return [...jar].map(([key, value]) => `${key}=${value}`).join("; "); }
function request(path, body, overrides = {}) {
  return new Promise((resolve, reject) => {
    const raw = body === undefined ? undefined : JSON.stringify(body);
    const req = https.request(origin + path, { ca, method: raw === undefined ? "GET" : "POST", headers: {
      Origin: origin, Cookie: cookie(), ...(raw === undefined ? {} : { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(raw) }), ...overrides,
    } }, (res) => {
      let content = ""; res.setEncoding("utf8"); res.on("data", (part) => { content += part; });
      res.on("end", () => {
        for (const entry of res.headers["set-cookie"] ?? []) {
          const pair = entry.split(";", 1)[0], index = pair.indexOf("=");
          const name = pair.slice(0, index), value = pair.slice(index + 1);
          if (value) jar.set(name, value); else jar.delete(name);
        }
        resolve({ status: res.statusCode, body: content ? JSON.parse(content) : null, headers: res.headers });
      });
    });
    req.setTimeout(20000, () => req.destroy(new Error("Acceptance request timed out")));
    req.on("error", reject); req.end(raw);
  });
}
async function check(name, path, expected, body, overrides) {
  const response = await request(path, body, overrides);
  assert.equal(response.status, expected, name);
  report.push({ check: name, status: response.status });
  return response;
}
function totp(uri) {
  const secret = new URL(uri).searchParams.get("secret");
  assert.ok(secret);
  const bits = [...secret.replace(/=+$/, "").toUpperCase()].map((c) => {
    const value = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c); assert.ok(value >= 0); return value.toString(2).padStart(5, "0");
  }).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)));
  const counter = Buffer.alloc(8); counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const hash = createHmac("sha1", key).update(counter).digest(), offset = hash.at(-1) & 15;
  return String((hash.readUInt32BE(offset) & 0x7fffffff) % 1000000).padStart(6, "0");
}
function protectedCookie(response, name) {
  const value = response.headers["set-cookie"]?.find((entry) => entry.startsWith(name + "="));
  assert.ok(value); for (const flag of ["HttpOnly", "Secure", "SameSite=strict", "Path=/"]) assert.ok(value.includes(flag));
  assert.equal(/;\s*Domain=/i.test(value), false);
}

await check("wrong origin is rejected", "/api/sign-in/password", 403, {}, { Origin: "https://other.invalid" });
await check("a missing transaction cannot reach MFA", "/api/sign-in/mfa", 401, { code: "123456" });
const pending = await check("real password verification creates a restricted transaction", "/api/sign-in/password", 200, { email: account.email, password: account.password });
assert.deepEqual(Object.keys(pending.body.data).sort(), ["purpose", "status"]);
assert.equal(pending.body.data.purpose, "MFA_LOGIN"); protectedCookie(pending, "__Host-securefin-auth");
const pendingCookie = cookie();
await check("a login transaction cannot enroll MFA", "/api/sign-in/enroll-start", 401, {});
const verified = await check("real authenticator code verifies MFA", "/api/sign-in/mfa", 200, { code: totp(account.totp_uri) });
assert.deepEqual(verified.body.data, { status: "MFA_VERIFIED" });
const verifiedCookie = cookie();
await check("the original MFA transaction cannot be reused", "/api/sign-in/mfa", 401, { code: totp(account.totp_uri) }, { Cookie: pendingCookie });
const session = await check("verified proof exchanges for an HttpOnly session", "/api/sign-in/exchange", 200, {}, { Cookie: verifiedCookie });
assert.deepEqual(session.body.data, { status: "AUTHENTICATED" }); protectedCookie(session, "__Host-securefin-session");
const sessionCookie = cookie();
const me = await check("the real session opens the protected identity", "/api/session", 200);
assert.equal(me.body.data.email, account.email);
await check("security summary comes from the current account", "/api/portal/me/security-summary", 200);
const sessions = await check("active sessions include the real current session", "/api/portal/me/sessions", 200);
assert.ok(sessions.body.data.some((entry) => entry.current));
await check("own security activity is readable", "/api/portal/me/security-events", 200);
await check("a customer cannot read the administrator directory", "/api/portal/admin/users", 403);
await check("step-up cannot target another account", "/api/portal/me/step-up", 403,
  { action: "change_password", target_id: randomUUID(), value: "a sufficiently long test password", password: account.password, code: totp(account.totp_uri) });
await check("recovery codes cannot be rotated with a made-up proof", "/api/portal/me/recovery-codes/regenerate", 403,
  { challenge_id: randomUUID(), ticket: randomBytes(32).toString("base64url") });
await check("the verified proof cannot be exchanged twice", "/api/sign-in/exchange", 401, {}, { Cookie: verifiedCookie });
const tampered = sessionCookie.replace(/(session=.{20})(.)/, (_, prefix, value) => prefix + (value === "A" ? "B" : "A"));
await check("a tampered session is rejected", "/api/session", 401, undefined, { Cookie: tampered });
// The session endpoint uses DELETE, so I send it explicitly to really revoke the session on the server.
await new Promise((resolve, reject) => {
  const req = https.request(origin + "/api/session", { ca, method: "DELETE", headers: { Origin: origin, Cookie: sessionCookie } }, (response) => {
    response.resume(); response.on("end", () => { try { assert.equal(response.statusCode, 204); report.push({ check: "real logout revokes the session", status: 204 }); resolve(); } catch (error) { reject(error); } });
  }); req.on("error", reject); req.end();
});
await check("the logged-out session no longer works", "/api/session", 401, undefined, { Cookie: sessionCookie });
console.log(JSON.stringify({ backend: "local PostgreSQL and Redis", transport: "HTTPS with verified local CA", checks: report }, null, 2));
