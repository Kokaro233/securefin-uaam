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

await check("incorrect password remains a generic login rejection", "/api/sign-in/password", 401, {email:account.email,password:"incorrect-fixture-password"});
await check("real first factor", "/api/sign-in/password",200,{email:account.email,password:account.password});
await check("real MFA", "/api/sign-in/mfa",200,{code:totp(account.totp_uri)});
await check("real session", "/api/sign-in/exchange",200,{});
const before=await check("normal context", "/api/experience",200);
await check("enter demo", "/api/experience",200,{action:"demo"});
const customer=await check("demo customer context", "/api/experience",200);
assert.equal(customer.body.data.person.full_name,"Nat");
await check("sample customer balance", "/api/portal/me/demo-account",200);
const staff=customer.body.data.actors.find(x=>x.full_name==="Ethan");
const admin=customer.body.data.actors.find(x=>x.full_name==="Belle");
await check("switch to Ethan", "/api/experience",200,{action:"switch",actor_id:staff.id});
const staffContext=await check("staff context", "/api/experience",200);
assert.equal(staffContext.body.data.person.role,"Support_Staff");
await check("staff customer lookup", "/api/portal/staff/customers/CUS-1001",200);
await check("staff cannot list administrators", "/api/portal/admin/users",403);
await check("switch to Belle", "/api/experience",200,{action:"switch",actor_id:admin.id});
const adminContext=await check("administrator context", "/api/experience",200);
assert.equal(adminContext.body.data.person.role,"System_Admin");
const users=await check("scoped demo directory", "/api/portal/admin/users",200);
assert.equal(users.body.total,5);
await check("scoped audit log", "/api/portal/admin/audit-events",200);
await check("return to normal", "/api/experience",200,{action:"normal"});
const after=await check("original real account unchanged", "/api/experience",200);
assert.equal(after.body.data.person.id,before.body.data.person.id);
assert.equal(after.body.data.person.role,before.body.data.person.role);
await check("real customer still denied admin access", "/api/portal/admin/users",403);
console.log(JSON.stringify({transport:"verified local HTTPS",checks:report},null,2));
