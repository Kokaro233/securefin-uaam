import assert from "node:assert/strict";
import https from "node:https";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const origin = process.env.WEB_TEST_ORIGIN ?? "https://127.0.0.1:3000";
const production = process.argv.includes("--production");
const ca = readFileSync(root + ".secrets/ingress-ca.pem");
function get(path) {
  return new Promise((resolve, reject) => {
    https.get(origin + path, { ca }, (response) => {
      let body = "";
      response.setEncoding("utf8"); response.on("data", (part) => { body += part; });
      response.on("end", () => resolve({ status: response.statusCode, headers: response.headers, body }));
    }).on("error", reject);
  });
}
const checks = [];
const a = await get("/login"), b = await get("/login");
assert.equal(a.status, 200); assert.equal(b.status, 200);
const csp = a.headers["content-security-policy"], nonce = csp.match(/'nonce-([^']+)'/)?.[1];
assert.ok(nonce); assert.notEqual(a.headers["content-security-policy"], b.headers["content-security-policy"]);
assert.match(csp, /frame-ancestors 'none'/); assert.match(csp, /object-src 'none'/);
assert.equal(a.headers["x-frame-options"], "DENY");
assert.equal(a.headers["x-content-type-options"], "nosniff");
assert.equal(a.headers["referrer-policy"], "no-referrer");
assert.match(a.headers["cache-control"], /no-store/);
checks.push("Fresh nonce per document, frame protection, output and cache headers");
if (production) {
  const scripts = [...a.body.matchAll(/<script\b([^>]*)>/g)].map((match) => match[1]);
  assert.ok(scripts.length > 0);
  for (const script of scripts) assert.ok(script.includes(`nonce="${nonce}"`), "Every production script needs the response nonce");
  assert.doesNotMatch(csp.split(";").find((part) => part.includes("script-src")), /unsafe-inline|unsafe-eval/);
  checks.push("Production scripts carry the document nonce without inline-script or eval exceptions");
}
const state = await get("/api/sign-in/state");
assert.equal(state.status, 200); assert.deepEqual(JSON.parse(state.body).data, { status: "NONE" });
assert.match(state.headers["cache-control"], /no-store/);
checks.push("Unauthenticated BFF state stays private and returns no proof");
console.log(JSON.stringify({ environment: production ? "production build" : "development", transport: "HTTPS with verified local CA", checks }, null, 2));
