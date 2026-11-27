import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:http";
import { setTimeout as delay } from "node:timers/promises";
import { test } from "node:test";
import { chromium } from "playwright-core";

const fakeToken = "fixture.signed.token";
const safeUser = { id: "fixture", email: "test@example.org", full_name: "Test", email_verified: true, role: "Customer" };

async function listen(server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return server.address().port;
}

test("Next.js keeps the session in an HttpOnly cookie and checks the Origin", { timeout: 35_000 }, async () => {
  let calls = 0, active = false;
  const api = createServer((request, response) => {
    calls++;
    const json = (value) => {
      response.writeHead(200, { "Content-Type": "application/json" });
      response.end(JSON.stringify(value));
    };
    if (request.url === "/v1/auth/session/exchange" && request.method === "POST") {
      active = true;
      json({ data: { token: fakeToken, expires_at: Math.floor(Date.now() / 1000) + 900 } });
    } else if (active && request.headers.authorization === `Bearer ${fakeToken}`) {
      if (request.url === "/v1/me") {
        json({ data: { ...safeUser, password_hash: "fixture-excluded-field" } });
      } else if (request.url === "/v1/auth/logout") {
        active = false;
        response.writeHead(204).end();
      } else {
        response.writeHead(404).end();
      }
    } else {
      response.writeHead(401).end();
    }
  });
  const upstream = await listen(api);
  const temporary = createServer();
  const port = await listen(temporary);
  await new Promise((resolve) => temporary.close(resolve));
  const web = `http://127.0.0.1:${port}`;
  const child = spawn(process.execPath, ["node_modules/next/dist/bin/next", "start", "-H", "127.0.0.1", "-p", String(port)], {
    env: { ...process.env, APP_ENV: "test", SECUREFIN_WEB_ORIGIN: web, SECUREFIN_API_ORIGIN: `http://127.0.0.1:${upstream}` },
    stdio: ["ignore", "ignore", "inherit"],
  });
  let browser;
  try {
    for (let attempt = 0; attempt < 50; attempt++) {
      if (await fetch(web).then((r) => r.ok, () => false)) break;
      if (child.exitCode !== null) throw new Error("Next.js exited before the browser test");
      await delay(100);
    }
    const proof = { challenge_id: "12345678-1234-1234-1234-123456789012", ticket: "a".repeat(43) };
    for (const method of ["POST", "DELETE"]) {
      const crossSite = await fetch(web + "/api/session", {
        method, headers: { Origin: "https://untrusted.example", "Content-Type": "application/json" },
        body: method === "POST" ? JSON.stringify(proof) : undefined,
      });
      assert.equal(crossSite.status, 403);
    }
    assert.equal(calls, 0);
    browser = await chromium.launch({ channel: "chrome", headless: true });
    const page = await browser.newPage();
    await page.goto(web);
    const exchange = await page.evaluate(async (body) => {
      const result = await fetch("/api/session", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
      });
      return { status: result.status, body: await result.text(), visible: document.cookie };
    }, proof);
    assert.deepEqual(exchange, { status: 204, body: "", visible: "" });
    const [session] = await page.context().cookies(web);
    assert.equal(session.name, "__Host-securefin-session");
    assert.equal(session.value, fakeToken);
    assert.equal(session.httpOnly, true);
    assert.equal(session.secure, true);
    assert.equal(session.sameSite, "Strict");
    assert.equal(session.domain, "127.0.0.1");
    assert.equal(session.path, "/");
    const result = await page.evaluate(async () => (await fetch("/api/session")).json());
    assert.deepEqual(result, { data: safeUser });
    assert.equal(await page.evaluate(async () => (await fetch("/api/session", { method: "DELETE" })).status), 204);
    assert.equal(active, false);
    assert.deepEqual(await page.context().cookies(web), []);
    assert.equal(await page.evaluate(async () => (await fetch("/api/session")).status), 401);
  } finally {
    await browser?.close();
    if (child.exitCode === null) {
      const exited = once(child, "exit");
      child.kill();
      await exited;
    }
    api.closeAllConnections();
    await new Promise((resolve) => api.close(resolve));
  }
});
