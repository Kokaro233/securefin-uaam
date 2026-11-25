import { test } from "node:test";
import assert from "node:assert/strict";
import { target } from "../../apps/web/src/app/portal-path.ts";

const id = "11111111-2222-4333-8444-555555555555";
test("own security operations have explicit method and path allowlists", () => {
  for (const [method, path, route] of [
    ["GET", ["me", "security-summary"], "/v1/me/security-summary"],
    ["POST", ["me", "step-up"], "/v1/me/step-up"],
    ["POST", ["me", "recovery-codes", "regenerate"], "/v1/me/recovery-codes/regenerate"],
    ["POST", ["me", "google", "unlink"], "/v1/me/google/unlink"],
    ["DELETE", ["me", "sessions", "a".repeat(43)], "/v1/me/sessions/" + "a".repeat(43)],
  ]) assert.equal(target(method, path), route);
});
test("the proxy cannot reach arbitrary services, keys or another owner's security routes", () => {
  for (const path of [[], ["health", "ready"], ["me", "password_hash"], ["me", id, "sessions"],
    ["me", "google", "link", "start"], ["me", "sessions", ".."], ["me", "sessions", "a".repeat(43), "extra"],
    ["staff", "customers", "../admin"], ["admin", "users", id, "password"], ["me", "step-up", "extra"]]) {
    for (const method of ["GET", "POST", "PATCH", "DELETE"]) assert.equal(target(method, path), null, method + " " + path.join("/"));
  }
});
test("read routes cannot become writes and sensitive writes cannot become reads", () => {
  assert.equal(target("DELETE", ["me", "security-events"]), null);
  assert.equal(target("GET", ["me", "step-up"]), null);
  assert.equal(target("GET", ["me", "recovery-codes", "regenerate"]), null);
  assert.equal(target("PATCH", ["admin", "users", id, "role"]), "/v1/admin/users/" + id + "/role");
  assert.equal(target("POST", ["admin", "users", id, "role"]), null);
});
