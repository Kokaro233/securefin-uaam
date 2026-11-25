import { spawn } from "node:child_process";
import { existsSync, readFileSync, writeFileSync, appendFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";

const root = fileURLToPath(new URL("../", import.meta.url));
const ca = resolve(root, ".secrets/ingress-ca.pem");
if (!existsSync(ca)) throw new Error("Prepare the local ingress certificate first.");
const local = resolve(root, "apps/web/.env.local");
const config = existsSync(local) ? readFileSync(local, "utf8") : "";
if (!process.env.BFF_TRANSACTION_KEY && !/^BFF_TRANSACTION_KEY=/m.test(config)) {
  appendFileSync(local, `\nBFF_TRANSACTION_KEY=${randomBytes(32).toString("hex")}\n`, { mode: 0o600 });
}
const args = ["node_modules/next/dist/bin/next", "dev", "--hostname", "127.0.0.1", "--port", "3000"];
const env = { ...process.env, NODE_EXTRA_CA_CERTS: ca };
if (process.argv.includes("--https")) {
  const values = Object.fromEntries(readFileSync(resolve(root, ".env.ingress"), "utf8").split("\n").filter((line) => line.includes("=")).map((line) => { const i = line.indexOf("="); return [line.slice(0, i), line.slice(i + 1)]; }));
  for (const [name, value] of [["web-cert.pem", values.INGRESS_CERT_B64], ["web-key.pem", values.INGRESS_PRIVATE_KEY_B64]]) {
    if (!value) throw new Error("Prepare the local ingress certificate first.");
    writeFileSync(resolve(root, ".secrets", name), Buffer.from(value, "base64"), { mode: 0o600 });
  }
  args.push("--experimental-https", "--experimental-https-cert", resolve(root, ".secrets/web-cert.pem"), "--experimental-https-key", resolve(root, ".secrets/web-key.pem"), "--experimental-https-ca", ca);
  env.SECUREFIN_WEB_ORIGIN = "https://127.0.0.1:3000";
}
const child = spawn(process.execPath, args, {
  cwd: resolve(root, "apps/web"), stdio: "inherit", env,
});
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => child.kill(signal));
child.on("exit", (code) => { process.exitCode = code ?? 1; });
