import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";

const root = fileURLToPath(new URL("../", import.meta.url));
const ca = resolve(root, ".secrets/ingress-ca.pem");
if (!existsSync(ca)) throw new Error("Prepare the local ingress certificate first.");
const child = spawn(process.execPath, ["node_modules/next/dist/bin/next", "dev", "--hostname", "127.0.0.1", "--port", "3000"], {
  cwd: resolve(root, "apps/web"), stdio: "inherit", env: { ...process.env, NODE_EXTRA_CA_CERTS: ca },
});
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => child.kill(signal));
child.on("exit", (code) => { process.exitCode = code ?? 1; });
