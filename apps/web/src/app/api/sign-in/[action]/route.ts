import { NextRequest, NextResponse } from "next/server";
import { cookieName, gateway, noStore, readJson, reject, sameOrigin, upstreamError } from "../../../gateway";
import { cookieOptions, open, seal, transactionCookie, validProof } from "../../../auth-transaction";

import { demoCookie, experienceCookie } from "../../../experience-state";

function json(data: object) { return NextResponse.json({ data }, { headers: noStore }); }
function clear(response: NextResponse) { response.cookies.set(transactionCookie, "", { ...cookieOptions, maxAge: 0 }); return response; }
async function send(path: string, body: object) {
  return gateway(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
}

export async function GET(request: NextRequest, { params }: RouteContext<"/api/sign-in/[action]">) {
  if ((await params).action !== "state") return reject(404);
  const transaction = open(request.cookies.get(transactionCookie)?.value);
  if (!transaction) return json({ status: "NONE" });
  return json({ status: transaction.purpose === "MFA_VERIFIED" ? "MFA_VERIFIED" : "MFA_PENDING", purpose: transaction.purpose });
}

export async function POST(request: NextRequest, { params }: RouteContext<"/api/sign-in/[action]">) {
  if (!sameOrigin(request)) return reject(403);
  const action = (await params).action;
  if (action === "cancel") return clear(json({ status: "CANCELLED" }));
  if (!["password", "enroll-start", "enroll-confirm", "mfa", "recovery", "exchange"].includes(action)) return reject(404);
  const body = await readJson(request);
  if (!body || typeof body !== "object" || Array.isArray(body)) return reject(422);
  const fields = body as Record<string, unknown>;
  try {
    if (action === "password") {
      if (Object.keys(fields).some((name) => !["email", "password"].includes(name))) return reject(422);
      // I check the configuration first, so a setup problem doesn't use up a real sign-in attempt.
      if (!/^[0-9a-f]{64}$/i.test(process.env.BFF_TRANSACTION_KEY ?? "")) return reject(503);
      const response = await send("/v1/auth/login/password", fields);
      if (!response.ok) return clear(upstreamError(response));
      const { data } = await response.json();
      if (data.status !== "MFA_PENDING") return clear(json({ status: data.status }));
      if (!validProof(data) || !["MFA_LOGIN", "MFA_ENROLL"].includes(data.purpose)) return clear(reject(503));
      const result = json({ status: "MFA_PENDING", purpose: data.purpose });
      result.cookies.set(transactionCookie, seal(data, data.purpose), { ...cookieOptions, maxAge: 300 });
      return result;
    }
    const transaction = open(request.cookies.get(transactionCookie)?.value);
    if (!transaction) return clear(reject(401));
    const { challenge_id, ticket, purpose } = transaction;
    const verify = action === "enroll-confirm" || action === "mfa" || action === "recovery";
    if (Object.keys(fields).some((name) => name !== "code" || !verify) || (verify && typeof fields.code !== "string")) return reject(422);
    if ((action.startsWith("enroll-") && purpose !== "MFA_ENROLL") ||
        (["mfa", "recovery"].includes(action) && purpose !== "MFA_LOGIN") ||
        (action === "exchange" && purpose !== "MFA_VERIFIED")) return reject(401);
    const paths: Record<string, string> = { "enroll-start": "/v1/mfa/enroll/start", "enroll-confirm": "/v1/mfa/enroll/confirm", mfa: "/v1/auth/login/mfa", recovery: "/v1/mfa/recovery/verify", exchange: "/v1/auth/session/exchange" };
    const response = await send(paths[action], { challenge_id, ticket, ...(verify ? { code: fields.code } : {}) });
    if (!response.ok) return upstreamError(response);
    const { data } = await response.json();
    if (action === "enroll-start") return json({ secret: data.secret, qr_png_base64: data.qr_png_base64 });
    if (action === "enroll-confirm") return clear(json({ status: "MFA_ENROLLED", recovery_codes: data.recovery_codes }));
    if (action === "mfa" || action === "recovery") {
      if (data.status !== "MFA_VERIFIED" || !validProof(data)) return clear(reject(503));
      const result = json({ status: "MFA_VERIFIED" });
      result.cookies.set(transactionCookie, seal(data, "MFA_VERIFIED"), { ...cookieOptions, maxAge: 60 });
      return result;
    }
    const age = Math.min(900, data.expires_at - Math.floor(Date.now() / 1000));
    if (typeof data.token !== "string" || data.token.length > 4096 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(data.token) || !Number.isSafeInteger(data.expires_at) || age <= 0) return clear(reject(503));
    const result = clear(json({ status: "AUTHENTICATED" }));
    result.cookies.set(cookieName, data.token, { ...cookieOptions, maxAge: age });
    result.cookies.set(demoCookie, "", { ...cookieOptions, maxAge: 0 });
    result.cookies.set(experienceCookie, "", { ...cookieOptions, maxAge: 0 });
    return result;
  } catch (error) {
    const cause = error instanceof Error ? error.cause : undefined;
    console.error("Authentication request unavailable", cause && typeof cause === "object" && "code" in cause ? cause.code : error instanceof Error ? error.name : "Error");
    return reject(503);
  }
}
