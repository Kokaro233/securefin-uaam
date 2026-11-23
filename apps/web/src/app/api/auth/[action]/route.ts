import { forward, readJson, reject, sameOrigin } from "../../../gateway";

const actions = new Map([
  ["register", "/v1/auth/register"], ["password", "/v1/auth/login/password"],
  ["send-email", "/v1/auth/email-otp/send"], ["verify-email", "/v1/auth/email-otp/verify"],
  ["forgot-password", "/v1/auth/password-reset/request"], ["reset-password", "/v1/auth/password-reset/confirm"],
  ["enroll-start", "/v1/mfa/enroll/start"], ["enroll-confirm", "/v1/mfa/enroll/confirm"],
  ["mfa", "/v1/auth/login/mfa"], ["recovery", "/v1/mfa/recovery/verify"],
]);

export async function POST(request: Request, { params }: RouteContext<"/api/auth/[action]">) {
  if (!sameOrigin(request)) return reject(403);
  const path = actions.get((await params).action);
  if (!path) return reject(404);
  const body = await readJson(request);
  if (!body || typeof body !== "object" || Array.isArray(body)) return reject(422);
  return forward(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
}
