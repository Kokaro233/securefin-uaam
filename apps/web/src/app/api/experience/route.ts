import { NextRequest, NextResponse } from "next/server";
import { cookieName, gateway, noStore, readJson, reject, sameOrigin, upstreamError } from "../../gateway";
import { demoCookie, experienceCookie } from "../../experience-state";
import { cookieOptions } from "../../auth-transaction";

export async function GET(request: NextRequest) {
  const token = request.cookies.get(cookieName)?.value;
  if (!token) return reject(401);
  try {
    const child = request.cookies.get(demoCookie)?.value;
    if (!child && request.cookies.get(experienceCookie)?.value === "demo") return reject(401);
    const headers = { Authorization: `Bearer ${token}`, ...(child && { "x-securefin-demo-session": child }) };
    if (child) {
      const result = await gateway("/v1/demo/context", { headers });
      if (!result.ok) return upstreamError(result);
      const { data } = await result.json();
      return NextResponse.json({ data: { ...data, choose: false } }, { headers: noStore });
    }
    const [identity, permissions] = await Promise.all([gateway("/v1/me", { headers }), gateway("/v1/me/permissions", { headers })]);
    if (!identity.ok) return upstreamError(identity);
    if (!permissions.ok) return upstreamError(permissions);
    const { data: person } = await identity.json(), { data: access } = await permissions.json();
    return NextResponse.json({ data: { mode: "normal", context_id: person.id, person, permissions: access.permissions,
      actors: [], real_name: person.full_name, choose: !request.cookies.has(experienceCookie) } }, { headers: noStore });
  } catch { return reject(503); }
}

export async function POST(request: NextRequest) {
  if (!sameOrigin(request)) return reject(403);
  const token = request.cookies.get(cookieName)?.value;
  if (!token) return reject(401);
  const body = await readJson(request);
  if (!body || typeof body !== "object" || Array.isArray(body)) return reject(422);
  const fields = body as Record<string, unknown>, action = fields.action;
  if (!["normal", "demo", "switch"].includes(String(action)) || Object.keys(fields).some((key) => !["action", "actor_id"].includes(key))) return reject(422);
  if ((action === "switch" && (typeof fields.actor_id !== "string" || !/^[0-9a-f-]{36}$/i.test(fields.actor_id))) || (action !== "switch" && "actor_id" in fields)) return reject(422);
  const child = request.cookies.get(demoCookie)?.value;
  const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json", ...(child && { "x-securefin-demo-session": child }) };
  try {
    if (action === "normal") {
      const real = await gateway("/v1/me", { headers: { Authorization: `Bearer ${token}` } });
      if (!real.ok) return upstreamError(real);
      if (child) {
        const result = await gateway("/v1/demo/exit", { method: "POST", headers, body: "{}" });
        if (!result.ok && result.status !== 401) return upstreamError(result);
      }
      const response = NextResponse.json({ data: { status: "CHANGED" } }, { headers: noStore });
      response.cookies.set(demoCookie, "", { ...cookieOptions, maxAge: 0 });
      response.cookies.set(experienceCookie, "normal", { ...cookieOptions, maxAge: 900 });
      return response;
    }
    if (action === "switch" && !child) return reject(401);
    const result = await gateway(action === "demo" ? "/v1/demo/enter" : "/v1/demo/switch",
      { method: "POST", headers, body: JSON.stringify(action === "demo" ? {} : { actor_id: fields.actor_id }) });
    if (!result.ok) return upstreamError(result);
    const { data } = await result.json();
    if (typeof data.token !== "string" || data.token.length > 4096 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(data.token) || !Number.isSafeInteger(data.expires_at)) return reject(503);
    const maxAge = Math.min(900, data.expires_at - Math.floor(Date.now() / 1000));
    if (maxAge <= 0) return reject(401);
    const response = NextResponse.json({ data: { status: "CHANGED" } }, { headers: noStore });
    response.cookies.set(demoCookie, data.token, { ...cookieOptions, maxAge });
    response.cookies.set(experienceCookie, "demo", { ...cookieOptions, maxAge: 86400 });
    return response;
  } catch { return reject(503); }
}
