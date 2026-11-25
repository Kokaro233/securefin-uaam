import { NextResponse } from "next/server";

export const noStore = { "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff" };
export const cookieName = "__Host-securefin-session";

export function trustedOrigin(value: string | undefined) {
  if (!value) return null;
  try {
    const url = new URL(value);
    const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    const local = ["local", "test"].includes(process.env.APP_ENV ?? "");
    return value === url.origin && (url.protocol === "https:" || (local && loopback && url.protocol === "http:"))
      ? url.origin : null;
  } catch { return null; }
}

export function sameOrigin(request: Request) {
  const origin = trustedOrigin(process.env.SECUREFIN_WEB_ORIGIN);
  return origin !== null && request.headers.get("origin") === origin;
}

export function reject(status: number) {
  return NextResponse.json({ error: { status } }, { status, headers: noStore });
}

export async function readJson(request: Request, limit = 4096): Promise<unknown> {
  if (request.headers.get("content-type")?.split(";")[0].trim().toLowerCase() !== "application/json") return null;
  const reader = request.body?.getReader();
  if (!reader) return null;
  const decoder = new TextDecoder();
  let size = 0, text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > limit) { await reader.cancel(); return null; }
      text += decoder.decode(value, { stream: true });
    }
    return JSON.parse(text + decoder.decode());
  } catch { return null; }
  finally { reader.releaseLock(); }
}

export async function gateway(path: string, init: RequestInit = {}) {
  const origin = trustedOrigin(process.env.SECUREFIN_API_ORIGIN);
  if (!origin) throw new Error("SecureFin API origin is unavailable");
  const headers = new Headers(init.headers);
  headers.delete("x-securefin-service-key");
  if (process.env.INGRESS_SERVICE_KEY) headers.set("x-securefin-service-key", process.env.INGRESS_SERVICE_KEY);
  return fetch(origin + path, { ...init, headers, cache: "no-store", redirect: "error", signal: AbortSignal.timeout(8000) });
}

export function upstreamError(upstream: Response) {
  const status = [400, 401, 403, 404, 409, 413, 415, 422, 429].includes(upstream.status) ? upstream.status : 503;
  const headers: Record<string, string> = { ...noStore };
  const id = upstream.headers.get("x-request-id"), retry = upstream.headers.get("retry-after");
  if (id && /^[0-9a-f-]{36}$/i.test(id)) headers["X-Request-ID"] = id;
  if (retry && /^\d{1,6}$/.test(retry)) headers["Retry-After"] = retry;
  return NextResponse.json({ error: { status, ...(headers["X-Request-ID"] && { request_id: id }) } }, { status, headers });
}

export async function forward(path: string, init: RequestInit) {
  try {
    const upstream = await gateway(path, init);
    if (!upstream.ok) {
      return upstreamError(upstream);
    }
    if (upstream.status === 204) return new NextResponse(null, { status: 204, headers: noStore });
    return NextResponse.json(await upstream.json(), { status: upstream.status, headers: noStore });
  } catch { return reject(503); }
}
