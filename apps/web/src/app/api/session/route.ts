import { NextRequest, NextResponse } from "next/server";

import { cookieName, gateway as api, noStore, reject as failure, sameOrigin, upstreamError } from "../../gateway";
import { demoCookie, experienceCookie } from "../../experience-state";
const cookie = { httpOnly: true, secure: true, sameSite: "strict", path: "/" } as const;
const jwt = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

async function readProof(request: NextRequest) {
  const reader = request.body?.getReader();
  if (!reader) return null;
  let size = 0, text = "";
  const decoder = new TextDecoder();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > 1024) {
        await reader.cancel();
        return null;
      }
      text += decoder.decode(value, { stream: true });
    }
    const value = JSON.parse(text + decoder.decode());
    if (!value || typeof value !== "object" || Object.keys(value).length !== 2 ||
        typeof value.challenge_id !== "string" ||
        !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value.challenge_id) ||
        typeof value.ticket !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(value.ticket)) return null;
    return { challenge_id: value.challenge_id, ticket: value.ticket };
  } catch {
    return null;
  } finally {
    reader.releaseLock();
  }
}

export async function POST(request: NextRequest) {
  if (!sameOrigin(request)) return failure(403);
  if (request.headers.get("content-type")?.split(";")[0].trim().toLowerCase() !== "application/json") {
    return failure(415);
  }
  const proof = await readProof(request);
  if (!proof) return failure(422);
  try {
    const upstream = await api("/v1/auth/session/exchange", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(proof),
    });
    if (!upstream.ok) return upstreamError(upstream);
    const { data } = await upstream.json();
    const token = data?.token;
    if (typeof token !== "string" || token.length > 4096 || !jwt.test(token) ||
        !Number.isSafeInteger(data.expires_at)) return failure(503);
    const maxAge = Math.min(900, data.expires_at - Math.floor(Date.now() / 1000));
    if (maxAge <= 0) return failure(401);
    const response = new NextResponse(null, { status: 204, headers: noStore });
    response.cookies.set(cookieName, token, { ...cookie, maxAge });
    return response;
  } catch {
    return failure(503);
  }
}

export async function GET(request: NextRequest) {
  const token = request.cookies.get(cookieName)?.value;
  if (!token || !jwt.test(token) || token.length > 4096) return failure(401);
  try {
    const upstream = await api("/v1/me", { headers: { Authorization: `Bearer ${token}` } });
    if (!upstream.ok) return upstreamError(upstream);
    const { data } = await upstream.json();
    const { id, email, full_name, email_verified, role } = data;
    if (typeof id !== "string" || typeof email !== "string" || typeof full_name !== "string" ||
        typeof email_verified !== "boolean" || !["Customer", "Support_Staff", "System_Admin"].includes(role)) return failure(503);
    return NextResponse.json({ data: { id, email, full_name, email_verified, role } }, { headers: noStore });
  } catch {
    return failure(503);
  }
}

export async function DELETE(request: NextRequest) {
  if (!sameOrigin(request)) return failure(403);
  const token = request.cookies.get(cookieName)?.value;
  if (token && token.length <= 4096 && jwt.test(token)) {
    try {
      const upstream = await api("/v1/auth/logout", { method: "POST", headers: { Authorization: `Bearer ${token}` } });
      if (!upstream.ok) return upstreamError(upstream);
    } catch {
      return failure(503);
    }
  }
  const response = new NextResponse(null, { status: 204, headers: noStore });
  response.cookies.set(cookieName, "", { ...cookie, maxAge: 0 });
  response.cookies.set(demoCookie, "", { ...cookie, maxAge: 0 });
  response.cookies.set(experienceCookie, "", { ...cookie, maxAge: 0 });
  return response;
}
