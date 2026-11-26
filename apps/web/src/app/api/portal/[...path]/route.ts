import type { NextRequest } from "next/server";
import { cookieName, forward, readJson, reject, sameOrigin } from "../../../gateway";

import { demoCookie, experienceCookie } from "../../../experience-state";
import { allowedQuery, target } from "../../../portal-path";

async function handle(request: NextRequest, { params }: RouteContext<"/api/portal/[...path]">) {
  if (request.method !== "GET" && !sameOrigin(request)) return reject(403);
  const token = request.cookies.get(cookieName)?.value;
  if (!token || token.length > 4096 || !/^[A-Za-z0-9_.-]+$/.test(token)) return reject(401);
  const path = target(request.method, (await params).path);
  if (!path) return reject(404);
  const demo = request.cookies.get(demoCookie)?.value;
  if (!demo && request.cookies.get(experienceCookie)?.value === "demo") return reject(401);
  const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json", ...(demo && { "x-securefin-demo-session": demo }) };
  const needsBody = request.method === "POST" || request.method === "PATCH";
  const body = needsBody ? await readJson(request) : undefined;
  if (needsBody && (!body || typeof body !== "object" || Array.isArray(body))) return reject(422);
  const query = request.method === "GET" ? allowedQuery(path, request.nextUrl.searchParams) : new URLSearchParams();
  const upstream = demo ? path.replace(/^\/v1\//, "/v1/demo/") : path;
  return forward(query.size ? upstream + "?" + query : upstream, {
    method: request.method, headers, body: needsBody ? JSON.stringify(body) : undefined,
  });
}

export { handle as DELETE, handle as GET, handle as PATCH, handle as POST };
