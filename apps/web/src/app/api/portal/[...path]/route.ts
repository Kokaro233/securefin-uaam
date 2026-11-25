import type { NextRequest } from "next/server";
import { cookieName, forward, readJson, reject, sameOrigin } from "../../../gateway";

import { target } from "../../../portal-path";

async function handle(request: NextRequest, { params }: RouteContext<"/api/portal/[...path]">) {
  if (request.method !== "GET" && !sameOrigin(request)) return reject(403);
  const token = request.cookies.get(cookieName)?.value;
  if (!token || token.length > 4096 || !/^[A-Za-z0-9_.-]+$/.test(token)) return reject(401);
  const path = target(request.method, (await params).path);
  if (!path) return reject(404);
  const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
  const needsBody = request.method === "POST" || request.method === "PATCH";
  const body = needsBody ? await readJson(request) : undefined;
  if (needsBody && (!body || typeof body !== "object" || Array.isArray(body))) return reject(422);
  const query = new URLSearchParams();
  if (request.method === "GET" && ["/v1/staff/customers","/v1/admin/users","/v1/admin/audit-events"].includes(path)) {
    for (const key of ["page","size","request_id"]) {
      const value = request.nextUrl.searchParams.get(key);
      if (value !== null) query.set(key, value);
    }
  }
  return forward(query.size ? path + "?" + query : path, {
    method: request.method, headers, body: needsBody ? JSON.stringify(body) : undefined,
  });
}

export { handle as DELETE, handle as GET, handle as PATCH, handle as POST };
