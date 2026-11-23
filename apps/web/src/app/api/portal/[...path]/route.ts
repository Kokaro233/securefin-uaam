import type { NextRequest } from "next/server";
import { cookieName, forward, readJson, reject, sameOrigin } from "../../../gateway";

const ownReads = new Set(["permissions","demo-account","security-summary","sessions","security-events"]);
const jti = /^[A-Za-z0-9_-]{43}$/;

function target(method: string, path: string[]) {
  const [section, resource, id] = path;
  if (section !== "me") return null;
  if (method === "GET" && path.length === 2 && ownReads.has(resource)) return "/v1/me/" + resource;
  if (method === "DELETE" && resource === "sessions") {
    if (path.length === 2) return "/v1/me/sessions";
    if (path.length === 3 && jti.test(id)) return "/v1/me/sessions/" + id;
  }
  if (method === "POST" && path.length === 2 && resource === "change-password") return "/v1/me/change-password";
  return null;
}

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
  return forward(path, { method: request.method, headers, body: needsBody ? JSON.stringify(body) : undefined });
}

export { handle as DELETE, handle as GET, handle as POST };
