import { NextRequest, NextResponse } from "next/server";
import { randomBytes } from "node:crypto";
import { securityHeaders } from "./app/security-headers";

export function proxy(request: NextRequest) {
  const nonce = randomBytes(24).toString("base64");
  const headers = securityHeaders(nonce, process.env.NODE_ENV === "development", request.nextUrl);
  const incoming = new Headers(request.headers);
  incoming.set("Content-Security-Policy", headers["Content-Security-Policy"]);
  incoming.set("x-nonce", nonce);
  const response = NextResponse.next({ request: { headers: incoming } });
  for (const [name, value] of Object.entries(headers)) response.headers.set(name, value);
  return response;
}

export const config = { matcher: ["/((?!_next/static|_next/image|assets/|favicon.ico).*)"] };
