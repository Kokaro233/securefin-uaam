export function securityHeaders(nonce: string, development: boolean, url: URL) {
  const headers: Record<string, string> = {
    "Content-Security-Policy": [
      "default-src 'self'",
      `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${development ? " 'unsafe-eval'" : ""}`,
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data: blob:", "font-src 'self'", "connect-src 'self'" + (development ? " ws: wss:" : ""),
      "object-src 'none'", "base-uri 'self'", "form-action 'self'", "frame-ancestors 'none'",
    ].join('; '),
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "private, no-store",
  };
  if (!development && url.protocol === "https:" && !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)) {
    headers["Strict-Transport-Security"] = "max-age=31536000";
  }
  return headers;
}
