export class ApiError extends Error {
  constructor(readonly status: number, readonly retryAfter?: number, readonly requestId?: string) { super(`Request failed (${status})`); }
}

export async function api<T>(path: string, method = "GET", body?: object): Promise<T> {
  const response = await fetch(path, {
    method, cache: "no-store",
    ...(body && { headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }),
  });
  if (!response.ok) {
    if (response.status === 401 && (path.startsWith("/api/portal/") || (path === "/api/session" && method === "GET"))) {
      window.dispatchEvent(new Event("securefin:session-ended"));
    }
    const retry = response.headers.get("retry-after"), id = response.headers.get("x-request-id");
    throw new ApiError(response.status, retry && /^\d{1,6}$/.test(retry) ? Number(retry) : undefined,
      id && /^[0-9a-f-]{36}$/i.test(id) ? id : undefined);
  }
  if (response.status === 204) return undefined as T;
  const payload = await response.json();
  return ("page" in payload ? payload : payload.data) as T;
}

export function message(error: unknown) {
  const status = error instanceof ApiError ? error.status : 503;
  if (status === 401) return "That sign-in or verification didn’t work. Try again.";
  if (status === 429) return error instanceof ApiError && error.retryAfter
    ? `Too many attempts. Try again in ${error.retryAfter} seconds.` : "Too many attempts. Try again shortly.";
  if (status === 422) return "Check the fields and try again.";
  if (status === 400) return "That code may be invalid or expired.";
  if (status === 403) return "This action isn’t allowed.";
  if (status === 409) return "This change would leave the account or workspace in an invalid state.";
  return "SecureFin is temporarily unavailable. Try again shortly.";
}
