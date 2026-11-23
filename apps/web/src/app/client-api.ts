export class ApiError extends Error {
  constructor(readonly status: number) { super(`Request failed (${status})`); }
}

export async function api<T>(path: string, method = "GET", body?: object): Promise<T> {
  const response = await fetch(path, {
    method, cache: "no-store",
    ...(body && { headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }),
  });
  if (!response.ok) throw new ApiError(response.status);
  if (response.status === 204) return undefined as T;
  const payload = await response.json();
  return ("page" in payload ? payload : payload.data) as T;
}

export function message(error: unknown) {
  const status = error instanceof ApiError ? error.status : 503;
  if (status === 401) return "That sign-in or verification didn’t work. Try again.";
  if (status === 429) return "Too many attempts. Wait a minute and try again.";
  if (status === 422) return "Check the fields and try again.";
  if (status === 400) return "That code may be invalid or expired.";
  if (status === 403) return "This action isn’t allowed.";
  if (status === 409) return "This change would leave the account or workspace in an invalid state.";
  return "SecureFin is temporarily unavailable. Try again shortly.";
}
