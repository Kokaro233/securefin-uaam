const ownReads = new Set(["permissions","demo-account","security-summary","sessions","security-events"]);
const jti = /^[A-Za-z0-9_-]{43}$/;
const uuid = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

export function target(method: string, path: string[]) {
  const [section, resource, id, action, extra] = path;
  if (section === "staff" && method === "GET" && resource === "customers") {
    if (path.length === 2) return "/v1/staff/customers";
    if (path.length === 3 && (uuid.test(id) || /^CUS-[0-9]{4}$/.test(id))) return "/v1/staff/customers/" + id;
  }
  if (section === "admin") {
    if (method === "GET" && path.length === 2 && ["users","audit-events"].includes(resource)) return "/v1/admin/" + resource;
    if (method === "GET" && resource === "audit-events" && path.length === 3 && uuid.test(id)) return "/v1/admin/audit-events/" + id;
    if (resource !== "users" || !uuid.test(id)) return null;
    const base = "/v1/admin/users/" + id;
    if (method === "GET" && path.length === 3) return base;
    if (method === "PATCH" && path.length === 4 && ["role","status"].includes(action)) return base + "/" + action;
    if (method === "POST" && path.length === 5 && action === "sessions" && extra === "revoke") return base + "/sessions/revoke";
    return null;
  }
  if (section !== "me") return null;
  if (method === "GET" && path.length === 2 && ownReads.has(resource)) return "/v1/me/" + resource;
  if (method === "DELETE" && resource === "sessions") {
    if (path.length === 2) return "/v1/me/sessions";
    if (path.length === 3 && jti.test(id)) return "/v1/me/sessions/" + id;
  }
  if (method === "POST" && path.length === 2 && ["change-password", "step-up"].includes(resource)) return "/v1/me/" + resource;
  if (method === "POST" && path.length === 3 && resource === "recovery-codes" && id === "regenerate") return "/v1/me/recovery-codes/regenerate";
  if (method === "POST" && path.length === 3 && resource === "google" && id === "unlink") return "/v1/me/google/unlink";
  return null;
}


export function allowedQuery(path: string, input: URLSearchParams) {
  const keys = path === "/v1/admin/users" ? ["page", "size", "email", "role", "status"]
    : path === "/v1/admin/audit-events" ? ["page", "size", "request_id"]
    : path === "/v1/staff/customers" ? ["page", "size"] : [];
  const result = new URLSearchParams();
  for (const key of keys) {
    const value = input.get(key);
    if (value !== null) result.set(key, value);
  }
  return result;
}
