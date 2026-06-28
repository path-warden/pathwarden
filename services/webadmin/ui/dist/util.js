// Pure helpers for the admin console, factored out for unit testing (no DOM/fetch).

/// Parse a cookie value out of a `document.cookie`-style string.
export function cookie(name, cookieString) {
  return (cookieString || "")
    .split(";")
    .map((c) => c.trim().split("="))
    .find(([k]) => k === name)?.[1];
}

/// Whether an HTTP method mutates state (and therefore needs the CSRF header).
export function isMutating(method) {
  return ["POST", "PUT", "DELETE", "PATCH"].includes(method);
}

/// Build the request headers for an API call, including content-type and the CSRF token on mutations.
export function buildHeaders(method, hasBody, csrfToken) {
  const headers = {};
  if (hasBody) headers["content-type"] = "application/json";
  if (isMutating(method)) headers["x-csrf-token"] = csrfToken || "";
  return headers;
}

/// Resolve the active route from a location hash, falling back to "dashboard".
export function currentRoute(hash, known) {
  const h = (hash || "").replace(/^#\/?/, "");
  return known.includes(h) ? h : "dashboard";
}

/// Format a unix-seconds timestamp as `YYYY-MM-DD HH:MM:SS` (or em dash when absent).
export function tsfmt(unix) {
  if (!unix) return "—";
  return new Date(unix * 1000).toISOString().replace("T", " ").slice(0, 19);
}
