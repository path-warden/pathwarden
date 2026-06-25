// API client for the admin console. Sends the session cookie and the CSRF double-submit header,
// and normalizes 401/403 into an AuthError the UI can route on.

const API = "/admin/v1";

export class AuthError extends Error {
  constructor(status) {
    super("auth");
    this.status = status;
  }
}

function cookie(name) {
  return document.cookie
    .split(";")
    .map((c) => c.trim().split("="))
    .find(([k]) => k === name)?.[1];
}

export async function api(method, path, body) {
  const headers = {};
  if (body !== undefined) headers["content-type"] = "application/json";
  if (method !== "GET") headers["x-csrf-token"] = cookie("csrf") || "";
  const resp = await fetch(API + path, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    credentials: "same-origin",
  });
  if (resp.status === 401) throw new AuthError(401);
  if (resp.status === 403) throw new AuthError(403);
  const text = await resp.text();
  const data = text ? JSON.parse(text) : null;
  if (!resp.ok) throw new Error((data && data.error) || resp.statusText);
  return data;
}
