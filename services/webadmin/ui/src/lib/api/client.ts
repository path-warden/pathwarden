// Admin console API client. Talks only to /admin/v1/*, mirroring the auth/CSRF model the server
// enforces: session cookie (pathward_session, HttpOnly, sent automatically with same-origin), and a
// CSRF double-submit (X-CSRF-Token echoed from the non-HttpOnly `csrf` cookie) on mutations.
import { browser } from '$app/environment';
import { base } from '$app/paths';
import { goto } from '$app/navigation';
import { buildHeaders, cookie } from './util';

const API = '/admin/v1';

/** Thrown on 401/403 so callers can route to login / the insufficient-privileges screen. */
export class AuthError extends Error {
	status: number;
	constructor(status: number) {
		super('auth');
		this.name = 'AuthError';
		this.status = status;
	}
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
	const csrf = browser ? cookie('csrf', document.cookie) : undefined;
	const resp = await fetch(API + path, {
		method,
		headers: buildHeaders(method, body !== undefined, csrf),
		body: body !== undefined ? JSON.stringify(body) : undefined,
		credentials: 'same-origin'
	});
	if (resp.status === 401) throw new AuthError(401);
	if (resp.status === 403) throw new AuthError(403);
	const text = await resp.text();
	const data = text ? JSON.parse(text) : null;
	if (!resp.ok) throw new Error((data && data.error) || resp.statusText);
	return data as T;
}

export const api = {
	get: <T>(path: string) => request<T>('GET', path),
	post: <T>(path: string, body?: unknown) => request<T>('POST', path, body ?? {}),
	put: <T>(path: string, body?: unknown) => request<T>('PUT', path, body ?? {}),
	del: <T>(path: string) => request<T>('DELETE', path)
};

/** Whoami + CSRF bootstrap: GET /admin/v1/session sets the `csrf` cookie the client echoes. */
export interface Session {
	username: string;
	roles?: string[];
}
export function getSession(): Promise<Session> {
	return api.get<Session>('/session');
}

/** Route a caught error: 401 → login, 403 → bubble for the privileges screen. */
export async function handleAuthError(e: unknown): Promise<void> {
	if (e instanceof AuthError && e.status === 401) {
		await goto(`${base}/login`);
	}
}
