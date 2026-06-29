// Auth client for the SPA-side login/logout/connector flows. These hit the /web auth surface
// (not /admin/v1). Local login is a client fetch (adapter-static has no SSR form actions); on
// success the server sets the HttpOnly pathward_session cookie and returns 204.
import type { LoginConnector } from './types';

export interface LoginResult {
	ok: boolean;
	status: number;
	error?: string;
}

/** POST /web/login {username,password} → 204 (+ Set-Cookie) on success; 401/429/503 {error}. */
export async function login(username: string, password: string): Promise<LoginResult> {
	const resp = await fetch('/web/auth/login', {
		method: 'POST',
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify({ username, password }),
		credentials: 'same-origin'
	});
	if (resp.status === 204) return { ok: true, status: 204 };
	let error = resp.statusText;
	try {
		const data = await resp.json();
		if (data && data.error) error = data.error;
	} catch {
		/* non-JSON body */
	}
	return { ok: false, status: resp.status, error };
}

/** POST /web/logout — revoke session + clear cookie (204). Best-effort. */
export async function logout(): Promise<void> {
	try {
		await fetch('/web/auth/logout', { method: 'POST', credentials: 'same-origin' });
	} catch {
		/* ignore network errors on logout */
	}
}

/** GET /web/auth/connectors — public, secret-free list for SSO sign-in buttons. */
export async function connectors(): Promise<LoginConnector[]> {
	try {
		const resp = await fetch('/web/auth/connectors', { credentials: 'same-origin' });
		if (!resp.ok) return [];
		return (await resp.json()) as LoginConnector[];
	} catch {
		return [];
	}
}
