// Admin console API client. Talks only to /admin/v1/*, mirroring the auth/CSRF model the server
// enforces: session cookie (pathward_session, HttpOnly, sent automatically with same-origin), and a
// CSRF double-submit (X-CSRF-Token echoed from the non-HttpOnly `csrf` cookie) on mutations.
import { browser } from '$app/environment';
import { base } from '$app/paths';
import { goto } from '$app/navigation';
import type { OktaLifecycleProjection } from './types';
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
	const headers = buildHeaders(method, body !== undefined, csrf);
	// Every mutation gets one client-generated identity, which remains stable for the
	// lifetime of this request even if the transport is retried by the browser.
	if (method !== 'GET' && method !== 'HEAD') {
		headers['Idempotency-Key'] = globalThis.crypto.randomUUID();
	}
	const resp = await fetch(API + path, {
		method,
		headers,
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


/** Version-fenced governance policy command for the admin surface. */
export function oktaPolicy(
	tenant: string,
	integration: string,
	expected_revision: number,
	command: Record<string, unknown>
): Promise<unknown> {
	return api.post<unknown>(
		`/okta/${encodeURIComponent(tenant)}/${encodeURIComponent(integration)}/governance/policy`,
		{ expected_revision, command }
	);
}
export type OktaLifecycleOp = 'status' | 'pause' | 'drain' | 'disable' | 'resolve_references' | 'reenroll';
export function oktaLifecycle(
	tenant: string,
	integration: string,
	input: { expected_revision: number; command: Record<string, unknown> }
): Promise<OktaLifecycleProjection> {
	return api.post<OktaLifecycleProjection>(
		`/okta/${encodeURIComponent(tenant)}/${encodeURIComponent(integration)}/lifecycle`,
		input
	);
}



export type WriteOperation = 'preview' | 'confirm' | 'reconcile';
export interface WriteCommand {
	expected_revision: number;
	command: {
		op: WriteOperation;
		kind: 'app' | 'group';
		id: string;
		upstream_id: string;
		preview_id?: string;
	};
}

/** Exact-edge write-back command. Callers must issue preview and retain its immutable preview_id. */
export function oktaWrites(
	tenant: string,
	integration: string,
	input: WriteCommand
): Promise<Record<string, unknown>> {
	return api.post<Record<string, unknown>>(
		`/okta/${encodeURIComponent(tenant)}/${encodeURIComponent(integration)}/governance/writes`,
		input
	);
}
