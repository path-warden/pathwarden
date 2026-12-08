import { browser } from '$app/environment';
import { buildHeaders, cookie } from './util';

// Auth client for the SPA-side login/logout/connector flows. These hit the /web auth surface
// (not /admin/v1). Local login is a client fetch (adapter-static has no SSR form actions); on
// success the server sets the HttpOnly pathward_session cookie and returns 204.
import type { LoginConnector, LoginRoute } from './types';

export interface LoginResult {
	ok: boolean;
	status: number;
	error?: string;
}

/** POST /web/login {username,password,login_token_id?} → 204 (+ Set-Cookie) on success. */
export async function login(username: string, password: string, loginTokenId?: string): Promise<LoginResult> {
	const resp = await fetch('/web/auth/login', {
		method: 'POST',
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify({ username, password, ...(loginTokenId ? { login_token_id: loginTokenId } : {}) }),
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

/** Revoke first, then perform exactly one top-level navigation. */
export async function logout(localLogin: string): Promise<void> {
	const resp = await fetch('/web/auth/logout', {
		method: 'POST', credentials: 'same-origin', redirect: 'error'
	});
	if (!resp.ok) throw new Error('Session revocation was not confirmed');
	const destination = resp.status === 204 ? localLogin : (await resp.json()).redirect;
	if (typeof destination !== 'string' || !destination) throw new Error('Missing logout destination');
	window.location.assign(destination);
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

export async function routeIdentifier(hint: string): Promise<LoginRoute | undefined> {
	try {
		const resp = await fetch('/web/auth/route', {
			method: 'POST',
			credentials: 'same-origin',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({ hint })
		});
		if (!resp.ok) return undefined;
		return (await resp.json()) as LoginRoute;
	} catch {
		return undefined;
	}
}

export interface PortalApp {
	kind: string;
	id: string;
	name: string;
	confirmed: boolean;
	requestable: boolean;
	local_entitled?: boolean;
	provider_confirmed?: boolean;
	basis_count?: number;
	request_version?: number;
	launchable?: boolean;
	status?: 'pending' | 'approved' | 'denied' | 'expired';
}
export interface PortalResult {
	apps?: PortalApp[];
	url?: string;
	status?: string;
	version?: number;
	[key: string]: unknown;
}
export interface PendingReview {
	kind: string;
	id: string;
	upstream_id: string;
	version: number;
	reason: string;
	expires_at?: number;
	review_due?: number;
	status: 'pending' | 'approved' | 'denied' | 'expired';
}
export interface ReviewMember extends PendingReview {
	assignment_basis?: 'direct' | 'inherited' | string;
	basis_count?: number;
	entitled_until?: number;
	provider_confirmed?: boolean;
	overdue?: boolean;
	requester?: string;
	reviewer?: string;
	decision_reason?: string;
	policy_version?: number;
	nested_only?: boolean;
	can_certify?: boolean;
	can_remove?: boolean;
	removal_version?: number;
}

async function governance<T>(tenant: string, integration: string, area: 'portal' | 'review', body: unknown): Promise<T> {
	const csrf = browser ? cookie('csrf', document.cookie) : undefined;
	const response = await fetch(
		`/web/api/okta/${encodeURIComponent(tenant)}/${encodeURIComponent(integration)}/governance/${area}`,
		{
			method: 'POST',
			headers: buildHeaders('POST', true, csrf),
			body: JSON.stringify(body),
			credentials: 'same-origin'
		}
	);
	const data = await response.json().catch(() => null);
	if (!response.ok) throw new Error((data && data.error) || response.statusText);
	return data as T;
}

export function portal(tenant: string, integration: string, expected_revision: number, command: Record<string, unknown>) {
	return governance<PortalResult>(tenant, integration, 'portal', { expected_revision, command });
}

export function review(tenant: string, integration: string, expected_revision: number, command: Record<string, unknown>) {
	return governance<{ requests?: PendingReview[]; members?: ReviewMember[]; overdue?: boolean; review_due?: number }>(tenant, integration, 'review', {
		expected_revision,
		command
	});
}
