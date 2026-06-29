import { describe, it, expect, vi, afterEach } from 'vitest';
import { login, logout, connectors } from './auth';

function mockFetch(impl: (url: string, init?: RequestInit) => Partial<Response> & { json?: () => Promise<unknown> }) {
	vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => impl(url, init) as Response));
}

afterEach(() => vi.restoreAllMocks());

describe('login', () => {
	it('returns ok on 204', async () => {
		mockFetch(() => ({ status: 204 }));
		const r = await login('admin', 'pw');
		expect(r.ok).toBe(true);
		expect(r.status).toBe(204);
	});

	it('surfaces the error message on 401', async () => {
		mockFetch(() => ({ status: 401, json: async () => ({ error: 'Invalid username or password.' }) }));
		const r = await login('admin', 'bad');
		expect(r.ok).toBe(false);
		expect(r.status).toBe(401);
		expect(r.error).toBe('Invalid username or password.');
	});

	it('reports throttling on 429', async () => {
		mockFetch(() => ({ status: 429, json: async () => ({ error: 'Too many attempts.' }) }));
		const r = await login('admin', 'pw');
		expect(r.status).toBe(429);
		expect(r.ok).toBe(false);
	});

	it('sends a JSON body with credentials', async () => {
		const spy = vi.fn(async () => ({ status: 204 }) as Response);
		vi.stubGlobal('fetch', spy);
		await login('u', 'p');
		expect(spy).toHaveBeenCalledWith(
			'/web/auth/login',
			expect.objectContaining({
				method: 'POST',
				credentials: 'same-origin',
				body: JSON.stringify({ username: 'u', password: 'p' })
			})
		);
	});
});

describe('logout', () => {
	it('POSTs to /web/logout and never throws', async () => {
		const spy = vi.fn(async () => ({ status: 204 }) as Response);
		vi.stubGlobal('fetch', spy);
		await expect(logout()).resolves.toBeUndefined();
		expect(spy).toHaveBeenCalledWith('/web/auth/logout', expect.objectContaining({ method: 'POST' }));
	});

	it('swallows network errors', async () => {
		vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('network'); }));
		await expect(logout()).resolves.toBeUndefined();
	});
});

describe('connectors', () => {
	it('returns the list on 200', async () => {
		mockFetch(() => ({ ok: true, json: async () => [{ name: 'okta', login_path: '/web/sso/oidc/okta/login' }] }));
		const list = await connectors();
		expect(list).toHaveLength(1);
		expect(list[0].name).toBe('okta');
	});

	it('returns [] on error or non-ok', async () => {
		mockFetch(() => ({ ok: false }));
		expect(await connectors()).toEqual([]);
		vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('x'); }));
		expect(await connectors()).toEqual([]);
	});
});
