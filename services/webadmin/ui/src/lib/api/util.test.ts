import { describe, it, expect, vi, afterEach } from 'vitest';
import { cookie, isMutating, buildHeaders, tsfmt } from './util';

describe('cookie', () => {
	it('parses a value and ignores others', () => {
		expect(cookie('csrf', 'a=1; csrf=tok123; b=2')).toBe('tok123');
		expect(cookie('missing', 'a=1')).toBeUndefined();
		expect(cookie('csrf', '')).toBeUndefined();
		expect(cookie('csrf', undefined)).toBeUndefined();
	});
});

describe('isMutating', () => {
	it('flags state-changing methods', () => {
		for (const m of ['POST', 'PUT', 'DELETE', 'PATCH']) expect(isMutating(m)).toBe(true);
		for (const m of ['GET', 'HEAD']) expect(isMutating(m)).toBe(false);
	});
});

describe('buildHeaders', () => {
	it('sends CSRF only on mutations and content-type only with a body', () => {
		const get = buildHeaders('GET', false, 'tok');
		expect(get['x-csrf-token']).toBeUndefined();
		expect(get['content-type']).toBeUndefined();

		const post = buildHeaders('POST', true, 'tok');
		expect(post['x-csrf-token']).toBe('tok');
		expect(post['content-type']).toBe('application/json');

		// Mutation with an absent CSRF token still sends the (empty) header so the server can 403.
		expect(buildHeaders('DELETE', false, undefined)['x-csrf-token']).toBe('');
	});
});

describe('tsfmt', () => {
	it('formats unix seconds and handles zero/absent', () => {
		expect(tsfmt(0)).toBe('—');
		expect(tsfmt(undefined)).toBe('—');
		expect(tsfmt(1700000000)).toBe('2023-11-14 22:13:20');
	});
});

afterEach(() => vi.restoreAllMocks());
