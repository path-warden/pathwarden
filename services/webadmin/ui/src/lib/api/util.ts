// Pure helpers for the admin console API client, factored out for unit testing (no DOM/fetch).

/** Parse a cookie value out of a `document.cookie`-style string. */
export function cookie(name: string, cookieString: string | undefined): string | undefined {
	return (cookieString || '')
		.split(';')
		.map((c) => c.trim().split('='))
		.find(([k]) => k === name)?.[1];
}

/** Whether an HTTP method mutates state (and therefore needs the CSRF header). */
export function isMutating(method: string): boolean {
	return ['POST', 'PUT', 'DELETE', 'PATCH'].includes(method);
}

/** Build request headers for an API call: content-type with a body, CSRF token on mutations. */
export function buildHeaders(
	method: string,
	hasBody: boolean,
	csrfToken: string | undefined
): Record<string, string> {
	const headers: Record<string, string> = {};
	if (hasBody) headers['content-type'] = 'application/json';
	if (isMutating(method)) headers['x-csrf-token'] = csrfToken || '';
	return headers;
}

/** Format a unix-seconds timestamp as `YYYY-MM-DD HH:MM:SS` (or em dash when absent). */
export function tsfmt(unix: number | null | undefined): string {
	if (!unix) return '—';
	return new Date(unix * 1000).toISOString().replace('T', ' ').slice(0, 19);
}
