import adapter from '@sveltejs/adapter-static';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';
import { uiVersion } from './ui-version.js';

const appVersion = uiVersion();

/** @type {import('@sveltejs/kit').Config} */
const config = {
	preprocess: vitePreprocess(),
	kit: {
		version: { name: appVersion },
		// SPA: a single fallback document; client-side routing handles every path under /web.
		adapter: adapter({
			fallback: 'index.html',
			pages: process.env.PATHWARDEN_UI_BUILD_DIR ?? 'build',
			precompress: false,
			strict: false
		}),
		// The console is served by rust-embed under /web on the proxy ingress. Absolute (non-relative)
		// asset URLs so deep links like /web/admin/relays still resolve /web/_app/* correctly.
		paths: { base: '/web', relative: false },
		// The SPA owns its own CSP via a build-time <meta> (hash mode): scripts are hash-pinned (no
		// 'unsafe-inline' for scripts); inline styles are allowed; everything else is self-only. The
		// Rust server omits the CSP header on SPA documents so this is authoritative (see lib.rs).
		csp: {
			mode: 'hash',
			directives: {
				'default-src': ['self'],
				'script-src': ['self'],
				'style-src': ['self', 'unsafe-inline'],
				'font-src': ['self'],
				'img-src': ['self', 'data:'],
				'connect-src': ['self'],
				'object-src': ['none'],
				'base-uri': ['self']
			}
		}
	}
};

export default config;
