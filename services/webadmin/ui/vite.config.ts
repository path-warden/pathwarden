import { defineConfig } from 'vitest/config';
import tailwindcss from '@tailwindcss/vite';
import { sveltekit } from '@sveltejs/kit/vite';

// SvelteKit config (adapter/paths/csp/runes) lives in svelte.config.js.
export default defineConfig({
	plugins: [tailwindcss(), sveltekit()],
	// Node-environment unit tests for the pure helpers/clients (no browser runner needed in CI).
	test: {
		environment: 'node',
		include: ['src/**/*.{test,spec}.{js,ts}'],
		exclude: ['src/**/*.svelte.{test,spec}.{js,ts}', 'node_modules/**']
	}
});
