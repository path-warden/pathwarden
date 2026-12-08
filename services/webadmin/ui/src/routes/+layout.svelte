<script lang="ts">
	import '../app.css';
	// Self-hosted Inter (no CDN): these bundle woff2 + @font-face for the weights we use (R7).
	import '@fontsource/inter/400.css';
	import '@fontsource/inter/500.css';
	import '@fontsource/inter/600.css';
	import '@fontsource/inter/700.css';
	import { ModeWatcher } from 'mode-watcher';
	import { Toaster } from '$lib/components/ui/sonner/index.js';

	let { children } = $props();
</script>

<svelte:head>
	<title>pathwarden</title>
</svelte:head>

<!-- ModeWatcher applies the persisted/system light-dark class to <html> (Requirement 5). -->
<ModeWatcher />
<Toaster richColors closeButton />

{@render children()}
