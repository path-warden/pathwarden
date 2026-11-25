<script lang="ts">
	import { onMount } from 'svelte';
	import { buildHeaders, cookie, tsfmt } from '$lib/api/util';
	import { Button } from '$lib/components/ui/button/index.js';

	type Action = { kind: string; target_digest: string; action_digest: string; status: string; expires_at_unix: number };
	let action: Action | undefined, path = '', error = '', busy = true, matched = false;
	let now = Date.now();
	$: pending = action?.status === 'pending' && action.expires_at_unix * 1000 > now;

	onMount(() => {
		const clock = window.setInterval(() => { now = Date.now(); }, 1000);
		load();
		return () => window.clearInterval(clock);
	});
	async function load() {
		try {
			const id = new URLSearchParams(window.location.search).get('id') ?? '';
			if (!/^a1\.[a-f0-9]{64}$/.test(id)) throw new Error('Invalid approval link.');
			path = `/web/api/actions/${id}`;
			const session = await fetch('/web/api/session', { cache: 'no-store' });
			if (!session.ok) throw new Error('Open this link in the browser session used to sign in the requesting client.');
			const response = await fetch(path, { cache: 'no-store' });
			if (!response.ok) throw new Error('This request expired or belongs to another session.');
			action = await response.json();
		} catch (e) { error = e instanceof Error ? e.message : 'Could not load the request.'; }
		finally { busy = false; }
	}
	async function decide(approve: boolean) {
		if (!action || !pending || busy || (approve && !matched)) return;
		busy = true; error = '';
		try {
			const response = await fetch(`${path}/${approve ? 'authenticate' : 'deny'}`, {
				method: 'POST', headers: buildHeaders('POST', false, cookie('csrf', document.cookie)), cache: 'no-store', redirect: 'error'
			});
			if (!response.ok) throw new Error('Request is no longer available for approval.');
			if (!approve) { action = { ...action, status: 'denied' }; return; }
			const nav: { redirect: string; form?: { action: string; fields: [string, string][] } } = await response.json();
			const url = new URL(nav.form?.action ?? nav.redirect);
			if (url.protocol !== 'https:' || url.username || url.password) throw new Error('Invalid provider destination.');
			if (!nav.form) { window.location.assign(url.href); return; }
			const form = document.createElement('form'); form.method = 'POST'; form.action = url.href;
			for (const [name, value] of nav.form.fields) {
				const field = document.createElement('input'); field.type = 'hidden'; field.name = name; field.value = value; form.append(field);
			}
			document.body.append(form); form.submit();
		} catch (e) { error = e instanceof Error ? e.message : 'Decision failed.'; }
		finally { busy = false; }
	}
</script>
<svelte:head><title>Review an action | Pathwarden</title></svelte:head>
<section class="mx-auto max-w-2xl space-y-4 p-6">
	<h1 class="text-2xl font-semibold">Review an action</h1>
	{#if error}<p role="alert">{error}</p>{/if}
	{#if action}
		<dl class="space-y-2">
			<dt>Operation</dt><dd>{action.kind}</dd>
			<dt>Target fingerprint</dt><dd class="break-all font-mono">{action.target_digest}</dd>
			<dt>Action fingerprint</dt><dd class="break-all font-mono">{action.action_digest}</dd>
			<dt>Expires (UTC)</dt><dd>{tsfmt(action.expires_at_unix)}</dd>
		</dl>
		{#if pending}
			<label><input type="checkbox" bind:checked={matched} /> I requested this operation and both fingerprints match my client.</label>
			<div class="flex gap-3"><Button disabled={!matched || busy} onclick={() => decide(true)}>Verify with identity provider</Button>
			<Button variant="outline" disabled={busy} onclick={() => decide(false)}>Deny</Button></div>
		{:else}<p role="status">Request {action.status === 'pending' ? 'expired' : action.status}.</p>{/if}
	{:else if busy}<p role="status">Loading request…</p>{/if}
</section>
