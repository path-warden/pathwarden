<script lang="ts">
	import { onMount } from 'svelte';
	import { portal, type PortalApp } from '$lib/api/auth';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Input } from '$lib/components/ui/input/index.js';

	let tenant = '';
	let integration = '';
	let upstreamId = '';
	let revision = 0;
	let apps: PortalApp[] = [];
	let reason = '';
	let expiresAt = '';
	let error = '';
	let notice = '';
	let busy = false;
	let loadedScope = '';
	$: scope = JSON.stringify([tenant, integration, upstreamId, revision]);
	function validTarget() {
		if (!tenant || !integration || !upstreamId || !Number.isSafeInteger(revision) || revision <= 0) throw new Error('Enter tenant, integration, upstream account, and a positive revision.');
	}
	function expiry(): number {
		const value = Date.parse(expiresAt);
		if (!Number.isFinite(value)) throw new Error('Enter an expiry date and time.');
		return Math.floor(value / 1000);
	}

	onMount(async () => {
		const params = new URLSearchParams(window.location.search);
		tenant = params.get('tenant') ?? '';
		integration = params.get('integration') ?? '';
		upstreamId = params.get('upstream_id') ?? '';
		revision = Number(params.get('revision') ?? 0);
		try {
			const response = await fetch('/web/api/session', { credentials: 'same-origin' });
			if (!response.ok) throw new Error('Please sign in again.');
		} catch (e) { error = e instanceof Error ? e.message : 'Unable to load session'; }
	});

	async function discover() {
		busy = true; error = ''; notice = ''; apps = [];
		try {
			validTarget();
			const submitted = scope;
			const result = await portal(tenant, integration, revision, { op: 'discover', upstream_id: upstreamId });
			if (scope !== submitted) return;
			loadedScope = submitted;
			apps = result.apps ?? [];
			notice = `Found ${apps.length} eligible application${apps.length === 1 ? '' : 's'}.`;
		} catch (e) { apps = []; error = e instanceof Error ? e.message : 'Discovery failed'; }
		finally { busy = false; }
	}
	async function requestAccess(app: PortalApp) {
		busy = true; error = ''; notice = '';
		try {
			validTarget();
			if (!reason.trim()) throw new Error('Enter a reason for access.');
			const submitted = scope;
			await portal(tenant, integration, revision, { op: 'request', upstream_id: upstreamId, kind: app.kind, id: app.id, reason: reason.trim(), expires_at: expiry() });
			await discover();
			if (!error && scope === submitted && loadedScope === submitted) notice = 'Access request submitted; applications reloaded.';
		} catch (e) { error = e instanceof Error ? e.message : 'Request failed'; }
		finally { busy = false; }
	}
	async function launch(app: PortalApp) {
		busy = true; error = '';
		try {
			validTarget();
			const result = await portal(tenant, integration, revision, { op: 'launch', upstream_id: upstreamId, kind: app.kind, id: app.id });
			if (result.url && loadedScope === scope) window.location.assign(result.url);
		} catch (e) { error = e instanceof Error ? e.message : 'Launch failed'; }
		finally { busy = false; }
	}
	async function withdraw(app: PortalApp) {
		busy = true; error = ''; notice = '';
		try {
			validTarget();
			if (!app.request_version) throw new Error('This request has no current version; rediscover applications.');
			if (!reason.trim()) throw new Error('Enter a reason for withdrawal.');
			await portal(tenant, integration, revision, {
				op: 'withdraw', upstream_id: upstreamId, kind: app.kind, id: app.id,
				expected_version: app.request_version, reason: reason.trim()
			});
			await discover();
			notice = 'Access request withdrawn; applications reloaded.';
		} catch (e) { error = e instanceof Error ? e.message : 'Withdrawal failed'; }
		finally { busy = false; }
	}
</script>

<svelte:head><title>Okta applications | Pathwarden</title></svelte:head>
<section class="mx-auto max-w-4xl space-y-6 p-6">
	<div><h1 class="text-2xl font-semibold">Your Okta applications</h1><p class="mt-2 text-sm text-muted-foreground">Only applications eligible for your account are shown.</p></div>
	{#if error}<p class="rounded-md border border-destructive p-3 text-sm text-destructive" role="alert">{error}</p>{/if}
	{#if notice}<p class="rounded-md border border-primary p-3 text-sm" role="status">{notice}</p>{/if}
	<div class="grid gap-3 rounded-lg border p-4 md:grid-cols-4">
		<label class="text-sm">Tenant<Input bind:value={tenant} /></label>
		<label class="text-sm">Integration<Input bind:value={integration} /></label>
		<label class="text-sm">Revision<Input type="number" min="1" bind:value={revision} /></label>
		<label class="text-sm">Upstream account<Input bind:value={upstreamId} /></label>
	</div>
	<div class="rounded-lg border p-4 space-y-3">
		<div class="flex items-end gap-3"><label class="flex-1 text-sm">Request reason<Input bind:value={reason} placeholder="Why do you need access?" /></label><label class="text-sm">Expires at<Input type="datetime-local" bind:value={expiresAt} required /></label><Button onclick={discover} disabled={busy}>Discover eligible apps</Button></div>
	</div>
	{#if loadedScope === scope && apps.length}
		<div class="space-y-3">{#each apps as app (app.kind + ':' + app.id)}<article class="rounded-lg border p-4"><div class="flex items-center justify-between"><div><h2 class="font-medium">{app.name}</h2><p class="text-xs text-muted-foreground">{app.kind} · {app.id}</p><p class="text-xs">Local entitlement: {app.local_entitled ? 'yes' : 'no'} · Provider confirmed: {(app.provider_confirmed ?? app.confirmed) ? 'yes' : 'no'} · Basis count: {app.basis_count ?? 0}</p><p class="text-xs">Request status: {app.status ?? 'none'} · version {app.request_version ?? '—'} · {(app.launchable ?? app.confirmed) ? 'launchable' : 'not launchable'}</p></div><div class="flex gap-2">{#if (app.launchable ?? app.confirmed)}<Button onclick={() => launch(app)} disabled={busy}>Launch</Button>{:else if app.status === 'pending' || app.status === 'approved'}<Button variant="outline" onclick={() => withdraw(app)} disabled={busy || !reason}>Withdraw</Button>{:else if app.requestable}<Button variant="outline" onclick={() => requestAccess(app)} disabled={busy || !reason || !expiresAt}>Request access</Button>{/if}</div></div></article>{/each}</div>
	{/if}
</section>
