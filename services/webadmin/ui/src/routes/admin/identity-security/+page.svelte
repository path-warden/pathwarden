<script lang="ts">
	import { onMount } from 'svelte';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Input } from '$lib/components/ui/input/index.js';

	type EventRecord = { uuid: string; published: number; event_type: string; actor: string | null; targets: string[] };
	type Fact = { kind: string; from: string; to: string };
	type Path = { from: string; via: string; to: string };
	type Health = { last_success: number | null; stale: boolean; gap: boolean };
	type View = {
		revision: number; enabled: boolean; purged: boolean;
		retention_secs: number; stale_secs: number;
		log: Health; inventory: Health; events: EventRecord[]; facts: Fact[]; paths: Path[]; paths_truncated: boolean;
	};

	let tenant = $state('');
	let integration = $state('');
	let view = $state<View | null>(null);
	let observedScope = $state<string | null>(null);
	let error = $state('');
	let notice = $state('');
	let busy = $state(false);
	let action = $state<'disable' | 'purge' | null>(null);
	let requestGeneration = 0;

	function scopeKey() { return `${tenant}\u0000${integration}`; }
	function endpoint() {
		if (!tenant.trim() || !integration.trim()) throw new Error('Tenant and integration are required.');
		return `/identity-security/${encodeURIComponent(tenant.trim())}/${encodeURIComponent(integration.trim())}`;
	}
	function age(value: number | null) {
		if (value === null) return 'never';
		const seconds = Math.max(0, Math.floor(Date.now() / 1000) - value);
		if (seconds < 60) return `${seconds}s ago`;
		if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
		if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
		return `${Math.floor(seconds / 86400)}d ago`;
	}
	function clearScope() {
		view = null; observedScope = null; busy = false; action = null; error = ''; notice = '';
	}
	async function load() {
		const target = scopeKey();
		const generation = ++requestGeneration;
		view = null; observedScope = null; error = ''; notice = ''; busy = true; action = null;
		try {
			const result = await api.get<View>(endpoint());
			if (generation !== requestGeneration || target !== scopeKey()) return;
			view = result; observedScope = target;
		} catch (e) {
			if (generation !== requestGeneration || target !== scopeKey()) return;
			view = null; observedScope = null;
			if (e instanceof AuthError && e.status === 401) await handleAuthError(e);
			else if (e instanceof AuthError && e.status === 403) error = 'You are not authorized to read this identity-security scope.';
			else if (e instanceof Error && /404|not found/i.test(e.message)) error = 'No identity-security registration exists for this scope.';
			else error = e instanceof Error ? e.message : 'Unable to load identity-security telemetry.';
		} finally {
			if (generation === requestGeneration) busy = false;
		}
	}
	async function lifecycle(next: 'disable' | 'purge') {
		if (!view || observedScope !== scopeKey()) { error = 'Refresh this exact scope before changing it.'; return; }
		if (next === 'purge' && view.enabled) { error = 'Disable this enrollment before purging telemetry.'; return; }
		const warning = next === 'purge'
			? 'Purge this disabled enrollment telemetry, pending pages, and checkpoint? Provider records and backups are not deleted.'
			: 'Disable this enrollment? New telemetry ingest will stop.';
		if (!window.confirm(`${warning}\n\nExpected revision: ${view.revision}`)) return;
		const target = scopeKey();
		const generation = ++requestGeneration;
		const revision = view.revision;
		view = null; observedScope = null; action = next; busy = true; error = ''; notice = '';
		try {
			const result = await api.post<View>(endpoint(), { action: next, expected_revision: revision });
			if (generation !== requestGeneration || target !== scopeKey()) return;
			view = result; observedScope = target;
			notice = next === 'purge' ? 'Telemetry purged; the disabled enrollment tombstone remains.' : 'Enrollment disabled.';
		} catch (e) {
			if (generation !== requestGeneration || target !== scopeKey()) return;
			view = null; observedScope = null;
			if (e instanceof AuthError && e.status === 401) await handleAuthError(e);
			else if (e instanceof AuthError && e.status === 403) error = 'You are not authorized to change this enrollment.';
			else error = e instanceof Error ? e.message : 'Lifecycle action failed.';
		} finally {
			if (generation === requestGeneration) { busy = false; action = null; }
		}
	}
	$effect(() => {
		tenant; integration;
		requestGeneration++;
		clearScope();
	});
	onMount(() => {
		const params = new URLSearchParams(window.location.search);
		tenant = params.get('tenant') ?? '';
		integration = params.get('integration') ?? '';
	});
</script>

<svelte:head><title>Identity security telemetry</title></svelte:head>

<div class="space-y-6">
	<div>
		<h1 class="text-2xl font-semibold">Identity security telemetry</h1>
		<p class="mt-1 text-sm text-muted-foreground">Read-only Okta events and scoped access evidence. Joined paths are inferred, not authorization.</p>
	</div>
	<form class="grid gap-3 rounded-lg border p-4 sm:grid-cols-[1fr_1fr_auto] sm:items-end" onsubmit={(event) => { event.preventDefault(); load(); }}>
		<label class="text-sm">Tenant
			<Input aria-label="Tenant" bind:value={tenant} autocomplete="off" />
		</label>
		<label class="text-sm">Integration
			<Input aria-label="Integration" bind:value={integration} autocomplete="off" />
		</label>
		<Button type="submit" disabled={busy}>{busy ? 'Loading…' : 'Load telemetry'}</Button>
	</form>
	{#if error}<div role="alert" class="rounded-md border border-destructive/50 bg-destructive/10 p-3 text-sm">{error}</div>{/if}
	{#if notice}<div role="status" class="rounded-md border border-green-500/40 bg-green-500/10 p-3 text-sm">{notice}</div>{/if}
	{#if view}
		<section class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
			<div class="rounded-lg border p-4"><div class="text-xs uppercase text-muted-foreground">State</div><div class="mt-1 font-medium">{view.purged ? 'purged' : view.enabled ? 'active' : 'disabled'}</div></div>
			<div class="rounded-lg border p-4"><div class="text-xs uppercase text-muted-foreground">Revision</div><div class="mt-1 font-medium">{view.revision}</div></div>
			<div class="rounded-lg border p-4"><div class="text-xs uppercase text-muted-foreground">Retention</div><div class="mt-1 font-medium">{view.retention_secs} seconds</div></div>
			<div class="rounded-lg border p-4"><div class="text-xs uppercase text-muted-foreground">Stale after</div><div class="mt-1 font-medium">{view.stale_secs} seconds</div></div>
		</section>
		<section>
			<h2 class="mb-2 text-lg font-semibold">Stream health</h2>
			<div class="grid gap-3 md:grid-cols-2">
				{#each [{ name: 'System log', health: view.log }, { name: 'Inventory', health: view.inventory }] as stream (stream.name)}
					<div class="rounded-lg border p-4">
						<div class="flex justify-between"><strong>{stream.name}</strong><span>{stream.health.stale ? 'stale' : stream.health.last_success === null ? 'never synced' : 'current'}</span></div>
						<div class="mt-2 text-sm text-muted-foreground">Last success: {age(stream.health.last_success)}</div>
						{#if stream.health.gap}<div class="mt-2 text-sm text-amber-700">Coverage gap detected.</div>{:else if stream.health.last_success === null}<div class="mt-2 text-sm text-muted-foreground">No successful sync has been recorded.</div>{/if}
					</div>
				{/each}
			</div>
		</section>
		<section>
			<h2 class="mb-2 text-lg font-semibold">Observed edges</h2>
			{#if view.facts.length}
				<div class="overflow-x-auto rounded-lg border">
					<table class="w-full text-left text-sm">
						<thead class="border-b text-muted-foreground">
							<tr>
								<th class="p-3">Kind</th>
								<th class="p-3">From</th>
								<th class="p-3">To</th>
								<th class="p-3">Evidence</th>
							</tr>
						</thead>
						<tbody>
							{#each view.facts as fact}
								<tr class="border-b last:border-0">
									<td class="p-3">{fact.kind}</td>
									<td class="p-3 font-mono">{fact.from}</td>
									<td class="p-3 font-mono">{fact.to}</td>
									<td class="p-3">observed</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{:else}
				<p class="rounded-lg border p-4 text-sm text-muted-foreground">
					No observed edges in the retained window. This is not proof that none existed.
				</p>
			{/if}
		</section>
		<section>
			<h2 class="mb-2 text-lg font-semibold">Inferred paths</h2>
			{#if view.paths.length}
				<div class="space-y-2">
					{#each view.paths as path}
						<div class="rounded-lg border p-3 text-sm">
							<div class="font-mono">{path.from} → {path.via} → {path.to}</div>
							<span class="mt-2 inline-block rounded bg-muted px-2 py-1 text-xs">inferred</span>
						</div>
					{/each}
				</div>
			{:else}
				<p class="rounded-lg border p-4 text-sm text-muted-foreground">No inferred paths available.</p>
			{/if}
		</section>
		{#if view.paths_truncated}
			<p class="mt-2 text-sm text-amber-700">Only the first 4,096 inferred paths are shown.</p>
		{/if}
		<section>
			<h2 class="mb-2 text-lg font-semibold">Event records</h2>
			{#if view.events.length}
				<div class="space-y-2">
					{#each view.events as event}
						<div class="rounded-lg border p-3 text-sm">
							<div class="flex flex-wrap gap-x-4 gap-y-1">
								<strong>{event.event_type}</strong>
								<span>{age(event.published)}</span>
								<span class="font-mono">{event.uuid}</span>
							</div>
							<div class="mt-1 text-muted-foreground">
								Actor: {event.actor ?? '—'} · Targets: {event.targets.join(', ') || '—'}
							</div>
						</div>
					{/each}
				</div>
			{:else}
				<p class="rounded-lg border p-4 text-sm text-muted-foreground">No retained event records.</p>
			{/if}
		</section>
		<section class="flex flex-wrap gap-3 border-t pt-4">
			<Button variant="destructive" disabled={busy || !view.enabled || view.purged} onclick={() => lifecycle('disable')}>{action === 'disable' ? 'Disabling…' : 'Disable enrollment'}</Button>
			<Button variant="outline" disabled={busy || view.enabled || view.purged} onclick={() => lifecycle('purge')}>{action === 'purge' ? 'Purging…' : 'Purge retained telemetry'}</Button>
		</section>
	{:else if !busy && !error}<p class="rounded-lg border p-6 text-sm text-muted-foreground">Enter an exact tenant and integration to view scoped telemetry.</p>{/if}
</div>

