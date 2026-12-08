<script lang="ts">
	import { onMount, onDestroy } from 'svelte';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type { Overview, Metrics } from '$lib/api/types';
	import * as Card from '$lib/components/ui/card/index.js';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import MetricChart from '$lib/components/metric-chart.svelte';

	let overview = $state<Overview | null>(null);
	let metrics = $state<Metrics | null>(null);
	let error = $state('');
	let series = $state<{ time: number; value: number }[]>([]);
	let timer: ReturnType<typeof setTimeout> | undefined;

	const POLL_MS = 5000;

	async function load() {
		try {
			const [o, m] = await Promise.all([api.get<Overview>('/overview'), api.get<Metrics>('/metrics')]);
			overview = o;
			metrics = m;
			error = '';
			// Accumulate a client-side time series of connected relays (snapshot → series).
			const now = Math.floor(Date.now() / 1000);
			series = [...series, { time: now, value: o.relays }].slice(-120);
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	}

	function hstate(v: boolean | null): string {
		return v === null || v === undefined ? 'unknown' : v ? 'healthy' : 'degraded';
	}

	onMount(() => {
		const tick = async () => {
			await load();
			timer = setTimeout(tick, POLL_MS);
		};
		tick();
	});
	onDestroy(() => timer && clearTimeout(timer));

	const pathwaysByStatus = $derived(Object.entries(overview?.pathways ?? {}));
	const pathwaysTotal = $derived(pathwaysByStatus.reduce((a, [, n]) => a + n, 0));
	const byBackend = $derived(Object.entries(metrics?.pathways_by_backend ?? {}));
	const byKind = $derived(Object.entries(metrics?.relays_by_kind ?? {}));
</script>

<h1 class="mb-4 text-2xl font-semibold">Cluster overview</h1>

{#if error}
	<p class="mb-4 text-sm text-destructive">Error: {error}</p>
{/if}

<div class="grid grid-cols-2 gap-4 lg:grid-cols-4">
	{#each [['relays', overview?.relays], ['host agents', overview?.hosts], ['sso connectors', overview?.connectors], ['pathways', pathwaysTotal]] as [label, n] (label)}
		<Card.Root>
			<Card.Header>
				<Card.Description>{label}</Card.Description>
				<Card.Title class="text-3xl">{n ?? '—'}</Card.Title>
			</Card.Header>
		</Card.Root>
	{/each}
</div>

<div class="mt-6 grid gap-6 lg:grid-cols-2">
	<Card.Root>
		<Card.Header>
			<Card.Title>Connected relays</Card.Title>
			<Card.Description>Live, sampled every {POLL_MS / 1000}s</Card.Description>
		</Card.Header>
		<Card.Content>
			<MetricChart data={series} label="relay metrics" />
		</Card.Content>
	</Card.Root>

	<Card.Root>
		<Card.Header><Card.Title>Health & breakdowns</Card.Title></Card.Header>
		<Card.Content class="space-y-4">
			<div>
				<p class="mb-1 text-sm text-muted-foreground">Status</p>
				<div class="flex gap-2">
					<Badge variant={overview?.auth_healthy ? 'default' : 'destructive'}>auth: {hstate(overview?.auth_healthy ?? null)}</Badge>
					<Badge variant={overview?.proxy_healthy ? 'default' : 'destructive'}>proxy: {hstate(overview?.proxy_healthy ?? null)}</Badge>
				</div>
			</div>
			{#if pathwaysByStatus.length}
				<div>
					<p class="mb-1 text-sm text-muted-foreground">Pathways by status</p>
					<div class="flex flex-wrap gap-2">
						{#each pathwaysByStatus as [s, n] (s)}<Badge variant="secondary">{s}: {n}</Badge>{/each}
					</div>
				</div>
			{/if}
			{#if byBackend.length}
				<div>
					<p class="mb-1 text-sm text-muted-foreground">Pathways by backend</p>
					<div class="flex flex-wrap gap-2">
						{#each byBackend as [b, n] (b)}<Badge variant="secondary">{b}: {n}</Badge>{/each}
					</div>
				</div>
			{/if}
			{#if byKind.length}
				<div>
					<p class="mb-1 text-sm text-muted-foreground">Relays by kind</p>
					<div class="flex flex-wrap gap-2">
						{#each byKind as [k, n] (k)}<Badge variant="secondary">{k}: {n}</Badge>{/each}
					</div>
				</div>
			{/if}
			{#each overview?.health_details ?? [] as d (d)}
				<p class="text-sm text-destructive">{d}</p>
			{/each}
		</Card.Content>
	</Card.Root>
</div>
