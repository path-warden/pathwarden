<script lang="ts">
	import { onMount } from 'svelte';
	import { base } from '$app/paths';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type { ResourceSummary } from '$lib/api/types';
	import * as Card from '$lib/components/ui/card/index.js';

	let summary = $state<ResourceSummary | null>(null);
	let error = $state('');

	onMount(async () => {
		try {
			summary = await api.get<ResourceSummary>('/resources/summary');
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	});

	const cards = $derived([
		{ label: 'Relays', href: '/relays', value: summary?.relays },
		{ label: 'Connectors', href: '/connector-agents', value: summary?.connectors },
		{ label: 'Pathways', href: '/pathways', value: summary?.pathways },
		{ label: 'Remote clusters', href: '/remote-clusters', value: summary?.remote_clusters }
	]);
</script>

<h1 class="mb-2 text-2xl font-semibold">Resources</h1>
<p class="mb-4 text-sm text-muted-foreground">
	Infrastructure connected to this cluster. Select a card to manage that resource type.
</p>
{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}
<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
	{#each cards as c (c.href)}
		<a href={`${base}/admin${c.href}`} class="block">
			<Card.Root class="transition-colors hover:bg-muted">
				<Card.Header>
					<Card.Title>{c.label}</Card.Title>
				</Card.Header>
				<Card.Content>
					{#if c.value?.error}
						<span class="text-sm font-medium text-destructive">Unavailable</span>
					{:else}
						<span class="text-3xl font-semibold">{c.value?.count ?? '…'}</span>
					{/if}
				</Card.Content>
			</Card.Root>
		</a>
	{/each}
</div>
