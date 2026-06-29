<script lang="ts">
	import { onMount } from 'svelte';
	import type { ColumnDef } from '@tanstack/table-core';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type { Relay } from '$lib/api/types';
	import { tsfmt } from '$lib/api/util';
	import { renderSnippet } from '$lib/components/ui/data-table/index.js';
	import DataTable from '$lib/components/data-table.svelte';
	import { Badge } from '$lib/components/ui/badge/index.js';

	let rows = $state<Relay[]>([]);
	let error = $state('');

	onMount(async () => {
		try {
			rows = await api.get<Relay[]>('/relays');
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	});

	const columns: ColumnDef<Relay>[] = [
		{ accessorKey: 'id', header: 'ID' },
		{ accessorKey: 'kind', header: 'Kind', cell: ({ row }) => renderSnippet(kindCell, row.original.kind) },
		{ accessorKey: 'connected_at_unix', header: 'Connected', cell: ({ row }) => tsfmt(row.original.connected_at_unix) }
	];
</script>

{#snippet kindCell(kind: string)}
	<Badge variant="secondary">{kind}</Badge>
{/snippet}

<h1 class="mb-4 text-2xl font-semibold">Connected relays</h1>
{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}
<DataTable data={rows} {columns} emptyMessage="No relays connected." />
