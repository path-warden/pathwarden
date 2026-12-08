<script lang="ts">
	import { onMount } from 'svelte';
	import type { ColumnDef } from '@tanstack/table-core';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type { ConnectorAgent } from '$lib/api/types';
	import { tsfmt } from '$lib/api/util';
	import { renderSnippet } from '$lib/components/ui/data-table/index.js';
	import DataTable from '$lib/components/data-table.svelte';
	import { Badge } from '$lib/components/ui/badge/index.js';

	let rows = $state<ConnectorAgent[]>([]);
	let error = $state('');

	onMount(async () => {
		try {
			rows = await api.get<ConnectorAgent[]>('/connector_agents');
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	});

	const columns: ColumnDef<ConnectorAgent>[] = [
		{ accessorKey: 'name', header: 'Name' },
		{
			id: 'impersonate_roles',
			header: 'Roles',
			accessorFn: (a) => (a.impersonate_roles ?? []).join(', ')
		},
		{
			accessorKey: 'last_join_unix',
			header: 'Last seen',
			cell: ({ row }) => tsfmt(row.original.last_join_unix)
		},
		{
			accessorKey: 'online',
			header: 'Status',
			cell: ({ row }) => renderSnippet(onlineCell, row.original.online)
		}
	];
</script>

{#snippet onlineCell(online: boolean)}
	<Badge variant={online ? 'default' : 'secondary'}>{online ? 'online' : 'offline'}</Badge>
{/snippet}

<h1 class="mb-2 text-2xl font-semibold">Connectors</h1>
<p class="mb-4 text-sm text-muted-foreground">
	Connector agents (bots) known to the cluster. <strong>Last seen</strong> is the authoritative
	signal; <em>online</em> is a best-effort estimate from last-join freshness.
</p>
{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}
<DataTable data={rows} {columns} emptyMessage="No connector agents have joined." />
