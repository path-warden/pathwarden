<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import type { ColumnDef } from '@tanstack/table-core';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type { TrustedCluster } from '$lib/api/types';
	import { tsfmt } from '$lib/api/util';
	import { renderSnippet } from '$lib/components/ui/data-table/index.js';
	import DataTable from '$lib/components/data-table.svelte';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';

	let rows = $state<TrustedCluster[]>([]);
	let error = $state('');

	async function load() {
		try {
			rows = await api.get<TrustedCluster[]>('/federation/trusted');
			error = '';
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	}
	onMount(load);

	async function untrust(tc: TrustedCluster) {
		if (!confirm(`Remove trust in root ${tc.name}? The reverse tunnel will be torn down.`)) return;
		try {
			await api.del(`/federation/trusted/${encodeURIComponent(tc.name)}`);
			toast.success(`Removed trust in ${tc.name}`);
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			toast.error((e as Error).message);
		}
	}

	function roleMapSummary(tc: TrustedCluster): string {
		if (!tc.role_map?.length) return '—';
		return tc.role_map.map((e) => `${e.remote}→${(e.local || []).join('|')}`).join(', ');
	}

	const columns: ColumnDef<TrustedCluster>[] = [
		{ accessorKey: 'name', header: 'Root cluster' },
		{ accessorKey: 'tunnel_addr', header: 'Tunnel address' },
		{
			accessorKey: 'enabled',
			header: 'Enabled',
			cell: ({ row }) => renderSnippet(boolCell, row.original.enabled)
		},
		{ id: 'role_map', header: 'Role map', accessorFn: (tc) => roleMapSummary(tc) },
		{
			accessorKey: 'created_at_unix',
			header: 'Established',
			cell: ({ row }) => tsfmt(row.original.created_at_unix)
		},
		{
			id: 'actions',
			header: '',
			enableSorting: false,
			cell: ({ row }) => renderSnippet(actionsCell, row.original)
		}
	];
</script>

{#snippet boolCell(v: boolean)}
	<Badge variant={v ? 'default' : 'secondary'}>{v ? 'yes' : 'no'}</Badge>
{/snippet}
{#snippet actionsCell(tc: TrustedCluster)}
	<Button variant="destructive" size="sm" onclick={() => untrust(tc)}>Untrust</Button>
{/snippet}

<h1 class="mb-4 text-2xl font-semibold">Trusted clusters</h1>
{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}
<DataTable data={rows} {columns} emptyMessage="This cluster does not trust any roots." />
