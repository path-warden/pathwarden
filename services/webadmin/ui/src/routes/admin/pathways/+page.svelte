<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import type { ColumnDef } from '@tanstack/table-core';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type { Pathway } from '$lib/api/types';
	import { tsfmt } from '$lib/api/util';
	import { renderSnippet } from '$lib/components/ui/data-table/index.js';
	import DataTable from '$lib/components/data-table.svelte';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';

	let rows = $state<Pathway[]>([]);
	let error = $state('');

	async function load() {
		try {
			rows = await api.get<Pathway[]>('/pathways');
			error = '';
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	}
	onMount(load);

	async function terminate(p: Pathway) {
		if (!confirm(`Terminate pathway ${p.id}?`)) return;
		try {
			await api.del(`/pathways/${encodeURIComponent(p.id)}`);
			toast.success(`Terminated ${p.id}`);
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			toast.error((e as Error).message);
		}
	}

	const columns: ColumnDef<Pathway>[] = [
		{ accessorKey: 'id', header: 'ID' },
		{ accessorKey: 'owner', header: 'Owner' },
		{ id: 'backend', header: 'Backend', accessorFn: (p) => p.backend + (p.host_id ? ` @ ${p.host_id}` : '') },
		{ accessorKey: 'status', header: 'Status', cell: ({ row }) => renderSnippet(statusCell, row.original.status) },
		{ accessorKey: 'expires_at_unix', header: 'Expires', cell: ({ row }) => tsfmt(row.original.expires_at_unix) },
		{ id: 'actions', header: '', enableSorting: false, cell: ({ row }) => renderSnippet(actionsCell, row.original) }
	];
</script>

{#snippet statusCell(status: string)}
	<Badge variant="secondary">{status}</Badge>
{/snippet}

{#snippet actionsCell(p: Pathway)}
	<Button variant="destructive" size="sm" onclick={() => terminate(p)}>Terminate</Button>
{/snippet}

<h1 class="mb-4 text-2xl font-semibold">Pathways</h1>
{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}
<DataTable data={rows} {columns} emptyMessage="No pathways." />
