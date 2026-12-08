<script lang="ts">
	import { onMount } from 'svelte';
	import type { ColumnDef } from '@tanstack/table-core';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type { Host } from '$lib/api/types';
	import DataTable from '$lib/components/data-table.svelte';

	let rows = $state<Host[]>([]);
	let error = $state('');

	onMount(async () => {
		try {
			rows = await api.get<Host[]>('/hosts');
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	});

	const cap = (h: Host) => (h.unbounded ? `${h.in_use} / ∞` : `${h.in_use} / ${h.capacity}`);
	const labels = (h: Host) =>
		Object.entries(h.labels ?? {})
			.map(([k, v]) => `${k}=${v}`)
			.join(', ') || '—';

	const columns: ColumnDef<Host>[] = [
		{ accessorKey: 'host_id', header: 'Host' },
		{ id: 'capacity', header: 'Capacity', accessorFn: cap },
		{ id: 'labels', header: 'Labels', accessorFn: labels, enableSorting: false }
	];
</script>

<h1 class="mb-4 text-2xl font-semibold">Host agents</h1>
{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}
<DataTable data={rows} {columns} emptyMessage="No host agents registered." />
