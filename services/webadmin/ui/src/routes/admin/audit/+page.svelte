<script lang="ts">
	import { onMount } from 'svelte';
	import type { ColumnDef } from '@tanstack/table-core';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type { AuditEvent } from '$lib/api/types';
	import { renderSnippet } from '$lib/components/ui/data-table/index.js';
	import DataTable from '$lib/components/data-table.svelte';
	import { Badge } from '$lib/components/ui/badge/index.js';

	let rows = $state<AuditEvent[]>([]);
	let error = $state('');

	onMount(async () => {
		try {
			rows = await api.get<AuditEvent[]>('/audit?limit=200');
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	});

	const fieldsStr = (e: AuditEvent) =>
		Object.entries(e.fields ?? {})
			.map(([k, v]) => `${k}=${v}`)
			.join(' ');

	const columns: ColumnDef<AuditEvent>[] = [
		{ accessorKey: 'kind', header: 'Kind', cell: ({ row }) => renderSnippet(kindCell, row.original.kind) },
		{ id: 'fields', header: 'Fields', accessorFn: fieldsStr, enableSorting: false }
	];
</script>

{#snippet kindCell(kind: string)}
	<Badge variant={kind === 'audit.buffer_overflow' ? 'destructive' : 'secondary'}>{kind}</Badge>
{/snippet}

<h1 class="mb-4 text-2xl font-semibold">Audit log</h1>
{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}
<DataTable data={rows} {columns} filter filterPlaceholder="Filter events…" pageSize={25} emptyMessage="No audit events." />
