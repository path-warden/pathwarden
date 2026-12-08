<script lang="ts">
	import { onMount } from 'svelte';
	import { base } from '$app/paths';
	import type { ColumnDef } from '@tanstack/table-core';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type { RecordingIndex } from '$lib/api/types';
	import { renderSnippet } from '$lib/components/ui/data-table/index.js';
	import DataTable from '$lib/components/data-table.svelte';
	import { Badge } from '$lib/components/ui/badge/index.js';

	let rows = $state<RecordingIndex[]>([]);
	let error = $state('');
	let kind = $state('');

	async function load() {
		try {
			const q = kind ? `?kind=${kind}&limit=200` : '?limit=200';
			rows = await api.get<RecordingIndex[]>('/recordings' + q);
			error = '';
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	}

	onMount(load);

	const fmtTime = (ms: number) => (ms ? new Date(ms).toLocaleString() : '—');
	const fmtSize = (n: number) => {
		if (n < 1024) return `${n} B`;
		if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
		return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
	};
	const stateVariant = (s: string): 'default' | 'secondary' | 'destructive' =>
		s === 'closed' ? 'secondary' : s === 'active' ? 'default' : 'destructive';

	const columns: ColumnDef<RecordingIndex>[] = [
		{
			id: 'started',
			header: 'Started',
			accessorFn: (r) => fmtTime(r.started_ms),
			cell: ({ row }) => renderSnippet(startedCell, row.original)
		},
		{ accessorKey: 'user', header: 'User' },
		{ accessorKey: 'target', header: 'Target' },
		{ accessorKey: 'kind', header: 'Kind' },
		{
			id: 'state',
			header: 'State',
			accessorFn: (r) => r.state,
			cell: ({ row }) => renderSnippet(stateCell, row.original)
		},
		{ id: 'size', header: 'Size', accessorFn: (r) => fmtSize(r.size_bytes) }
	];
</script>

{#snippet startedCell(r: RecordingIndex)}
	<a class="text-primary underline-offset-2 hover:underline" href={`${base}/admin/recordings/${r.session_id}`}>
		{fmtTime(r.started_ms)}
	</a>
{/snippet}

{#snippet stateCell(r: RecordingIndex)}
	<Badge variant={stateVariant(r.state)}>{r.state}</Badge>
{/snippet}

<div class="mb-4 flex items-center justify-between">
	<h1 class="text-2xl font-semibold">Session recordings</h1>
	<label class="text-sm">
		Kind:
		<select class="ml-1 rounded border bg-background px-2 py-1" bind:value={kind} onchange={load}>
			<option value="">All</option>
			<option value="ssh-pty">SSH (interactive)</option>
			<option value="ssh-exec">SSH (exec)</option>
			<option value="ssh-shell">SSH (shell without PTY)</option>
			<option value="pathway">Pathway</option>
		</select>
	</label>
</div>
{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}
<DataTable
	data={rows}
	{columns}
	filter
	filterPlaceholder="Filter by user / target…"
	pageSize={25}
	emptyMessage="No recordings. Enable recording in the server config to capture sessions."
/>
