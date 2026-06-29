<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import type { ColumnDef } from '@tanstack/table-core';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type { Lock } from '$lib/api/types';
	import { renderSnippet } from '$lib/components/ui/data-table/index.js';
	import DataTable from '$lib/components/data-table.svelte';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import * as Dialog from '$lib/components/ui/dialog/index.js';

	let rows = $state<Lock[]>([]);
	let error = $state('');
	let open = $state(false);
	let target = $state('');
	let reason = $state('');

	async function load() {
		try {
			rows = await api.get<Lock[]>('/locks');
			error = '';
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	}
	onMount(load);

	async function create() {
		try {
			await api.post('/locks', { target, reason });
			toast.success(`Locked ${target}`);
			open = false;
			target = '';
			reason = '';
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			toast.error((e as Error).message);
		}
	}
	async function unlock(l: Lock) {
		if (!confirm(`Unlock ${l.target}?`)) return;
		try {
			await api.del(`/locks/${encodeURIComponent(l.target)}`);
			toast.success(`Unlocked ${l.target}`);
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			toast.error((e as Error).message);
		}
	}

	const columns: ColumnDef<Lock>[] = [
		{ accessorKey: 'target', header: 'Target' },
		{ id: 'reason', header: 'Reason', accessorFn: (l) => l.reason || '—' },
		{ id: 'actions', header: '', enableSorting: false, cell: ({ row }) => renderSnippet(actionsCell, row.original) }
	];
</script>

{#snippet actionsCell(l: Lock)}
	<Button variant="destructive" size="sm" onclick={() => unlock(l)}>Unlock</Button>
{/snippet}

<div class="mb-4 flex items-center justify-between">
	<h1 class="text-2xl font-semibold">Locks</h1>
	<Button onclick={() => { target = ''; reason = ''; open = true; }}>+ New lock</Button>
</div>
{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}
<DataTable data={rows} {columns} emptyMessage="No active locks." />

<Dialog.Root bind:open>
	<Dialog.Content>
		<Dialog.Header><Dialog.Title>New lock</Dialog.Title></Dialog.Header>
		<div class="space-y-3">
			<div class="space-y-1.5"><Label for="lt">Target (username/bot)</Label><Input id="lt" bind:value={target} /></div>
			<div class="space-y-1.5"><Label for="lr">Reason</Label><Input id="lr" bind:value={reason} /></div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (open = false)}>Cancel</Button>
			<Button onclick={create}>Create lock</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
