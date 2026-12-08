<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import type { ColumnDef } from '@tanstack/table-core';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type { Role } from '$lib/api/types';
	import { renderSnippet } from '$lib/components/ui/data-table/index.js';
	import DataTable from '$lib/components/data-table.svelte';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import { Textarea } from '$lib/components/ui/textarea/index.js';
	import * as Dialog from '$lib/components/ui/dialog/index.js';

	let rows = $state<Role[]>([]);
	let error = $state('');
	let open = $state(false);
	let isNew = $state(true);
	let name = $state('');
	let rulesText = $state('{\n  "allow": [],\n  "deny": []\n}');
	let formError = $state('');

	async function load() {
		try {
			rows = await api.get<Role[]>('/roles');
			error = '';
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	}
	onMount(load);

	function openNew() {
		isNew = true;
		name = '';
		rulesText = '{\n  "allow": [],\n  "deny": []\n}';
		formError = '';
		open = true;
	}
	function openEdit(r: Role) {
		isNew = false;
		name = r.name;
		rulesText = JSON.stringify({ allow: r.allow ?? [], deny: r.deny ?? [] }, null, 2);
		formError = '';
		open = true;
	}

	async function save() {
		let rules: { allow?: unknown; deny?: unknown };
		try {
			rules = JSON.parse(rulesText);
		} catch {
			formError = 'Rules must be valid JSON.';
			return;
		}
		const role = { name, allow: rules.allow ?? [], deny: rules.deny ?? [] };
		try {
			if (isNew) await api.post('/roles', role);
			else await api.put(`/roles/${encodeURIComponent(name)}`, role);
			toast.success(`Saved role ${name}`);
			open = false;
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			formError = (e as Error).message;
		}
	}

	async function remove(r: Role) {
		if (!confirm(`Delete role ${r.name}?`)) return;
		try {
			await api.del(`/roles/${encodeURIComponent(r.name)}`);
			toast.success(`Deleted role ${r.name}`);
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			toast.error((e as Error).message);
		}
	}

	const columns: ColumnDef<Role>[] = [
		{ accessorKey: 'name', header: 'Name' },
		{ accessorKey: 'origin', header: 'Origin', cell: ({ row }) => renderSnippet(originCell, row.original.origin) },
		{ id: 'allow', header: 'Allow', accessorFn: (r) => (r.allow ?? []).length },
		{ id: 'deny', header: 'Deny', accessorFn: (r) => (r.deny ?? []).length },
		{ id: 'actions', header: '', enableSorting: false, cell: ({ row }) => renderSnippet(actionsCell, row.original) }
	];
</script>

{#snippet originCell(origin: string)}
	<Badge variant="secondary">{origin}</Badge>
{/snippet}

{#snippet actionsCell(r: Role)}
	{#if r.editable}
		<div class="flex gap-2">
			<Button variant="ghost" size="sm" onclick={() => openEdit(r)}>Edit</Button>
			<Button variant="destructive" size="sm" onclick={() => remove(r)}>Delete</Button>
		</div>
	{:else}
		<span class="text-muted-foreground">read-only</span>
	{/if}
{/snippet}

<div class="mb-4 flex items-center justify-between">
	<h1 class="text-2xl font-semibold">Roles</h1>
	<Button onclick={openNew}>+ New role</Button>
</div>
{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}
<DataTable data={rows} {columns} emptyMessage="No roles." />

<Dialog.Root bind:open>
	<Dialog.Content class="max-w-lg">
		<Dialog.Header>
			<Dialog.Title>{isNew ? 'New role' : `Edit role: ${name}`}</Dialog.Title>
			<Dialog.Description>Rules are allow/deny arrays of {`{ resources, actions, labels }`}.</Dialog.Description>
		</Dialog.Header>
		<div class="space-y-3">
			{#if formError}<p class="text-sm text-destructive">{formError}</p>{/if}
			<div class="space-y-1.5">
				<Label for="role-name">Name</Label>
				<Input id="role-name" bind:value={name} disabled={!isNew} placeholder="role-name" />
			</div>
			<div class="space-y-1.5">
				<Label for="role-rules">Rules (JSON)</Label>
				<Textarea id="role-rules" bind:value={rulesText} rows={12} class="font-mono text-xs" />
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (open = false)}>Cancel</Button>
			<Button onclick={save}>Save</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
