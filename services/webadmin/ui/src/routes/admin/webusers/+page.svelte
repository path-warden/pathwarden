<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import type { ColumnDef } from '@tanstack/table-core';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type { WebUser } from '$lib/api/types';
	import { renderSnippet } from '$lib/components/ui/data-table/index.js';
	import DataTable from '$lib/components/data-table.svelte';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import * as Dialog from '$lib/components/ui/dialog/index.js';

	let rows = $state<WebUser[]>([]);
	let error = $state('');

	// create dialog
	let createOpen = $state(false);
	let cUser = $state('');
	let cPass = $state('');
	let cRoles = $state('admin');
	let cErr = $state('');

	// reset-password dialog
	let resetOpen = $state(false);
	let rUser = $state('');
	let rPass = $state('');
	let rErr = $state('');

	async function load() {
		try {
			rows = await api.get<WebUser[]>('/webusers');
			error = '';
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	}
	onMount(load);

	function openCreate() {
		cUser = '';
		cPass = '';
		cRoles = 'admin';
		cErr = '';
		createOpen = true;
	}
	async function create() {
		const roles = cRoles.split(',').map((r) => r.trim()).filter(Boolean);
		try {
			await api.post('/webusers', { username: cUser, roles, password: cPass });
			toast.success(`Created web user ${cUser}`);
			createOpen = false;
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			cErr = (e as Error).message;
		}
	}

	function openReset(u: WebUser) {
		rUser = u.username;
		rPass = '';
		rErr = '';
		resetOpen = true;
	}
	async function reset() {
		try {
			await api.put(`/webusers/${encodeURIComponent(rUser)}`, { password: rPass });
			toast.success(`Password reset for ${rUser}`);
			resetOpen = false;
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			rErr = (e as Error).message;
		}
	}

	async function remove(u: WebUser) {
		if (!confirm(`Delete web user ${u.username}?`)) return;
		try {
			await api.del(`/webusers/${encodeURIComponent(u.username)}`);
			toast.success(`Deleted web user ${u.username}`);
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			toast.error((e as Error).message);
		}
	}

	const columns: ColumnDef<WebUser>[] = [
		{ accessorKey: 'username', header: 'Username' },
		{ id: 'roles', header: 'Roles', accessorFn: (u) => (u.roles ?? []).join(', ') },
		{ id: 'actions', header: '', enableSorting: false, cell: ({ row }) => renderSnippet(actionsCell, row.original) }
	];
</script>

{#snippet actionsCell(u: WebUser)}
	<div class="flex gap-2">
		<Button variant="ghost" size="sm" onclick={() => openReset(u)}>Reset password</Button>
		<Button variant="destructive" size="sm" onclick={() => remove(u)}>Delete</Button>
	</div>
{/snippet}

<div class="mb-2 flex items-center justify-between">
	<h1 class="text-2xl font-semibold">Web users</h1>
	<Button onclick={openCreate}>+ New web user</Button>
</div>
<p class="mb-4 text-sm text-muted-foreground">Local console login accounts.</p>
{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}
<DataTable data={rows} {columns} emptyMessage="No web users." />

<Dialog.Root bind:open={createOpen}>
	<Dialog.Content>
		<Dialog.Header><Dialog.Title>New web user</Dialog.Title></Dialog.Header>
		<div class="space-y-3">
			{#if cErr}<p class="text-sm text-destructive">{cErr}</p>{/if}
			<div class="space-y-1.5"><Label for="cu">Username</Label><Input id="cu" bind:value={cUser} /></div>
			<div class="space-y-1.5"><Label for="cp">Password</Label><Input id="cp" type="password" bind:value={cPass} /></div>
			<div class="space-y-1.5"><Label for="cr">Roles (comma-separated)</Label><Input id="cr" bind:value={cRoles} /></div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (createOpen = false)}>Cancel</Button>
			<Button onclick={create}>Create</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<Dialog.Root bind:open={resetOpen}>
	<Dialog.Content>
		<Dialog.Header><Dialog.Title>Reset password: {rUser}</Dialog.Title></Dialog.Header>
		<div class="space-y-3">
			{#if rErr}<p class="text-sm text-destructive">{rErr}</p>{/if}
			<div class="space-y-1.5"><Label for="rp">New password</Label><Input id="rp" type="password" bind:value={rPass} /></div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (resetOpen = false)}>Cancel</Button>
			<Button onclick={reset}>Reset</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
