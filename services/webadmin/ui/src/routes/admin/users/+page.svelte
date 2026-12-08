<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import type { ColumnDef } from '@tanstack/table-core';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type { ScimUser, Group } from '$lib/api/types';
	import { renderSnippet } from '$lib/components/ui/data-table/index.js';
	import DataTable from '$lib/components/data-table.svelte';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import * as Dialog from '$lib/components/ui/dialog/index.js';

	let users = $state<ScimUser[]>([]);
	let groups = $state<Group[]>([]);
	let error = $state('');

	let userOpen = $state(false);
	let newUser = $state('');
	let groupOpen = $state(false);
	let newGroup = $state('');
	let bindOpen = $state(false);
	let bindGroup = $state('');
	let bindRoles = $state('');

	const uname = (u: ScimUser) => u.userName ?? u.name ?? '';

	async function load() {
		try {
			[users, groups] = await Promise.all([api.get<ScimUser[]>('/users'), api.get<Group[]>('/groups')]);
			error = '';
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	}
	onMount(load);

	async function createUser() {
		try {
			await api.post('/users', { username: newUser, display_name: '' });
			toast.success(`Created user ${newUser}`);
			userOpen = false;
			newUser = '';
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			toast.error((e as Error).message);
		}
	}
	async function deleteUser(u: ScimUser) {
		if (!confirm(`Delete user ${uname(u)}?`)) return;
		try {
			await api.del(`/users/${encodeURIComponent(uname(u))}`);
			toast.success(`Deleted ${uname(u)}`);
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			toast.error((e as Error).message);
		}
	}
	async function createGroup() {
		try {
			await api.post('/groups', { name: newGroup, members: [] });
			toast.success(`Created group ${newGroup}`);
			groupOpen = false;
			newGroup = '';
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			toast.error((e as Error).message);
		}
	}
	async function deleteGroup(g: Group) {
		if (!confirm(`Delete group ${g.name}?`)) return;
		try {
			await api.del(`/groups/${encodeURIComponent(g.name)}`);
			toast.success(`Deleted ${g.name}`);
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			toast.error((e as Error).message);
		}
	}
	function openBind(g: Group) {
		bindGroup = g.name;
		bindRoles = '';
		bindOpen = true;
	}
	async function saveBinding() {
		const roles = bindRoles.split(',').map((r) => r.trim()).filter(Boolean);
		try {
			const r = await api.put<{ unknown_roles?: string[] }>(`/groups/${encodeURIComponent(bindGroup)}/binding`, { roles });
			bindOpen = false;
			if (r && r.unknown_roles && r.unknown_roles.length) {
				toast.warning(`Binding saved; unknown roles: ${r.unknown_roles.join(', ')}`);
			} else {
				toast.success('Binding updated');
			}
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			toast.error((e as Error).message);
		}
	}

	const userColumns: ColumnDef<ScimUser>[] = [
		{ id: 'user', header: 'User', accessorFn: uname },
		{ id: 'actions', header: '', enableSorting: false, cell: ({ row }) => renderSnippet(userActions, row.original) }
	];
	const groupColumns: ColumnDef<Group>[] = [
		{ accessorKey: 'name', header: 'Group' },
		{ id: 'members', header: 'Members', accessorFn: (g) => (g.members ?? []).join(', ') || '—' },
		{ id: 'actions', header: '', enableSorting: false, cell: ({ row }) => renderSnippet(groupActions, row.original) }
	];
</script>

{#snippet userActions(u: ScimUser)}
	<Button variant="destructive" size="sm" onclick={() => deleteUser(u)}>Delete</Button>
{/snippet}
{#snippet groupActions(g: Group)}
	<div class="flex gap-2">
		<Button variant="ghost" size="sm" onclick={() => openBind(g)}>Edit binding</Button>
		<Button variant="destructive" size="sm" onclick={() => deleteGroup(g)}>Delete</Button>
	</div>
{/snippet}

{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}

<div class="mb-2 flex items-center justify-between">
	<h1 class="text-2xl font-semibold">SCIM users</h1>
	<Button onclick={() => { newUser = ''; userOpen = true; }}>+ New user</Button>
</div>
<p class="mb-4 text-sm text-muted-foreground">Provisioned identities (distinct from local web users).</p>
<DataTable data={users} columns={userColumns} emptyMessage="No SCIM users." />

<div class="mb-2 mt-8 flex items-center justify-between">
	<h2 class="text-xl font-semibold">Groups</h2>
	<Button onclick={() => { newGroup = ''; groupOpen = true; }}>+ New group</Button>
</div>
<DataTable data={groups} columns={groupColumns} emptyMessage="No groups." />

<Dialog.Root bind:open={userOpen}>
	<Dialog.Content>
		<Dialog.Header><Dialog.Title>New SCIM user</Dialog.Title></Dialog.Header>
		<div class="space-y-1.5"><Label for="nu">Username</Label><Input id="nu" bind:value={newUser} /></div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (userOpen = false)}>Cancel</Button>
			<Button onclick={createUser}>Create</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<Dialog.Root bind:open={groupOpen}>
	<Dialog.Content>
		<Dialog.Header><Dialog.Title>New group</Dialog.Title></Dialog.Header>
		<div class="space-y-1.5"><Label for="ng">Group name</Label><Input id="ng" bind:value={newGroup} /></div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (groupOpen = false)}>Cancel</Button>
			<Button onclick={createGroup}>Create</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<Dialog.Root bind:open={bindOpen}>
	<Dialog.Content>
		<Dialog.Header>
			<Dialog.Title>Role binding: {bindGroup}</Dialog.Title>
			<Dialog.Description>Roles granted to members of this group.</Dialog.Description>
		</Dialog.Header>
		<div class="space-y-1.5"><Label for="br">Roles (comma-separated)</Label><Input id="br" bind:value={bindRoles} /></div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (bindOpen = false)}>Cancel</Button>
			<Button onclick={saveBinding}>Save</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
