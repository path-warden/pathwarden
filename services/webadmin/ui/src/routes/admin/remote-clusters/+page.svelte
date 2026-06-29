<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import type { ColumnDef } from '@tanstack/table-core';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type { RemoteCluster, FederationToken } from '$lib/api/types';
	import { tsfmt } from '$lib/api/util';
	import { renderSnippet } from '$lib/components/ui/data-table/index.js';
	import DataTable from '$lib/components/data-table.svelte';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import * as Dialog from '$lib/components/ui/dialog/index.js';

	let rows = $state<RemoteCluster[]>([]);
	let error = $state('');
	let tokenOpen = $state(false);
	let mintedToken = $state('');

	async function load() {
		try {
			rows = await api.get<RemoteCluster[]>('/federation/remote_clusters');
			error = '';
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	}
	onMount(load);

	async function mint() {
		try {
			const t = await api.post<FederationToken>('/federation/tokens', {});
			mintedToken = t.token;
			tokenOpen = true;
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			toast.error((e as Error).message);
		}
	}

	async function revoke(rc: RemoteCluster) {
		if (!confirm(`Revoke leaf cluster ${rc.name}? Its reverse tunnel will be refused.`)) return;
		try {
			await api.del(`/federation/remote_clusters/${encodeURIComponent(rc.name)}`);
			toast.success(`Revoked ${rc.name}`);
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			toast.error((e as Error).message);
		}
	}

	async function copyToken() {
		try {
			await navigator.clipboard.writeText(mintedToken);
			toast.success('Token copied to clipboard');
		} catch {
			/* clipboard may be unavailable; the token is visible to copy manually */
		}
	}

	const columns: ColumnDef<RemoteCluster>[] = [
		{ accessorKey: 'name', header: 'Leaf cluster' },
		{
			accessorKey: 'online',
			header: 'Tunnel',
			cell: ({ row }) => renderSnippet(onlineCell, row.original.online)
		},
		{
			accessorKey: 'enabled',
			header: 'Enabled',
			cell: ({ row }) => renderSnippet(boolCell, row.original.enabled)
		},
		{
			accessorKey: 'created_at_unix',
			header: 'Joined',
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

{#snippet onlineCell(online: boolean)}
	<Badge variant={online ? 'default' : 'secondary'}>{online ? 'online' : 'offline'}</Badge>
{/snippet}
{#snippet boolCell(v: boolean)}
	<Badge variant={v ? 'default' : 'secondary'}>{v ? 'yes' : 'no'}</Badge>
{/snippet}
{#snippet actionsCell(rc: RemoteCluster)}
	<Button variant="destructive" size="sm" onclick={() => revoke(rc)}>Revoke</Button>
{/snippet}

<div class="mb-4 flex items-center justify-between">
	<h1 class="text-2xl font-semibold">Remote clusters</h1>
	<Button onclick={mint}>+ Mint join token</Button>
</div>
{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}
<DataTable data={rows} {columns} emptyMessage="No leaf clusters connected." />

<Dialog.Root bind:open={tokenOpen}>
	<Dialog.Content class="max-w-lg">
		<Dialog.Header>
			<Dialog.Title>Trusted-cluster join token</Dialog.Title>
			<Dialog.Description>
				Copy this token now — it is shown only once. A leaf admin runs
				<code>pathwardctl federation join</code> with it to establish trust.
			</Dialog.Description>
		</Dialog.Header>
		<pre class="overflow-x-auto rounded bg-muted p-3 font-mono text-xs">{mintedToken}</pre>
		<Dialog.Footer>
			<Button variant="outline" onclick={copyToken}>Copy</Button>
			<Button onclick={() => (tokenOpen = false)}>Done</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
