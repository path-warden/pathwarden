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
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import * as Dialog from '$lib/components/ui/dialog/index.js';

	let rows = $state<RemoteCluster[]>([]);
	let error = $state('');

	// create-config form
	let createOpen = $state(false);
	let fLeafName = $state('');
	let fRoleMap = $state('');
	let fTtl = $state(3600);

	// result dialog
	let resultOpen = $state(false);
	let token = $state('');
	let helmSnippet = $state('');
	let cliSnippet = $state('');

	const ttlOptions = [
		{ secs: 3600, label: '1 hour' },
		{ secs: 43200, label: '12 hours' },
		{ secs: 86400, label: '24 hours' },
		{ secs: 604800, label: '7 days' }
	];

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

	function openCreate() {
		fLeafName = '';
		fRoleMap = '';
		fTtl = 3600;
		createOpen = true;
	}

	async function create() {
		try {
			const t = await api.post<FederationToken>('/federation/tokens', { ttl_secs: fTtl });
			token = t.token;
			const roleMapLine = fRoleMap.trim() ? `  roleMap: "${fRoleMap.trim()}"\n` : '';
			helmSnippet =
				`federation:\n` +
				`  name: "${t.cluster_name}"\n` +
				`  rootAddr: "${t.root_addr}"\n` +
				`  tunnelAddr: "${t.tunnel_addr}"\n` +
				roleMapLine +
				`# token is a SECRET — provide via secrets.federationToken, do not commit:\n` +
				`#   token: "${t.token}"`;
			const mapArg = fRoleMap.trim() ? ` \\\n  --map ${fRoleMap.trim()}` : '';
			cliSnippet =
				`pathwardctl federation join \\\n` +
				`  --name ${t.cluster_name} \\\n` +
				`  --root-addr ${t.root_addr} \\\n` +
				`  --tunnel-addr ${t.tunnel_addr} \\\n` +
				`  --token ${t.token}` +
				mapArg;
			createOpen = false;
			resultOpen = true;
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

	async function copyText(text: string, what: string) {
		try {
			await navigator.clipboard.writeText(text);
			toast.success(`${what} copied to clipboard`);
		} catch {
			/* clipboard may be unavailable; the value is visible to copy manually */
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
	<Button onclick={openCreate}>+ Add leaf cluster</Button>
</div>
{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}
<DataTable data={rows} {columns} emptyMessage="No leaf clusters connected." />

<!-- Create leaf-join config -->
<Dialog.Root bind:open={createOpen}>
	<Dialog.Content class="max-w-lg">
		<Dialog.Header>
			<Dialog.Title>Add leaf cluster</Dialog.Title>
			<Dialog.Description>
				Mints a single-use join token and assembles the configuration the leaf operator applies on
				the leaf cluster.
			</Dialog.Description>
		</Dialog.Header>
		<div class="space-y-3">
			<div class="space-y-1.5">
				<Label for="ln">Leaf cluster name (for your reference)</Label>
				<Input id="ln" bind:value={fLeafName} placeholder="leaf-east" />
			</div>
			<div class="space-y-1.5">
				<Label for="lm">Role map (optional, e.g. <code>remote=local1,local2</code>)</Label>
				<Input id="lm" bind:value={fRoleMap} />
			</div>
			<div class="space-y-1.5">
				<Label for="lt">Token validity</Label>
				<select
					id="lt"
					bind:value={fTtl}
					class="border-input bg-background flex h-9 w-full rounded-md border px-3 py-1 text-sm"
				>
					{#each ttlOptions as o (o.secs)}
						<option value={o.secs}>{o.label}</option>
					{/each}
				</select>
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (createOpen = false)}>Cancel</Button>
			<Button onclick={create}>Generate</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Result: token + assembled leaf config -->
<Dialog.Root bind:open={resultOpen}>
	<Dialog.Content class="max-w-2xl">
		<Dialog.Header>
			<Dialog.Title>Leaf join configuration</Dialog.Title>
			<Dialog.Description>
				Copy this now — the token is shown only once. Apply one of the following on the leaf cluster.
			</Dialog.Description>
		</Dialog.Header>
		<div class="space-y-3">
			<div>
				<Label>Join token (secret)</Label>
				<pre class="mt-1 overflow-x-auto rounded bg-muted p-3 font-mono text-xs">{token}</pre>
				<Button class="mt-1" variant="outline" size="sm" onclick={() => copyText(token, 'Token')}>
					Copy token
				</Button>
			</div>
			<div>
				<Label>Helm values (leaf)</Label>
				<pre class="mt-1 max-h-48 overflow-auto rounded bg-muted p-3 font-mono text-xs">{helmSnippet}</pre>
				<Button class="mt-1" variant="outline" size="sm" onclick={() => copyText(helmSnippet, 'Helm values')}>
					Copy Helm values
				</Button>
			</div>
			<div>
				<Label>pathwardctl (run on the leaf)</Label>
				<pre class="mt-1 max-h-48 overflow-auto rounded bg-muted p-3 font-mono text-xs">{cliSnippet}</pre>
				<Button class="mt-1" variant="outline" size="sm" onclick={() => copyText(cliSnippet, 'Command')}>
					Copy command
				</Button>
			</div>
		</div>
		<Dialog.Footer>
			<Button onclick={() => (resultOpen = false)}>Done</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
