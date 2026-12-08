<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import type { ColumnDef } from '@tanstack/table-core';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type { Relay, CreateRelayResp } from '$lib/api/types';
	import { tsfmt } from '$lib/api/util';
	import { renderSnippet } from '$lib/components/ui/data-table/index.js';
	import DataTable from '$lib/components/data-table.svelte';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import * as Dialog from '$lib/components/ui/dialog/index.js';

	let rows = $state<Relay[]>([]);
	let error = $state('');

	// create dialog
	let createOpen = $state(false);
	let cNode = $state('');
	let cRoles = $state('node,app,proxy');
	let cApps = $state<{ id: string; name: string; uri: string }[]>([
		{ id: crypto.randomUUID(), name: '', uri: '' }
	]);
	let cTtl = $state(3600);
	let cErr = $state('');

	// result dialog (token shown once)
	let resultOpen = $state(false);
	let resultToken = $state('');
	let resultYaml = $state('');

	const ttlOptions = [
		{ secs: 3600, label: '1 hour' },
		{ secs: 43200, label: '12 hours' },
		{ secs: 86400, label: '24 hours' },
		{ secs: 604800, label: '7 days' }
	];

	async function load() {
		try {
			rows = await api.get<Relay[]>('/relays');
			error = '';
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	}
	onMount(load);

	function openCreate() {
		cNode = '';
		cRoles = 'node,app,proxy';
		cApps = [{ id: crypto.randomUUID(), name: '', uri: '' }];
		cTtl = 3600;
		cErr = '';
		createOpen = true;
	}
	function addApp() {
		cApps = [...cApps, { id: crypto.randomUUID(), name: '', uri: '' }];
	}
	function removeApp(id: string) {
		cApps = cApps.filter((a) => a.id !== id);
	}

	async function create() {
		const roles = cRoles
			.split(',')
			.map((r) => r.trim())
			.filter(Boolean);
		const apps = cApps
			.map((a) => ({ name: a.name.trim(), uri: a.uri.trim() }))
			.filter((a) => a.name && a.uri);
		if (!cNode.trim()) {
			cErr = 'Node name is required.';
			return;
		}
		if (apps.length === 0) {
			cErr = 'At least one app (name + uri) is required.';
			return;
		}
		try {
			const resp = await api.post<CreateRelayResp>('/relays', {
				node_name: cNode.trim(),
				roles,
				apps,
				ttl_secs: cTtl
			});
			createOpen = false;
			resultToken = resp.token;
			resultYaml = resp.yaml;
			resultOpen = true;
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			cErr = (e as Error).message;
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

	function downloadYaml() {
		const blob = new Blob([resultYaml], { type: 'text/yaml' });
		const url = URL.createObjectURL(blob);
		const a = document.createElement('a');
		a.href = url;
		a.download = `${cNode || 'relay'}.yaml`;
		a.click();
		URL.revokeObjectURL(url);
	}

	const columns: ColumnDef<Relay>[] = [
		{ accessorKey: 'id', header: 'ID' },
		{
			accessorKey: 'kind',
			header: 'Kind',
			cell: ({ row }) => renderSnippet(kindCell, row.original.kind)
		},
		{
			accessorKey: 'connected_at_unix',
			header: 'Connected',
			cell: ({ row }) => tsfmt(row.original.connected_at_unix)
		}
	];
</script>

{#snippet kindCell(kind: string)}
	<Badge variant="secondary">{kind}</Badge>
{/snippet}

<div class="mb-4 flex items-center justify-between">
	<h1 class="text-2xl font-semibold">Relays</h1>
	<Button onclick={openCreate}>+ Add Relay</Button>
</div>
<p class="mb-4 text-sm text-muted-foreground">
	Direct-cluster relays. Pathway tunnels appear on the Pathways page; leaf-cluster tunnels on the
	Remote clusters page.
</p>
{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}
<DataTable data={rows} {columns} emptyMessage="No direct-cluster relays connected." />

<!-- Add Relay form -->
<Dialog.Root bind:open={createOpen}>
	<Dialog.Content class="max-w-lg">
		<Dialog.Header><Dialog.Title>Add relay</Dialog.Title></Dialog.Header>
		<div class="space-y-3">
			{#if cErr}<p class="text-sm text-destructive">{cErr}</p>{/if}
			<div class="space-y-1.5">
				<Label for="rn">Node name</Label>
				<Input id="rn" bind:value={cNode} placeholder="relay-1" />
			</div>
			<div class="space-y-1.5">
				<Label for="rr">Roles (comma-separated)</Label>
				<Input id="rr" bind:value={cRoles} />
			</div>
			<div class="space-y-1.5">
				<Label>Advertised apps</Label>
				{#each cApps as app (app.id)}
					<div class="flex gap-2">
						<Input placeholder="name" bind:value={app.name} />
						<Input placeholder="tcp://host:port" bind:value={app.uri} />
						{#if cApps.length > 1}
							<Button variant="ghost" size="sm" onclick={() => removeApp(app.id)}>✕</Button>
						{/if}
					</div>
				{/each}
				<Button variant="outline" size="sm" onclick={addApp}>+ Add app</Button>
			</div>
			<div class="space-y-1.5">
				<Label for="rt">Join token validity</Label>
				<select
					id="rt"
					bind:value={cTtl}
					class="border-input bg-background ring-offset-background flex h-9 w-full rounded-md border px-3 py-1 text-sm"
				>
					{#each ttlOptions as o (o.secs)}
						<option value={o.secs}>{o.label}</option>
					{/each}
				</select>
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (createOpen = false)}>Cancel</Button>
			<Button onclick={create}>Create</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Result: token (once) + generated YAML -->
<Dialog.Root bind:open={resultOpen}>
	<Dialog.Content class="max-w-2xl">
		<Dialog.Header>
			<Dialog.Title>Relay created</Dialog.Title>
			<Dialog.Description>
				Copy the join token now — it is shown only once and cannot be retrieved again. The token is
				supplied to the relay via <code>--token</code> / <code>PATHWARD_JOIN_TOKEN</code>; it is not
				part of the YAML.
			</Dialog.Description>
		</Dialog.Header>
		<div class="space-y-3">
			<div>
				<Label>Join token</Label>
				<pre class="mt-1 overflow-x-auto rounded bg-muted p-3 font-mono text-xs">{resultToken}</pre>
				<Button class="mt-1" variant="outline" size="sm" onclick={() => copyText(resultToken, 'Token')}>
					Copy token
				</Button>
			</div>
			<div>
				<Label>Relay config (YAML)</Label>
				<pre class="mt-1 max-h-64 overflow-auto rounded bg-muted p-3 font-mono text-xs">{resultYaml}</pre>
				<div class="mt-1 flex gap-2">
					<Button variant="outline" size="sm" onclick={() => copyText(resultYaml, 'YAML')}>
						Copy YAML
					</Button>
					<Button variant="outline" size="sm" onclick={downloadYaml}>Download YAML</Button>
				</div>
			</div>
		</div>
		<Dialog.Footer>
			<Button onclick={() => (resultOpen = false)}>Done</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
