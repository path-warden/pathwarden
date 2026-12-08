<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import type { ColumnDef } from '@tanstack/table-core';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type {
		CleanupStatus,
		UnownedPathway,
		ForceHidePathwayResponse,
		Pathway,
		PathwayBackendOptions
	} from '$lib/api/types';
	import { tsfmt } from '$lib/api/util';
	import { renderSnippet } from '$lib/components/ui/data-table/index.js';
	import DataTable from '$lib/components/data-table.svelte';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import * as Dialog from '$lib/components/ui/dialog/index.js';

	let cleanup = $state<CleanupStatus[]>([]);
	let unowned = $state<UnownedPathway[]>([]);
	let rows = $state<Pathway[]>([]);
	let backendOptions = $state<PathwayBackendOptions>({ backends: [], default_backend: null });
	let error = $state('');

	// create dialog
	let createOpen = $state(false);
	let cBackend = $state('');
	let cImage = $state('');
	let cVcpus = $state(1);
	let cMem = $state(512);
	let cNetwork = $state('in_memory');
	let cUnrestricted = $state(false);
	let cTtl = $state(3600);
	let cRoles = $state('');
	let cErr = $state('');

	const networkOptions = ['in_memory', 'tap', 'vsock', 'user_mode'];

	async function load() {
		try {
			const [pathways, options, cleanupStatus, unownedStatus] = await Promise.all([
				api.get<Pathway[]>('/pathways'),
				api.get<PathwayBackendOptions>('/pathways/backends'),
				api.get<CleanupStatus[]>('/pathways/cleanup'),
				api.get<UnownedPathway[]>('/pathways/unowned')
			]);
			rows = pathways;
			backendOptions = options;
			cleanup = cleanupStatus.filter((s) => s.quarantined);
			unowned = unownedStatus;
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	}
	onMount(load);

	function openCreate() {
		cBackend = backendOptions.default_backend ?? backendOptions.backends[0] ?? '';
		cImage = '';
		cVcpus = 1;
		cMem = 512;
		cNetwork = 'in_memory';
		cUnrestricted = false;
		cTtl = 3600;
		cRoles = '';
		cErr = '';
		createOpen = true;
	}

	async function create() {
		const roles = cRoles
			.split(',')
			.map((r) => r.trim())
			.filter(Boolean);
		try {
			await api.post('/pathways', {
				backend: cBackend.trim(),
				image: cImage.trim() || undefined,
				vcpus: cVcpus,
				mem_mib: cMem,
				network: cNetwork,
				unrestricted_egress: cUnrestricted,
				ttl_secs: cTtl,
				roles
			});
			toast.success('Pathway created');
			createOpen = false;
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			cErr = (e as Error).message;
		}
	}

	async function terminate(p: Pathway) {
		if (!confirm(`Terminate pathway ${p.id}?`)) return;
		try {
			await api.del(`/pathways/${encodeURIComponent(p.id)}`);
			toast.success(`Terminated ${p.id}`);
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			toast.error((e as Error).message);
		}
	}

	async function forceHide(p: Pathway) {
		if (
			!confirm(
				`Hide pathway ${p.id} from operator listings? This is not physical deletion: runtime cleanup and the quota reservation remain pending until cleanup is confirmed.`
			)
		)
			return;
		try {
			const response = await api.post<ForceHidePathwayResponse>(
				`/pathways/${encodeURIComponent(p.id)}/force-hide`
			);
			if (response.status !== 'cleanup_pending' || response.quota_retained !== true) {
				throw new Error('Unexpected force-hide response');
			}
			toast.warning(
				`Hidden ${p.id}: cleanup_pending; runtime cleanup and quota reservation remain pending.`
			);
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			toast.error((e as Error).message);
		}
	}
	async function retryCleanup(status: CleanupStatus) {
		const id = status.identity.runtime.pathway_id;
		try {
			await api.post(`/pathways/${encodeURIComponent(id)}/cleanup`, {
				queue: status.queue,
				expected_revision: status.status_revision
			});
			toast.success(`Cleanup retry admitted for ${id}`);
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			toast.error((e as Error).message);
		}
	}

	const columns: ColumnDef<Pathway>[] = [
		{ accessorKey: 'id', header: 'ID' },
		{ accessorKey: 'owner', header: 'Owner' },
		{
			id: 'backend',
			header: 'Backend',
			accessorFn: (p) => p.backend + (p.host_id ? ` @ ${p.host_id}` : '')
		},
		{
			accessorKey: 'status',
			header: 'Status',
			cell: ({ row }) => renderSnippet(statusCell, row.original.status)
		},
		{
			accessorKey: 'expires_at_unix',
			header: 'Expires',
			cell: ({ row }) => tsfmt(row.original.expires_at_unix)
		},
		{
			id: 'actions',
			header: '',
			enableSorting: false,
			cell: ({ row }) => renderSnippet(actionsCell, row.original)
		}
	];
</script>

{#snippet statusCell(status: string)}
	<Badge variant="secondary">{status}</Badge>
{/snippet}
{#snippet actionsCell(p: Pathway)}
	<div class="flex gap-2">
		<Button variant="outline" size="sm" onclick={() => forceHide(p)}>Hide (cleanup pending)</Button>
		<Button variant="destructive" size="sm" onclick={() => terminate(p)}>Terminate</Button>
	</div>
{/snippet}

<div class="mb-4 flex items-center justify-between">
	<h1 class="text-2xl font-semibold">Pathways</h1>
	<Button onclick={openCreate}>+ Add Pathway</Button>
</div>
{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}
{#if unowned.length}
	<div class="mb-4 rounded border border-destructive p-3 text-sm">
		<p class="font-semibold">Unowned allocations — admission blocked</p>
		<p>Original evidence is retained. Authenticated ownership migration or operator cleanup is required; no capacity has been released.</p>
		{#each unowned as record (record.source_key + record.source_revision)}
			<p class="mt-2">{record.source_key}: {record.reason} (revision {record.source_revision})</p>
		{/each}
	</div>
{/if}
{#if cleanup.length}
	<div class="mb-4 rounded border border-destructive p-3 text-sm">
		<p class="font-semibold">Cleanup quarantined</p>
		{#each cleanup as status (status.identity.runtime.pathway_id + status.queue)}
			<div class="mt-2 flex items-center justify-between gap-2">
				<span>{status.identity.runtime.pathway_id} ({status.queue}): {status.reason ?? 'operator action required'}; quota retained.</span>
				<Button variant="outline" size="sm" onclick={() => retryCleanup(status)}>Retry cleanup</Button>
			</div>
		{/each}
	</div>
{/if}
<DataTable data={rows} {columns} emptyMessage="No pathways." />

<Dialog.Root bind:open={createOpen}>
	<Dialog.Content class="max-w-lg">
		<div class="space-y-3">
			{#if cErr}<p class="text-sm text-destructive">{cErr}</p>{/if}
			<div class="space-y-1.5">
				<Label for="pb">Backend</Label>
				<select
					id="pb"
					bind:value={cBackend}
					disabled={backendOptions.backends.length === 0}
					class="border-input bg-background flex h-9 w-full rounded-md border px-3 py-1 text-sm"
				>
					{#each backendOptions.backends as backend (backend)}
						<option value={backend}>{backend}</option>
					{/each}
				</select>
			</div>
			<div class="space-y-1.5">
				<Label for="pi">Image (OCI ref; blank = scratch)</Label>
				<Input id="pi" bind:value={cImage} />
			</div>
			<div class="flex gap-2">
				<div class="flex-1 space-y-1.5">
					<Label for="pv">vCPUs</Label>
					<Input id="pv" type="number" bind:value={cVcpus} />
				</div>
				<div class="flex-1 space-y-1.5">
					<Label for="pm">Memory (MiB)</Label>
					<Input id="pm" type="number" bind:value={cMem} />
				</div>
			</div>
			<div class="space-y-1.5">
				<Label for="pn">Network</Label>
				<select
					id="pn"
					bind:value={cNetwork}
					class="border-input bg-background flex h-9 w-full rounded-md border px-3 py-1 text-sm"
				>
					{#each networkOptions as n (n)}
						<option value={n}>{n}</option>
					{/each}
				</select>
			</div>
			<label class="flex items-center gap-2 text-sm">
				<input type="checkbox" bind:checked={cUnrestricted} />
				Unrestricted egress
			</label>
			<div class="space-y-1.5">
				<Label for="pt">TTL (seconds)</Label>
				<Input id="pt" type="number" bind:value={cTtl} />
			</div>
			<div class="space-y-1.5">
				<Label for="pr">Roles (comma-separated)</Label>
				<Input id="pr" bind:value={cRoles} />
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (createOpen = false)}>Cancel</Button>
			<Button onclick={create}>Create</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
