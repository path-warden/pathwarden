<script lang="ts">
	import { onMount } from 'svelte';
	import type { ColumnDef } from '@tanstack/table-core';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type { Connector } from '$lib/api/types';
	import DataTable from '$lib/components/data-table.svelte';
	import CandidateManager from '$lib/components/candidate-manager.svelte';

	let rows = $state<Connector[]>([]);
	let error = $state('');
	type Health = { connector: string; available: boolean; ownership: string; failed_stage: string | null; last_success_unix: number | null; pin_expires_at_unix: number | null; key_expires_at_unix: number | null; expiry_warning: boolean; material_drift: boolean };
	let health = $state<Health[]>([]);

	onMount(async () => {
		try {
			const [connectors, report] = await Promise.all([api.get<Connector[]>('/connectors'), api.get<{connectors: Health[]}>('/connectors/health')]);
			rows = connectors; health = report.connectors;
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	});

	const columns: ColumnDef<Connector>[] = [
		{ accessorKey: 'name', header: 'Name' },
		{ accessorKey: 'issuer', header: 'Issuer' },
		{ accessorKey: 'kind', header: 'Protocol' },
		{ accessorKey: 'revision', header: 'Active revision' }
	];
</script>

<h1 class="mb-4 text-2xl font-semibold">SSO connectors</h1>
{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}
<DataTable data={rows} {columns} emptyMessage="No SSO connectors configured." />
{#if health.length}
<section class="mt-6"><h2 class="text-xl font-semibold">Connector health on this replica</h2>
<ul>{#each health as item}<li class="mt-2"><strong>{item.connector}</strong> ({item.ownership}): {item.available ? 'available' : item.failed_stage ?? 'unavailable'}; last verified: {item.last_success_unix ? new Date(item.last_success_unix*1000).toISOString() : 'never'}.
{#if item.material_drift}Test and publish the rotated material before using this connector.{/if}
{#if item.pin_expires_at_unix} Pin expires: {new Date(item.pin_expires_at_unix * 1000).toISOString()}.{/if}
{#if item.key_expires_at_unix} Key expires: {new Date(item.key_expires_at_unix * 1000).toISOString()}.{/if}
{#if item.expiry_warning} Rotation due.{/if}</li>{/each}</ul></section>
{/if}
<CandidateManager />
