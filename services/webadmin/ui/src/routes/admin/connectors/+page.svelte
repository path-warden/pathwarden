<script lang="ts">
	import { onMount } from 'svelte';
	import type { ColumnDef } from '@tanstack/table-core';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type { Connector } from '$lib/api/types';
	import DataTable from '$lib/components/data-table.svelte';

	let rows = $state<Connector[]>([]);
	let error = $state('');

	onMount(async () => {
		try {
			rows = await api.get<Connector[]>('/connectors');
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	});

	const columns: ColumnDef<Connector>[] = [
		{ accessorKey: 'name', header: 'Name' },
		{ accessorKey: 'issuer', header: 'Issuer' },
		{ accessorKey: 'scopes', header: 'Scopes' },
		{ accessorKey: 'login_path', header: 'Login' }
	];
</script>

<h1 class="mb-4 text-2xl font-semibold">SSO connectors</h1>
{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}
<DataTable data={rows} {columns} emptyMessage="No SSO connectors configured." />
