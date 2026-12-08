<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { api, AuthError, handleAuthError } from '$lib/api/client';
	import type { ConfigView } from '$lib/api/types';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import * as Alert from '$lib/components/ui/alert/index.js';
	import TriangleAlertIcon from '@lucide/svelte/icons/triangle-alert';

	let cfg = $state<ConfigView | null>(null);
	let error = $state('');
	let values = $state<Record<string, string>>({});

	async function load() {
		try {
			cfg = await api.get<ConfigView>('/config');
			error = '';
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		}
	}
	onMount(load);

	async function apply(path: string) {
		let value: unknown;
		try {
			value = JSON.parse(values[path] ?? '');
		} catch {
			toast.error('Value must be valid JSON');
			return;
		}
		try {
			const r = await api.put<{ outcome?: string }>('/config', { path, value });
			toast.success(`${path}: ${r?.outcome ?? 'applied'}`);
			values[path] = '';
			await load();
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			toast.error((e as Error).message);
		}
	}

	const mutableFields = $derived(
		Object.entries(cfg?.mutability ?? {})
			.filter(([, v]) => v)
			.map(([k]) => k)
	);
</script>

<h1 class="mb-4 text-2xl font-semibold">Configuration</h1>
{#if error}<p class="mb-4 text-sm text-destructive">Error: {error}</p>{/if}

{#if cfg}
	{#if cfg.pending_restart?.length}
		<Alert.Root class="mb-4">
			<TriangleAlertIcon class="size-4" />
			<Alert.Title>Pending restart</Alert.Title>
			<Alert.Description>{cfg.pending_restart.join(', ')}</Alert.Description>
		</Alert.Root>
	{/if}

	<h2 class="mb-2 text-lg font-medium">Runtime-editable</h2>
	<div class="space-y-2">
		{#each cfg.runtime_mutable_paths as path (path)}
			<div class="flex items-center gap-2">
				<code class="min-w-64 text-sm">{path}</code>
				<Input class="max-w-xs" placeholder="new JSON value, e.g. 50" bind:value={values[path]} />
				<Button size="sm" onclick={() => apply(path)}>Apply</Button>
			</div>
		{/each}
	</div>

	{#if mutableFields.length}
		<h2 class="mb-2 mt-6 text-lg font-medium">Runtime-mutable fields</h2>
		<div class="flex flex-wrap gap-2">
			{#each mutableFields as f (f)}<Badge variant="secondary">{f}</Badge>{/each}
		</div>
	{/if}

	<h2 class="mb-2 mt-6 text-lg font-medium">Effective (secrets redacted)</h2>
	<pre class="overflow-auto rounded-md border bg-muted/40 p-3 text-xs">{JSON.stringify(cfg.effective, null, 2)}</pre>
{/if}
