<script lang="ts">
	import { oktaPolicy, AuthError, handleAuthError } from '$lib/api/client';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Button } from '$lib/components/ui/button/index.js';

	type MatcherKind = 'all' | 'id' | 'name' | 'glob' | 'regex';
	type RuleKind = '' | 'app' | 'group';
	type Props = { tenant: string; integration: string; revision: number; target: string; busy?: boolean };
	let { tenant, integration, revision, target, busy = false }: Props = $props();

	let catalogVersion = $state('');
	let expectedVersion = $state('');
	let priority = $state('1');
	let matcherKind = $state<MatcherKind>('id');
	let matcherValue = $state('');
	let ruleKind = $state<RuleKind>('');
	let label = $state('');
	let owners = $state('');
	let requesters = $state('');
	let lookupPriority = $state('1');
	let operation = $state<'create_rule' | 'update_rule' | 'delete_rule'>('create_rule');
	let ownerKind = $state<'app' | 'group'>('app');
	let ownerId = $state('');
	let ownerOwners = $state('');
	let ownerRequesters = $state('');
	let result = $state<Record<string, unknown> | null>(null);
	let error = $state('');
	let notice = $state('');
	let localBusy = $state(false);
	let observedTarget = $state('');
	let inputTarget = $state('');
	let sequence = 0;

	$effect(() => {
		const current = `${target}\u0000${revision}`;
		if (inputTarget && inputTarget !== current) {
			sequence++;
			result = null;
			notice = '';
			error = '';
			observedTarget = '';
			localBusy = false;
			catalogVersion = ''; expectedVersion = '';
			priority = '1'; lookupPriority = '1'; operation = 'create_rule';
			matcherKind = 'id'; matcherValue = ''; ruleKind = ''; label = ''; owners = ''; requesters = '';
			ownerId = ''; ownerOwners = ''; ownerRequesters = '';
		}
		inputTarget = current;
	});

	function list(value: string) { return value.split(',').map((item) => item.trim()).filter(Boolean); }
	function number(value: string, name: string) {
		const parsed = Number(value);
		if (!Number.isSafeInteger(parsed) || parsed < 0) throw new Error(`${name} must be a whole number.`);
		return parsed;
	}
	function rule() {
		const p = number(priority, 'Priority');
		if (!label.trim()) throw new Error('A label is required.');
		if (matcherKind !== 'all' && !matcherValue.trim()) throw new Error('Enter a value for the selected matcher.');
		return {
			priority: p,
			matcher: matcherKind === 'all' ? 'all' : { [matcherKind]: { value: matcherValue.trim() } },
			label: label.trim(), owners: list(owners), requesters: list(requesters),
			...(ruleKind ? { kind: ruleKind } : {})
		};
	}
	function versions() {
		return { expected_version: number(expectedVersion, 'Expected policy version'), catalog_version: number(catalogVersion, 'Catalog version') };
	}
	function targetSnapshot() { return `${target}\u0000${revision}`; }
	function stale(snapshot: string) { return snapshot !== targetSnapshot(); }
	function canWrite() { return observedTarget === targetSnapshot() && Array.isArray(result?.rules); }
	function selectRule(value: unknown) {
		if (!value || typeof value !== 'object') return;
		const r = value as Record<string, unknown>; const matcher = r.matcher;
		const key = matcher === 'all' ? 'all' : matcher && typeof matcher === 'object' ? Object.keys(matcher)[0] : 'id';
		matcherKind = (['all', 'id', 'name', 'glob', 'regex'].includes(key) ? key : 'id') as MatcherKind;
		matcherValue = matcherKind === 'all' ? '' : String((matcher as Record<string, unknown>)?.[matcherKind] && typeof (matcher as Record<string, unknown>)[matcherKind] === 'object' ? ((matcher as Record<string, unknown>)[matcherKind] as Record<string, unknown>).value ?? '' : '');
		priority = String(r.priority ?? ''); lookupPriority = priority; label = String(r.label ?? '');
		owners = Array.isArray(r.owners) ? r.owners.join(', ') : ''; requesters = Array.isArray(r.requesters) ? r.requesters.join(', ') : '';
		ruleKind = r.kind === 'app' || r.kind === 'group' ? r.kind : '';
		operation = 'update_rule';
	}
	async function ownersEdit() {
		error = ''; notice = ''; localBusy = true; const snapshot = targetSnapshot(); const ticket = ++sequence;
		try {
			if (!canWrite()) throw new Error('Read this exact integration before editing owners.');
			if (!ownerId.trim()) throw new Error('A target ID is required for owner edits.');
			const value = await oktaPolicy(tenant, integration, revision, { op: 'owners', kind: ownerKind, id: ownerId.trim(), owners: list(ownerOwners), requesters: list(ownerRequesters), expected_version: number(expectedVersion, 'Expected policy version') });
			if (ticket !== sequence || stale(snapshot)) return;
			observedTarget = '';
			result = value as Record<string, unknown>; notice = 'Owners updated. Read again to refresh the policy version.';
		} catch (e) { if (ticket !== sequence || stale(snapshot)) return; if (e instanceof AuthError) { if (e.status === 401) await handleAuthError(e); else error = 'Your role cannot manage governance rules.'; } else error = e instanceof Error ? e.message : 'Owner request failed.'; }
		finally { if (ticket === sequence) localBusy = false; }
	}
	async function send(op: 'read' | 'preview' | 'apply') {
		error = ''; notice = ''; localBusy = true;
		const snapshot = targetSnapshot(); const ticket = ++sequence;
		try {
			if (!tenant || !integration) throw new Error('Load an exact Okta integration before editing rules.');
			if (op !== 'read' && !canWrite()) throw new Error('Read this exact integration before making a rule change.');
			let command: Record<string, unknown>;
			if (op === 'read') command = { op: 'read' };
			else {
				const v = versions();
				if (operation === 'delete_rule') command = { op: 'delete_rule', priority: number(lookupPriority, 'Priority'), ...v, dry_run: op === 'preview' };
				else if (operation === 'update_rule') command = { op: 'update_rule', priority: number(lookupPriority, 'Priority'), rule: rule(), ...v, dry_run: op === 'preview' };
				else command = { op: 'create_rule', rule: rule(), ...v, dry_run: op === 'preview' };
			}
			const value = await oktaPolicy(tenant, integration, revision, command);
			if (ticket !== sequence || stale(snapshot)) return;
			result = (value && typeof value === 'object' ? value : { value }) as Record<string, unknown>;
			if (op !== 'preview') observedTarget = op === 'read' ? snapshot : '';
			if (op === 'read') {
				const version = result.version; const catalog = result.observed_catalog_version ?? result.catalog_version;
				if (typeof version === 'number') expectedVersion = String(version);
				if (typeof catalog === 'number') catalogVersion = String(catalog);
				notice = 'Rules loaded for this exact integration. Versions were updated from the server.';
			} else notice = op === 'preview' ? 'Preview returned; no rule was changed.' : 'Rule change applied. Read again before another edit.';
		} catch (e) {
			if (ticket !== sequence || stale(snapshot)) return;
			if (e instanceof AuthError) { if (e.status === 401) await handleAuthError(e); else error = 'Your role cannot manage governance rules.'; }
			else error = e instanceof Error ? e.message : 'Rule request failed.';
		} finally { if (ticket === sequence) localBusy = false; }
	}
	function impactRows() {
		const value = result?.impacts;
		if (!Array.isArray(value)) return [];
		return value.map((item) => {
			const row = item && typeof item === 'object' ? item as Record<string, unknown> : {};
			return {
				id: row.id, name: row.name, disposition: row.disposition,
				approved: row.approved_requests, pending: row.pending_requests,
				direct: row.direct_assignments, inherited: row.inherited_assignments,
				stale: row.stale_managed_grants, retained: row.retained_provider_assignments,
				residual: row.residual_obligations
			};
		});
	}
	function targetRows() {
		const value = result?.lists;
		if (!Array.isArray(value)) return [];
		return value.filter(item => item?.active === true).map((item) => {
			const row = item && typeof item === 'object' ? item as Record<string, unknown> : {};
			return { id: String(row.id ?? row.target_id ?? 'redacted target'), name: String(row.name ?? 'redacted'), label: String(row.label ?? '') };
		});
	}
</script>

<section class="space-y-3 rounded-lg border p-4" aria-label="Governance rule operator">
	<h2 class="font-semibold">Rule operator</h2>
	<p class="text-sm text-muted-foreground">Manage one rule without JSON. Read first; every write is fenced to this integration, policy version, and catalog version.</p>
	{#if error}<p class="rounded-md border border-destructive p-2 text-sm text-destructive" role="alert">{error}</p>{/if}
	{#if notice}<p class="rounded-md border border-primary p-2 text-sm" role="status">{notice}</p>{/if}
	<div class="grid gap-3 md:grid-cols-4">
		<label class="text-sm">Catalog version<Input type="number" min="0" bind:value={catalogVersion} /></label>
		<label class="text-sm">Expected policy version<Input type="number" min="0" bind:value={expectedVersion} /></label>
		<label class="text-sm">Operation<select class="h-10 w-full rounded-md border bg-background px-2" bind:value={operation}><option value="create_rule">Create</option><option value="update_rule">Update</option><option value="delete_rule">Delete</option></select></label>
		<label class="text-sm">Lookup priority<Input type="number" min="0" bind:value={lookupPriority} /></label>
	</div>
	<div class="grid gap-3 md:grid-cols-3">
		<label class="text-sm">Priority<Input type="number" min="0" bind:value={priority} disabled={operation === 'delete_rule'} /></label>
		<label class="text-sm">Matcher<select class="h-10 w-full rounded-md border bg-background px-2" bind:value={matcherKind}><option value="all">All targets</option><option value="id">Exact ID</option><option value="name">Exact name</option><option value="glob">Name glob</option><option value="regex">Name regex</option></select></label>
		<label class="text-sm">Matcher value<Input bind:value={matcherValue} disabled={matcherKind === 'all'} placeholder={matcherKind === 'all' ? 'Not needed' : 'App or group value'} /></label>
	</div>
	<div class="grid gap-3 md:grid-cols-4">
		<label class="text-sm">Kind<select class="h-10 w-full rounded-md border bg-background px-2" bind:value={ruleKind}><option value="">Both app and group</option><option value="app">App only</option><option value="group">Group only</option></select></label>
		<label class="text-sm">Label<Input bind:value={label} disabled={operation === 'delete_rule'} /></label>
		<label class="text-sm">Owners<Input bind:value={owners} disabled={operation === 'delete_rule'} placeholder="comma-separated" /></label>
		<label class="text-sm">Requesters<Input bind:value={requesters} disabled={operation === 'delete_rule'} placeholder="comma-separated" /></label>
	</div>
	<div class="flex flex-wrap gap-2">
		<Button variant="outline" disabled={busy || localBusy} onclick={() => send('read')}>Read / refresh</Button>
		<Button variant="outline" disabled={busy || localBusy || !canWrite()} onclick={() => send('preview')}>Preview change</Button>
		<Button disabled={busy || localBusy || !canWrite()} onclick={() => send('apply')}>{operation === 'create_rule' ? 'Create rule' : operation === 'update_rule' ? 'Update rule' : 'Delete rule'}</Button>
	</div>
	{#if targetRows().length}<div class="rounded-md border p-3 text-sm"><h3 class="font-medium">Matching targets</h3><div class="overflow-auto"><table class="mt-2 w-full text-left text-xs"><thead><tr><th>ID</th><th>Name</th><th>Label</th></tr></thead><tbody>{#each targetRows() as targetRow}<tr><td>{targetRow.id}</td><td>{targetRow.name}</td><td>{targetRow.label || '—'}</td></tr>{/each}</tbody></table></div></div>{/if}
	{#if Array.isArray(result?.rules)}
		<div class="rounded-md border p-3 text-sm"><h3 class="font-medium">Current rules</h3><p class="text-xs text-muted-foreground">Select a row to edit; priorities are stable lookup keys.</p><div class="overflow-auto"><table class="mt-2 w-full text-left text-xs"><thead><tr><th>Priority</th><th>Matcher</th><th>Label</th><th>Kind</th></tr></thead><tbody>{#each result.rules as existing}<tr><td><Button variant="outline" class="h-7 px-2 text-xs" onclick={() => selectRule(existing)}>{String((existing as Record<string, unknown>).priority ?? '')}</Button></td><td>{JSON.stringify((existing as Record<string, unknown>).matcher ?? 'all')}</td><td>{String((existing as Record<string, unknown>).label ?? '')}</td><td>{String((existing as Record<string, unknown>).kind ?? 'both')}</td></tr>{/each}</tbody></table></div></div>
	{/if}
	<div class="rounded-md border p-3"><h3 class="font-medium">Advanced owner editor</h3><div class="grid gap-2 md:grid-cols-4"><label class="text-sm">Kind<select class="h-10 w-full rounded-md border bg-background px-2" bind:value={ownerKind}><option value="app">app</option><option value="group">group</option></select></label><label class="text-sm">Target ID<Input bind:value={ownerId} /></label><label class="text-sm">Owners<Input bind:value={ownerOwners} placeholder="comma-separated" /></label><label class="text-sm">Requesters<Input bind:value={ownerRequesters} placeholder="comma-separated" /></label></div><Button class="mt-2" variant="outline" disabled={busy || localBusy || !canWrite()} onclick={ownersEdit}>Update owners</Button></div>
	{#if result}
		<div class="rounded-md bg-muted p-3 text-sm" aria-live="polite">
			{#if typeof result.version === 'number'}<p>Policy version: <strong>{result.version}</strong></p>{/if}
			{#if typeof result.observed_catalog_version === 'number'}<p>Observed catalog version: <strong>{result.observed_catalog_version}</strong></p>{/if}
			{#if impactRows().length}
				<h3 class="mt-2 font-medium">Impact (redacted)</h3>
				<div class="overflow-auto"><table class="mt-1 w-full text-left text-xs">
					<thead><tr><th>Target</th><th>Disposition</th><th>Approved</th><th>Pending</th><th>Direct</th><th>Inherited</th><th>Stale grants</th><th>Retained upstream</th><th>Residual</th></tr></thead>
					<tbody>{#each impactRows() as impact}
						<tr><td>{impact.name} ({impact.id})</td><td>{impact.disposition}</td><td>{impact.approved}</td><td>{impact.pending}</td><td>{impact.direct}</td><td>{impact.inherited}</td><td>{impact.stale}</td><td>{impact.retained}</td><td>{impact.residual}</td></tr>
					{/each}</tbody>
				</table></div>
			{:else if result.impacts}<p class="mt-2">No existing grants affected.</p>{/if}
		</div>
	{/if}
</section>
