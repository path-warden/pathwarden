<script lang="ts">
	import { onMount } from 'svelte';
	import { api, AuthError } from '$lib/api/client';
	type Status = { name: string; revision: number; candidate_revision: number | null; active_revision: number | null; pointer_revision?: string | null };
	type Start = { state: string; redirect: string; name: string; expected_revision: number; candidate_revision: number };
	let name = $state('');
	let draft = $state('');
	let status = $state<Status | null>(null);
	let targetRevision = $state<number | undefined>();
	let makeDefault = $state(false);
	let busy = $state(false);
	let message = $state('');
	let error = $state('');
	const current = $derived(status?.name === name ? status : null);
	function path() {
		if (!/^[\w.-]{1,128}$/.test(name) || name === '.' || name === '..') throw new Error('Enter a connector name.');
		return `/connectors/${encodeURIComponent(name)}`;
	}
	async function run(fn: () => Promise<void>) {
		busy = true; message = ''; error = '';
		try { await fn(); } catch (e) {
			error = e instanceof AuthError ? `Access denied (HTTP ${e.status}).` : (e instanceof Error ? e.message : 'Operation failed.');
		} finally { busy = false; }
	}
	function remember(result: Status) { status = result; targetRevision = result.candidate_revision ?? undefined; }
	function redirect(result: Start) {
		const destination = new URL(result.redirect);
		if (destination.protocol !== 'https:' || destination.username || destination.password) throw new Error('The provider must use HTTPS.');
		sessionStorage.setItem(`sso-test:${result.state}`,JSON.stringify({ id: result.name, expected_revision: result.expected_revision, candidate_revision: result.candidate_revision }));
		window.location.assign(destination.href);
	}
	async function manage(op: 'status'|'save'|'publish'|'rollback'|'disable'|'test'|'diagnose') {
		await run(async () => {
			const base = path();
			if (op === 'diagnose') { message = 'Partial preflight only — ' + JSON.stringify(await api.post(`${base}/diagnose`)); return; }
			if (op === 'status') { remember(await api.post<Status>(`${base}/manage`,{op})); return; }
			const expected_revision = current?.revision ?? 0;
			if (op === 'save') {
				let resource; try { resource = JSON.parse(draft); } catch { throw new Error('Enter a valid connector resource in JSON.'); }
				if (resource?.name !== name) throw new Error('Resource name must match the target. Clone file-owned connectors to a new name.');
				remember(await api.post<Status>(`${base}/manage`,{op,expected_revision,resource}));
				message = 'Draft saved. No active connector changed.'; return;
			}
			if (!current) throw new Error('Load the current revision first.');
			if (op === 'test') { redirect(await api.post<Start>(`${base}/candidate/test`,{ expected_revision, candidate_revision:current.candidate_revision })); return; }
			if (!window.confirm(`${op} connector ${name} at revision ${expected_revision}${makeDefault && op !== 'disable' ? ' and select it as the cluster default' : ''}?`)) return;
			const cmd = op === 'disable' ? {op, expected_revision} : {op, expected_revision, candidate_revision:targetRevision,make_default:makeDefault,expected_pointer_revision:current.pointer_revision ?? null};
			remember(await api.post<Status>(`${base}/manage`,cmd)); message = 'Connector change committed.';
		});
	}
	onMount(() => {
		const match = location.hash.match(/^#handoff=([a-f0-9]{64})$/);
		if (!match) return;
		history.replaceState(null,'',location.pathname);
		void run(async () => redirect(await api.post<Start>('/connectors/candidate/claim',{ticket:match[1]})));
	});
</script>
<section class="mt-8 max-w-3xl space-y-4" aria-labelledby="candidate-heading">
	<h2 class="text-xl font-semibold" id="candidate-heading">Manage a connector candidate</h2>
	<p>Stage and test without granting a session. A file-owned connector is read-only; use a distinct name for its copy. Managed Okta enrollments use the Okta enrollment page.</p>
	<fieldset disabled={busy} class="space-y-3">
		<label class="block">Connector name <input class="rounded border px-2" bind:value={name} autocomplete="off" /></label>
		<button class="rounded border px-3 py-1" onclick={() => manage('status')}>Load status</button>
		<button class="rounded border px-3 py-1" onclick={() => manage('diagnose')}>Preflight active connector (partial)</button>
		{#if current}<p>Revision: {current.revision}; candidate: {current.candidate_revision ?? 'none'}; active: {current.active_revision ?? 'none'}.</p>{/if}
		<label class="block">Connector resource JSON (secret references only)<textarea class="block w-full rounded border p-2 font-mono" rows="6" bind:value={draft}></textarea></label>
		<button class="rounded border px-3 py-1" onclick={() => manage('save')}>Save inactive draft</button>
		<button class="rounded border px-3 py-1" disabled={!current?.candidate_revision} onclick={() => manage('test')}>Test provider callback</button>
		<label class="block">Revision to publish or roll back to <input class="rounded border px-2" type="number" min="1" bind:value={targetRevision} /></label>
		<label class="block"><input type="checkbox" bind:checked={makeDefault} /> Select as cluster default with activation</label>
		<button class="rounded border px-3 py-1" disabled={!current || !targetRevision} onclick={() => manage('publish')}>Publish tested candidate</button>
		<button class="rounded border px-3 py-1" disabled={!current || !targetRevision} onclick={() => manage('rollback')}>Roll back</button>
		<button class="rounded border px-3 py-1" disabled={!current?.active_revision} onclick={() => manage('disable')}>Disable active connector</button>
	</fieldset>
	{#if error}<p role="alert" class="text-destructive">{error}</p>{/if}
	{#if message}<p role="status">{message}</p>{/if}
</section>
