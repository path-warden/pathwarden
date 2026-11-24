<script lang="ts">
	import { onMount } from 'svelte';
	import { review, type PendingReview, type ReviewMember } from '$lib/api/auth';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	let error = '', notice = '', busy = false;
	let tenant = '', integration = '', revision = 0, reviewKind = 'app', reviewId = '', decisionReason = '', requests: PendingReview[] = [], approved: PendingReview[] = [], members: ReviewMember[] = [];
	let overdue = false, reviewDue: number | undefined;
	let loadedScope = '';
	let loadedApprovedScope = '';
	$: scope = JSON.stringify([tenant, integration, revision, reviewKind, reviewId]);
	onMount(async () => {
		const params = new URLSearchParams(window.location.search);
		tenant = params.get('tenant') ?? ''; integration = params.get('integration') ?? ''; revision = Number(params.get('revision') ?? 0);
		reviewKind = params.get('kind') ?? 'app'; reviewId = params.get('id') ?? '';
		try {
			const response = await fetch('/web/api/session', { credentials: 'same-origin' });
			if (!response.ok) throw new Error('Please sign in again.');
			if (!Number.isSafeInteger(revision) || revision <= 0) throw new Error('Enter a positive integration revision.');
			if (reviewId) await load();
		} catch (e) { error = e instanceof Error ? e.message : 'Unable to load review scope'; }
	});
	function valid() {
		if (!tenant || !integration || !reviewKind || !reviewId || !Number.isSafeInteger(revision) || revision <= 0) throw new Error('Enter tenant, integration, kind, target ID, and a positive revision.');
	}
	async function load() {
		valid();
		const submitted = scope;
		const [pendingResult, approvedResult, membersResult] = await Promise.all([
			review(tenant, integration, revision, { op: 'pending', kind: reviewKind, id: reviewId }),
			review(tenant, integration, revision, { op: 'approved', kind: reviewKind, id: reviewId }),
			review(tenant, integration, revision, { op: 'members', kind: reviewKind, id: reviewId })
		]);
		if (scope !== submitted) return;
		loadedScope = submitted;
		loadedApprovedScope = submitted;
		requests = pendingResult.requests ?? [];
		approved = approvedResult.requests ?? [];
		members = membersResult.members ?? [];
		overdue = membersResult.overdue ?? false;
		reviewDue = membersResult.review_due;
	}
	async function reload() { requests = []; error = ''; try { await load(); } catch (e) { requests = []; error = e instanceof Error ? e.message : 'Unable to load requests'; } }
	async function decide(item: PendingReview, approve: boolean) {
		busy = true; error = ''; notice = '';
		try {
			valid();
			if (!decisionReason.trim()) throw new Error('Enter a decision reason.');
			await review(tenant, integration, revision, { op: 'decide', kind: item.kind, id: item.id, upstream_id: item.upstream_id, approve, reason: decisionReason.trim(), expected_version: item.version });
			notice = approve ? 'Request approved.' : 'Request denied.'; await load();
		} catch (e) { error = e instanceof Error ? e.message : 'Decision failed'; }
		finally { busy = false; }
	}
	async function certify(item: ReviewMember) {
		busy = true; error = ''; notice = '';
		try {
			valid();
			if (item.can_certify === false) throw new Error('This membership is not certifiable.');
			if (!decisionReason.trim()) throw new Error('Enter a certification reason.');
			await review(tenant, integration, revision, {
				op: 'certify', kind: item.kind, id: item.id, upstream_id: item.upstream_id,
				reason: decisionReason.trim(), expected_version: item.version
			});
			notice = 'Membership certified.'; await load();
		} catch (e) { error = e instanceof Error ? e.message : 'Certification failed'; }
		finally { busy = false; }
	}
	async function remove(item: PendingReview, expectedVersion = item.version) {
		busy = true; error = ''; notice = '';
		try {
			valid();
			if (!decisionReason.trim()) throw new Error('Enter a removal reason.');
			if (loadedApprovedScope !== scope) throw new Error('Reload this exact review scope before removing access.');
			await review(tenant, integration, revision, {
				op: 'remove', kind: item.kind, id: item.id, upstream_id: item.upstream_id,
				reason: decisionReason.trim(), expected_version: expectedVersion
			});
			notice = 'Approved membership removal submitted.'; await load();
		} catch (e) { error = e instanceof Error ? e.message : 'Removal failed'; }
		finally { busy = false; }
	}
</script>
<svelte:head><title>Access reviews | Pathwarden</title></svelte:head>
<section class="mx-auto max-w-4xl space-y-6 p-6">
	<h1 class="text-2xl font-semibold">Access reviews</h1>
	<p class="text-sm text-muted-foreground">Only requests in your assigned reviewer scope are shown.</p>
	{#if error}<p class="rounded-md border border-destructive p-3 text-sm text-destructive" role="alert">{error}</p>{/if}
	<div class="grid gap-3 rounded-lg border p-4 md:grid-cols-4"><label class="text-sm">Tenant<Input bind:value={tenant} /></label><label class="text-sm">Integration<Input bind:value={integration} /></label><label class="text-sm">Revision<Input type="number" min="1" bind:value={revision} /></label><label class="text-sm">Kind<Input bind:value={reviewKind} /></label><label class="flex-1 text-sm">Target ID<Input bind:value={reviewId} /></label><Button onclick={reload} disabled={busy}>Load pending</Button></div>
	{#if notice}<p class="rounded-md border border-primary p-3 text-sm" role="status">{notice}</p>{/if}
	{#if overdue}<p class="rounded-md border border-destructive p-3 text-sm text-destructive" role="alert">Review overdue{reviewDue ? ` · due ${new Date(reviewDue * 1000).toISOString()}` : ''}</p>{/if}
	{#if loadedScope === scope}
		<label class="block text-sm">Decision or removal reason<Input bind:value={decisionReason} placeholder="Why is this decision appropriate?" /></label>
		<section class="space-y-3" aria-labelledby="members-heading">
			<h2 id="members-heading" class="text-lg font-semibold">Member roster</h2>
			{#if members.length === 0}<p class="rounded-lg border p-4">No members in this scope.</p>{:else}<div class="space-y-3">{#each members as item (item.kind + ':' + item.id + ':' + item.upstream_id)}{@const readOnly = item.nested_only || String(item.status) === 'removed' || String(item.status) === 'mirrored'}<article class="rounded-lg border p-4"><h3 class="font-medium">{item.id}</h3><p class="text-sm text-muted-foreground">{item.kind} · user {item.upstream_id} · version {item.version} · status {item.status}</p><p class="text-xs">Basis: {item.assignment_basis ?? 'none'} · count {item.basis_count ?? 0} · provider confirmed {item.provider_confirmed ? 'yes' : 'no'}</p><p class="text-xs">Entitled until {item.entitled_until ?? item.expires_at ?? 'not specified'} · review due {item.review_due ?? 'not specified'}{item.overdue ? ' · overdue' : ''}</p>{#if item.requester || item.reviewer || item.decision_reason || item.policy_version}<p class="text-xs">Requester {item.requester ?? '—'} · reviewer {item.reviewer ?? '—'} · decision {item.decision_reason ?? item.reason} · policy version {item.policy_version ?? '—'}</p>{/if}<div class="mt-2 flex gap-2">{#if readOnly}<span class="text-xs text-muted-foreground">Read-only membership</span>{:else}<Button onclick={() => certify(item)} disabled={busy || item.can_certify === false}>Certify</Button><Button variant="outline" onclick={() => remove(item, item.removal_version ?? item.version)} disabled={busy || item.can_remove === false}>Remove</Button>{/if}</div></article>{/each}</div>{/if}
		</section>
		<section class="space-y-3" aria-labelledby="pending-heading">
			<h2 id="pending-heading" class="text-lg font-semibold">Pending requests</h2>
			{#if requests.length === 0}<p class="rounded-lg border p-4">No pending requests.</p>{:else}<div class="space-y-3">{#each requests as item (item.kind + ':' + item.id + ':' + item.upstream_id)}<article class="rounded-lg border p-4"><div class="flex justify-between"><div><h3 class="font-medium">{item.id}</h3><p class="text-sm text-muted-foreground">{item.kind} · requester {item.upstream_id}</p><p class="mt-2 text-sm">{item.reason}</p></div><span class="text-xs">expires {item.expires_at ?? 'not specified'}</span></div><div class="mt-3 flex gap-2"><Button onclick={() => decide(item, true)} disabled={busy || item.status !== 'pending' || loadedScope !== scope}>Approve</Button><Button variant="outline" onclick={() => decide(item, false)} disabled={busy || item.status !== 'pending' || loadedScope !== scope}>Deny</Button></div></article>{/each}</div>{/if}
		</section>
		{#if loadedApprovedScope === scope}
			<section class="space-y-3" aria-labelledby="approved-heading">
				<h2 id="approved-heading" class="text-lg font-semibold">Approved memberships</h2>
				{#if approved.length === 0}<p class="rounded-lg border p-4">No approved memberships in this scope.</p>{:else}<div class="space-y-3">{#each approved as item (item.kind + ':' + item.id + ':' + item.upstream_id)}<article class="rounded-lg border p-4"><h3 class="font-medium">{item.id}</h3><p class="text-sm text-muted-foreground">{item.kind} · user {item.upstream_id} · version {item.version}</p><p class="mt-2 text-sm">{item.reason}</p><Button class="mt-3" variant="outline" onclick={() => remove(item)} disabled={busy || loadedApprovedScope !== scope}>Remove membership</Button></article>{/each}</div>{/if}
			</section>
		{/if}
	{/if}
</section>
