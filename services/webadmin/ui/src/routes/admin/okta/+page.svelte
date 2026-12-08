<script lang="ts">
	import { onMount } from 'svelte';
	import { api, AuthError, handleAuthError, oktaLifecycle, oktaWrites, oktaPolicy } from '$lib/api/client';
	import type { OktaIntegration, OktaLifecycleProjection } from '$lib/api/types';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import RuleOperator from '$lib/components/okta-rule-operator.svelte';
	const safeSegment = /^[A-Za-z0-9_-]{1,128}$/;
	const refPattern = /^env:[A-Za-z_][A-Za-z0-9_]*$/;
	let tenant = $state(''); let integrationId = $state('');
	let orgId = $state(''); let orgOrigin = $state('https://'); let workforceAppId = $state('');
	let publishConnector = $state('');
	let kind = $state<'oidc' | 'saml'>('oidc');
	let issuer = $state('https://'); let clientId = $state(''); let credentialRef = $state('');
	let redirectUri = $state(''); let metadataUrl = $state(''); let audience = $state('');
	let acsUrl = $state(''); let signingCertRefs = $state('');
	let usernameAttribute = $state('username');
	let useEmailNameId = $state(false);
	let signRequests = $state(false); let signingKey = $state(''); let signingCertificate = $state('');
	let decryptionKey = $state('');
	let claim = $state('groups'); let claimValue = $state(''); let destinationRoles = $state('');
	let clientAuthentication = $state<'client_secret_basic' | 'client_secret_post'>('client_secret_basic');
	let status = $state<OktaIntegration | null>(null); let error = $state(''); let notice = $state('');
	let rollbackRevision = $state('');
	let busy = $state(false);
	let lifecycleResult = $state<OktaLifecycleProjection | null>(null);
	let lifecycleKind = $state<'app' | 'group'>('app');
	let lifecycleId = $state('');
	let lifecycleUpstreamId = $state('');
	let lifecycleDetails = $state(false);
	let observedTarget = $state<string | null>(null);
	let writeKind = $state<'app' | 'group'>('app');
	let writeId = $state('');
	let writeUpstreamId = $state('');
	let writePreview = $state<Record<string, unknown> | null>(null);
	let writePreviewRevision = $state<number | null>(null);
	let writePreviewTarget = $state('');
	let writeResult = $state<Record<string, unknown> | null>(null);
	let hierarchy = $state<{ version?: number; hierarchy?: Array<{ kind: string; id: string; children: Array<{ kind: string; id: string }> }> } | null>(null);
	let hierarchyKind = $state<'app' | 'group'>('app');
	let hierarchyId = $state('');
	let hierarchyChildren = $state('');
	async function loadHierarchy() {
		error = ''; busy = true;
		try {
			if (!status || observedTarget !== targetKey()) throw new Error('Refresh status for this exact target first.');
			hierarchy = await oktaPolicy(tenant, integrationId, status.revision, { op: 'hierarchy', kind: hierarchyKind, id: hierarchyId.trim() }) as typeof hierarchy;
		} catch (e) { await fail(e); } finally { busy = false; }
	}
	async function setHierarchyChildren() {
		error = ''; busy = true;
		try {
			if (!status || observedTarget !== targetKey()) throw new Error('Refresh status for this exact target first.');
			const children = JSON.parse(hierarchyChildren);
			if (!Array.isArray(children)) throw new Error('Children must be a JSON array of {kind,id}.');
			hierarchy = await oktaPolicy(tenant, integrationId, status.revision, { op: 'set_children', kind: hierarchyKind, id: hierarchyId.trim(), children, expected_version: hierarchy?.version ?? 0 }) as typeof hierarchy;
			notice = 'Hierarchy targets updated.';
		} catch (e) { await fail(e); } finally { busy = false; }
	}
	async function previewWrite() {
		error = ''; notice = ''; busy = true;
		try {
			if (!status || observedTarget !== targetKey()) throw new Error('Load this integration status first.');
			writePreview = await oktaWrites(tenant, integrationId, {
				expected_revision: status.revision,
				command: { op: 'preview', kind: writeKind, id: writeId.trim(), upstream_id: writeUpstreamId.trim() }
			});
			writePreviewRevision = status.revision;
			writePreviewTarget = targetKey();
			writeResult = writePreview;
			notice = 'Immutable write plan created. Review the exact edge and scope before confirming.';
		} catch (e) { await fail(e); } finally { busy = false; }
	}
	async function confirmWrite() {
		error = ''; notice = ''; busy = true;
		try {
			if (!status || observedTarget !== targetKey() || !writePreview || writePreviewRevision !== status.revision || writePreviewTarget !== targetKey()) throw new Error('Preview the exact edge again; this plan is stale.');
			const previewId = typeof writePreview.preview_id === 'string' ? writePreview.preview_id : '';
			if (!previewId) throw new Error('Preview did not return a confirmation handle.');
			writeResult = await oktaWrites(tenant, integrationId, {
				expected_revision: status.revision,
				command: { op: 'confirm', kind: writeKind, id: writeId.trim(), upstream_id: writeUpstreamId.trim(), preview_id: previewId }
			});
			notice = 'Confirmation submitted for the exact previewed edge.';
			writePreview = null;
			await loadStatus();
		} catch (e) { await fail(e); } finally { busy = false; }
	}
	async function reconcileWrite() {
		error = ''; notice = ''; busy = true;
		try {
			if (!status || observedTarget !== targetKey()) throw new Error('Load this integration status first.');
			writeResult = await oktaWrites(tenant, integrationId, {
				expected_revision: status.revision,
				command: { op: 'reconcile', kind: writeKind, id: writeId.trim(), upstream_id: writeUpstreamId.trim() }
			});
		} catch (e) { await fail(e); } finally { busy = false; }
	}
	async function lifecycle(op: 'status' | 'pause' | 'drain' | 'disable' | 'resolve_references' | 'reenroll') {
		error = ''; notice = ''; busy = true;
		try {
			if (!status || observedTarget !== targetKey()) throw new Error('Refresh status for this exact target first.');
			const command: Record<string, unknown> = { op, ...(op === 'status' && lifecycleDetails ? { details: true } : {}) };
			if (op === 'drain') {
				if (!lifecycleId.trim() || !lifecycleUpstreamId.trim()) throw new Error('Drain requires one exact kind, ID, and upstream ID.');
				Object.assign(command, { kind: lifecycleKind, id: lifecycleId.trim(), upstream_id: lifecycleUpstreamId.trim() });
			}
			if (op === 'resolve_references') {
				if (!lifecycleResult || lifecycleResult.state !== 'paused' || lifecycleResult.revision !== status.revision || lifecycleResult.pending !== 0)
					throw new Error('Inspect the paused enrollment and drain all obligations first.');
				command.expected_policy_version = lifecycleResult.policy_version;
			}
			if (op === 'reenroll') {
				if (!orgId.trim() || !orgOrigin.trim() || !workforceAppId.trim()) throw new Error('Re-enroll requires organization ID, origin, and workforce app ID.');
				Object.assign(command, { org_id: orgId.trim(), org_origin: orgOrigin.trim(), workforce_app_id: workforceAppId.trim() });
			}
			lifecycleResult = await oktaLifecycle(tenant, integrationId, { expected_revision: status.revision, command });
			if (op !== 'status') await loadStatus();
			notice = `Lifecycle ${op} completed.`;
		} catch (e) { await fail(e); } finally { busy = false; }
	}

	function targetKey() { return `${tenant}\u0000${integrationId}`; }
	function lifecycleValue(key: keyof OktaLifecycleProjection): string {
		const value = lifecycleResult?.[key];
		if (value === null || value === undefined || value === '') return '—';
		if (key === 'oldest_unresolved_revoke_since' && typeof value === 'number') {
			return new Date(value * 1000).toISOString();
		}
		return typeof value === 'string' || typeof value === 'number' ? String(value) : JSON.stringify(value);
	}
	function targetPath(suffix = '') {
		if (!safeSegment.test(tenant) || !safeSegment.test(integrationId))
			throw new Error('Tenant and integration ID must use letters, numbers, dash, or underscore; dot, slash, and .. are not allowed.');
		if (integrationId === 'local') throw new Error('The name local is reserved for password login.');
		return `/okta/${encodeURIComponent(tenant)}/${encodeURIComponent(integrationId)}${suffix}`;
	}
	function fail(e: unknown) {
		if (e instanceof AuthError) {
			if (e.status === 401) return handleAuthError(e);
			error = 'Your roles do not permit this operation on this integration.';
			return;
		}
		error = e instanceof Error ? e.message : 'Request failed';
	}
	async function loadStatus() {
		error = ''; notice = ''; busy = true; const target = targetKey();
		try {
			const value = await api.get<OktaIntegration>(targetPath());
			if (target !== targetKey()) return;
			const revisionChanged = status?.revision !== value.revision;
			status = value; observedTarget = target;
			if (revisionChanged && lifecycleResult?.revision !== value.revision) lifecycleResult = null;
			if (writePreview && (writePreviewRevision !== value.revision || writePreviewTarget !== target)) {
				writePreview = null; writePreviewRevision = null; writePreviewTarget = '';
				notice = 'The previous write preview expired because the integration revision changed.';
			}
		}
		catch (e) { status = null; observedTarget = null; await fail(e); } finally { busy = false; }
	}
	async function enroll() {
		error = ''; notice = ''; busy = true;
		try {
			if (!orgId || !workforceAppId || !orgOrigin) throw new Error('Organization ID, origin, and workforce app ID are required.');
			const connector = publishConnector.trim();
			if (connector && (!safeSegment.test(connector) || connector === 'local' || connector === integrationId))
				throw new Error('Choose a separate named OIDC connector for publish verification.');
			await api.post<OktaIntegration>(targetPath(), { org_id: orgId, org_origin: orgOrigin, workforce_app_id: workforceAppId,
				...(connector ? {publish_step_up_connector: connector} : {}) });
			await loadStatus();
			if (status) notice = 'Enrollment saved as disabled login-only state.';
		} catch (e) { await fail(e); } finally { busy = false; }
	}
	async function saveCandidate() {
		error = ''; notice = ''; busy = true;
		try {
			if (!status || observedTarget !== targetKey()) throw new Error('Reload status for this exact target before saving a candidate.');
			if (!claim || !claimValue || !destinationRoles.trim()) throw new Error('A non-wildcard claim, value, and destination role are required.');
			const roles = destinationRoles.split(',').map((r) => r.trim()).filter(Boolean);
			if (roles.some((role) => role.includes('*'))) throw new Error('Wildcard destination roles are not allowed.');
			const common = { schema_version: 1, name: integrationId, revision: status.candidate_revision ?? 0,
				enabled: false, issuer, mappings: [{ claim, value: claimValue, roles }] };
			let resource: Record<string, unknown>;
			if (kind === 'oidc') {
				if (!refPattern.test(credentialRef)) throw new Error('Credential reference must be env:NAME; secret values are never accepted.');
				if (!issuer || !clientId || !redirectUri) throw new Error('Issuer, client ID, and redirect URI are required.');
				resource = { ...common, kind: 'okta_oidc', client_id: clientId, client_secret: credentialRef,
					redirect_uri: redirectUri, client_authentication: clientAuthentication };
			} else {
				const pins = signingCertRefs.trim().split(/\s+/);
				if (!metadataUrl || !audience || !acsUrl || !pins[0] || !issuer) throw new Error('Metadata URL, issuer, audience, ACS URL, and signing certificate reference are required.');
				const refs = [...pins, ...(signRequests ? [signingKey, signingCertificate] : []),
					...(decryptionKey ? [decryptionKey] : [])];
				if (!refs.every(ref => refPattern.test(ref))) throw new Error('Each key or certificate must be an env:NAME reference.');
				if (!useEmailNameId && !usernameAttribute.trim()) throw new Error('Specify a username attribute or select email-format NameID.');
				resource = { ...common, kind: 'saml', metadata_url: metadataUrl, audience, assertion_consumer_url: acsUrl,
					signing_certificates: pins, sign_requests: signRequests, require_signed_assertions: true,
					...(signRequests ? {signing_key: signingKey, signing_certificate: signingCertificate} : {}),
					...(decryptionKey ? {decryption_key: decryptionKey} : {}),
					binding: 'http_post', ...(useEmailNameId ? {use_email_name_id: true} : {username_attribute: usernameAttribute.trim()}) };
			}
			await api.put<OktaIntegration>(targetPath('/candidate'), { expected_revision: status.revision, resource });
			await loadStatus();
			if (status) notice = 'Candidate draft saved. It is not active, tested, enabled, or published.';
		} catch (e) { await fail(e); } finally { busy = false; }
	}
	async function testCandidate() {
		error = ''; notice = ''; busy = true;
		try {
			if (!status?.candidate_revision || observedTarget !== targetKey()) throw new Error('Refresh status for this candidate first.');
			const target = { tenant, id: integrationId, expected_revision: status.revision, candidate_revision: status.candidate_revision };
			const { state, redirect } = await api.post<{ state: string; redirect: string }>(targetPath('/candidate/test'), {
				expected_revision: target.expected_revision, candidate_revision: target.candidate_revision
			});
			const destination = new URL(redirect);
			if (destination.protocol !== 'https:') throw new Error('Candidate requires an HTTPS identity provider.');
			sessionStorage.setItem(`okta-test:${state}`, JSON.stringify(target));
			window.location.assign(destination.href);
		} catch (e) { await fail(e); } finally { busy = false; }
	}
	async function activateCandidate(suffix: '/publish' | '/rollback') {
		error = ''; notice = ''; busy = true;
		try {
			if (!status || observedTarget !== targetKey()) throw new Error('Refresh status for this exact target first.');
			const revision = suffix === '/rollback' ? Number(rollbackRevision) : status.candidate_revision;
			if (!revision || !Number.isSafeInteger(revision) || revision < 1) throw new Error('Enter a previously published candidate revision to roll back to.');
			if (suffix === '/publish' && status.publish_step_up_connector) {
				const {state, redirect} = await api.post<{state: string; redirect: string}>(targetPath('/publish/step-up'), {
					expected_revision: status.revision, candidate_revision: revision
				});
				const destination = new URL(redirect);
				if (destination.protocol !== 'https:') throw new Error('Publish verification requires an HTTPS identity provider.');
				sessionStorage.setItem(`okta-publish:${state}`, JSON.stringify({tenant, id: integrationId,
					expected_revision: status.revision, candidate_revision: revision}));
				window.location.assign(destination.href);
				return;
			}
			await api.post<OktaIntegration>(targetPath(suffix), { expected_revision: status.revision, candidate_revision: revision });
			await loadStatus();
			notice = suffix === '/publish' ? 'Candidate published as the active connector.' : 'Active connector rolled back.';
		} catch (e) { await fail(e); } finally { busy = false; }
	}
	async function setDefault() {
		error = ''; notice = ''; busy = true;
		try {
			if (!status || observedTarget !== targetKey()) throw new Error('Refresh status for this exact target first.');
			await api.post<OktaIntegration>(targetPath('/default'), { clear: false, expected_revision: status.revision,
				expected_pointer_revision: status.pointer_revision ?? null });
			await loadStatus(); notice = 'Active connector selected as the cluster default.';
		} catch (e) { await fail(e); } finally { busy = false; }
	}
	async function clearDefault() {
		error = ''; notice = ''; busy = true;
		try {
			if (!status || observedTarget !== targetKey()) throw new Error('Refresh status first.');
			await api.post<OktaIntegration>(targetPath('/default'), { clear: true, expected_revision: status.revision,
				expected_pointer_revision: status.pointer_revision ?? null });
			await loadStatus(); notice = 'Cluster default cleared; local recovery remains available.';
		} catch (e) { await fail(e); } finally { busy = false; }
	}

	onMount(async () => {
		const match = window.location.hash.match(/^#handoff=([a-f0-9]{64})$/);
		if (!match) return;
		history.replaceState(null, '', window.location.pathname);
		try {
			const result = await api.post<{tenant: string; integration_id: string; expected_revision: number; candidate_revision: number; redirect: string; state: string}>('/okta/candidate/claim', { ticket: match[1] });
			if (new URL(result.redirect).protocol !== 'https:') throw new Error('Candidate requires an HTTPS identity provider.');
			tenant = result.tenant; integrationId = result.integration_id;
			sessionStorage.setItem(`okta-test:${result.state}`, JSON.stringify({ tenant, id: integrationId, expected_revision: result.expected_revision, candidate_revision: result.candidate_revision }));
			window.location.assign(result.redirect);
		} catch (e) { await fail(e); }
	});
</script>

<svelte:head><title>Okta enrollment | Pathwarden</title></svelte:head>
<section class="max-w-4xl space-y-6">
	<div><h1 class="text-2xl font-semibold">Okta enrollment</h1><p class="mt-2 text-sm text-muted-foreground">Secret-free status, enrollment, and unselected candidate drafts.</p></div>
	{#if error}<p class="rounded-md border border-destructive p-3 text-sm text-destructive" role="alert">{error}{error.includes('revision') ? ' Reload status; the newer revision remains authoritative.' : ''}</p>{/if}
	{#if notice}<p class="rounded-md border border-primary p-3 text-sm" role="status">{notice}</p>{/if}
	<div class="grid gap-4 rounded-lg border p-4 md:grid-cols-2">
		<label class="space-y-1 text-sm">Tenant (immutable target)<Input aria-label="Tenant" bind:value={tenant} disabled={status !== null || busy} /></label>
		<label class="space-y-1 text-sm">Integration ID (immutable target)<Input aria-label="Integration ID" bind:value={integrationId} disabled={status !== null || busy} /></label>
		<div class="md:col-span-2"><Button id="okta-refresh-status" type="button" variant="outline" disabled={busy || !tenant || !integrationId} onclick={loadStatus}>Refresh status</Button></div>
	</div>
	{#if status}<div class="rounded-lg border p-4" aria-live="polite"><h2 class="font-semibold">Current integration status</h2><div class="mt-3 grid gap-2 text-sm md:grid-cols-2"><p>Organization: <strong>{status.org_id}</strong></p><p>Workforce app: <strong>{status.workforce_app_id}</strong></p><p>Mode: <strong>{status.mode}</strong></p><p>Enabled: <strong>{status.enabled ? 'yes' : 'no'}</strong></p><p>Integration revision: <strong>{status.revision}</strong></p><p>Candidate revision: <strong>{status.candidate_revision ?? 'none'}</strong></p><p>Active revision: <strong>{status.active_revision ?? 'none'}</strong></p></div><p class="mt-3 text-sm text-muted-foreground">Organization and workforce app are immutable. Credential references point to server-held material and never contain secret values.</p></div>{/if}
	{#if status?.workforce_sync}
		{@const sync = status.workforce_sync}
		<section class="rounded-lg border p-4 text-sm" aria-live="polite">
			<h2 class="font-semibold">Workforce synchronization</h2>
			<p>{sync.stale ? 'Stale: new managed grants withheld' : 'Fresh'} · Last complete observation: {sync.last_success_at == null ? 'never' : new Date(sync.last_success_at * 1000).toISOString()}</p>
			<p>Observation age: {sync.age_secs == null ? 'unknown' : `${sync.age_secs}s`} · Maximum age: {sync.stale_after_secs}s · Scan interval: {sync.interval_secs}s</p>
			<p>{sync.pending ? `Scan pending · ${sync.pages_staged} pages staged` : 'No pending scan'}</p>
			{#if sync.failed_attempts > 0}
				<p>Consecutive failed attempts: {sync.failed_attempts}. {sync.retry_not_before == null ? '' : `Retry not before Unix time ${sync.retry_not_before}.`}</p>
			{/if}
		</section>
	{/if}
	<div class="rounded-lg border p-4 space-y-3">
		<h2 class="font-semibold">Lifecycle controls</h2>
		<p class="text-sm text-muted-foreground">Every action is revision-fenced. Refresh status after conflicts; no action runs during page load.</p>
		<label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={lifecycleDetails} /> Include exact obligations (requires personal-data permission)</label>
		<div class="flex flex-wrap gap-2">
			<Button variant="outline" disabled={busy || !status} onclick={() => lifecycle('status')}>Status</Button>
			<Button variant="outline" disabled={busy || !status} onclick={() => lifecycle('pause')}>Pause</Button>
			<Button variant="destructive" disabled={busy || !status} onclick={() => lifecycle('disable')}>Disable</Button>
		</div>
		<div class="grid gap-3 md:grid-cols-3">
			<label class="text-sm">Drain kind<select class="mt-1 w-full rounded-md border bg-background p-2" bind:value={lifecycleKind}><option value="app">app</option><option value="group">group</option></select></label>
			<label class="text-sm">Drain ID<Input bind:value={lifecycleId} /></label>
			<label class="text-sm">Upstream ID<Input bind:value={lifecycleUpstreamId} /></label>
		</div>
		<Button variant="outline" disabled={busy || !status} onclick={() => lifecycle('drain')}>Drain exact edge</Button>
		<div class="grid gap-3 md:grid-cols-3">
			<label class="text-sm">Re-enroll organization ID<Input bind:value={orgId} /></label>
			<label class="text-sm">Re-enroll origin<Input bind:value={orgOrigin} /></label>
			<label class="text-sm">Re-enroll workforce app ID<Input bind:value={workforceAppId} /></label>
		</div>
		<Button variant="outline" disabled={busy || !status} onclick={() => lifecycle('reenroll')}>Re-enroll</Button>
		{#if lifecycleResult}
			<section class="rounded-md border p-3 text-sm" aria-live="polite">
				<h3 class="font-semibold">Lifecycle projection</h3>
				<p class="mt-1 text-xs text-muted-foreground">Redacted aggregate state; exact obligations appear only with personal-data permission.</p>
				<div class="mt-2 grid gap-2 md:grid-cols-2">
					<p>State: <strong>{lifecycleValue('state')}</strong></p>
					<p>Mode: <strong>{lifecycleValue('mode')}</strong></p>
					<p>Revision: <strong>{lifecycleValue('revision')}</strong></p>
					<p>Generation: <strong>{lifecycleValue('generation')}</strong></p>
					<p>Pending grants: <strong>{lifecycleValue('pending_grants')}</strong></p>
					<p>Confirmed assignments: <strong>{lifecycleValue('confirmed_assignments')}</strong></p>
					<p>Unresolved revokes: <strong>{lifecycleValue('unresolved_revokes')}</strong></p>
					<p>Oldest unresolved revoke: <strong>{lifecycleValue('oldest_unresolved_revoke_since')}</strong></p>
					<p>Failed assignments: <strong>{lifecycleValue('failed_assignments')}</strong></p>
					<p>Nested references: <strong>{lifecycleValue('nested_references')}</strong></p>
					<p>Organization: <strong>{lifecycleResult.org_id}</strong></p>
					<p>Active login revision: <strong>{lifecycleValue('active_revision')}</strong></p>
					<p>Active local subjects: <strong>{lifecycleResult.local_active_subjects}</strong></p>
					<p>Obligations still open: <strong>{lifecycleResult.pending}</strong></p>
					<p>Drained assignments: <strong>{lifecycleResult.drained}</strong></p>
					<p>Writer on this replica: <strong>{lifecycleResult.writer_registered ? 'registered' : 'not registered'}</strong></p>
					<p>Policy version: <strong>{lifecycleResult.policy_version}</strong></p>
					<p>Catalog observed: <strong>{lifecycleResult.catalog_observed_at == null ? 'never' : new Date(lifecycleResult.catalog_observed_at * 1000).toISOString()}</strong> · age: {lifecycleResult.catalog_age_secs ?? 'unknown'} s</p>
					{#if lifecycleResult.workforce_sync}
						{@const sync = lifecycleResult.workforce_sync}
						<p>Workforce: <strong>{sync.stale ? 'stale' : 'fresh'}</strong> · last complete: {sync.last_success_at == null ? 'never' : new Date(sync.last_success_at * 1000).toISOString()} · age: {sync.age_secs ?? 'unknown'} s</p>
					{/if}
				</div>
				<p class="mt-2">Next action: <strong>{lifecycleValue('next_action')}</strong></p>
				{#if lifecycleResult.last_error}<p class="mt-2 text-destructive">Last error: {lifecycleValue('last_error')}</p>{/if}
				{#if lifecycleResult.state === 'paused' && lifecycleResult.pending === 0 && (lifecycleResult.nested_references ?? 0) > 0}
					<Button variant="destructive" disabled={busy || !status || status.revision !== lifecycleResult.revision} onclick={() => lifecycle('resolve_references')}>Detach nested references at policy version {lifecycleResult.policy_version}</Button>
				{/if}
				{#if lifecycleResult.obligations}<details class="mt-3"><summary class="cursor-pointer">Exact obligations (privileged)</summary><pre class="mt-2 max-h-72 overflow-auto rounded-md bg-muted p-3 text-xs">{JSON.stringify(lifecycleResult.obligations, null, 2)}</pre></details>{/if}
			</section>
		{/if}
	</div>
	<div class="rounded-lg border p-4">
		<h2 class="font-semibold">Enroll organization</h2>
		<p class="mt-1 text-sm text-muted-foreground">New-only; always disabled and login-only.</p>
		<div class="mt-4 grid gap-4 md:grid-cols-2">
			<label>Organization ID<Input aria-label="Organization ID" bind:value={orgId} disabled={status !== null || busy} /></label>
			<label>Organization HTTPS origin<Input aria-label="Organization HTTPS origin" bind:value={orgOrigin} disabled={status !== null || busy} /></label>
			<label>Workforce login app ID<Input aria-label="Workforce login app ID" bind:value={workforceAppId} disabled={status !== null || busy} /></label>
			{#if !status}
				<label>Publish step-up connector (optional)<Input aria-label="Publish step-up connector" bind:value={publishConnector} disabled={busy} /></label>
			{/if}
		</div>
		{#if status?.publish_step_up_connector}
			<p class="mt-2 text-sm">To publish, sign in through <strong>{status.publish_step_up_connector}</strong>. Publishing requires fresh MFA through that connector.</p>
		{/if}
		<Button id="okta-enroll" class="mt-4" type="button" disabled={busy || status !== null} onclick={enroll}>Enroll disabled login-only</Button>
	</div>
	<div class="rounded-lg border p-4">
		<h2 class="font-semibold">Save login candidate draft</h2>
		<p class="mt-1 text-sm text-muted-foreground">Saving does not test, select, or publish the candidate.</p>
		<div class="mt-4 grid gap-4 md:grid-cols-2">
			<label>Protocol
				<select aria-label="Protocol" bind:value={kind}>
					<option value="oidc">Okta OIDC</option><option value="saml">SAML</option>
				</select>
			</label>
			<label>Issuer<Input aria-label="Issuer" bind:value={issuer} /></label>
			{#if kind === 'oidc'}
				<label>Client ID<Input aria-label="Client ID" bind:value={clientId} /></label>
				<label>Redirect URI<Input aria-label="Redirect URI" bind:value={redirectUri} /></label>
				<label>Client authentication
					<select aria-label="Client authentication" bind:value={clientAuthentication}>
						<option value="client_secret_basic">Client secret Basic</option><option value="client_secret_post">Client secret POST</option>
					</select>
				</label>
				<label>Credential reference (env:NAME)<Input aria-label="Credential reference" bind:value={credentialRef} /></label>
			{:else}
				<label>Metadata URL<Input aria-label="Metadata URL" bind:value={metadataUrl} /></label>
				<label>Audience (SP entity ID)<Input aria-label="Audience" bind:value={audience} /></label>
				<label>Assertion consumer URL<Input aria-label="Assertion consumer URL" bind:value={acsUrl} /></label>
				<label>Metadata signing certificate references (space-separated env:NAME values)<Input aria-label="Signing certificate references" bind:value={signingCertRefs} /></label>
				<label><input type="checkbox" aria-label="Use email-format NameID" bind:checked={useEmailNameId} /> Use the subject’s email-format NameID</label>
				{#if !useEmailNameId}
					<label>Username attribute<Input aria-label="Username attribute" bind:value={usernameAttribute} /></label>
				{/if}
				<label><input aria-label="Sign authentication requests" type="checkbox" bind:checked={signRequests} /> Sign authentication requests</label>
				{#if signRequests}
					<label>SP signing key (env:NAME)<Input aria-label="SP signing key" bind:value={signingKey} /></label>
					<label>SP signing certificate (env:NAME)<Input aria-label="SP signing certificate" bind:value={signingCertificate} /></label>
				{/if}
				<label>Optional assertion decryption key (env:NAME)<Input aria-label="Decryption key" bind:value={decryptionKey} /></label>
				<p class="text-sm text-muted-foreground">Signed assertions are required. If you supply a decryption key, plaintext assertions are not a fallback.</p>
			{/if}
			<label>Mapping claim<Input aria-label="Mapping claim" bind:value={claim} /></label>
			<label>Mapping value<Input aria-label="Mapping value" bind:value={claimValue} /></label>
			<label>Destination roles (comma-separated)<Input aria-label="Destination roles" bind:value={destinationRoles} /></label>
		</div>
		<Button id="okta-save-candidate" class="mt-4" type="button" disabled={busy || !status} onclick={saveCandidate}>Save candidate draft</Button>
		<Button id="okta-test-candidate" class="mt-4" type="button" variant="outline" disabled={busy || !status?.candidate_revision} onclick={testCandidate}>Test saved candidate</Button>
		<Button id="okta-publish-candidate" class="mt-4 ml-2" type="button" disabled={busy || !status?.candidate_revision} onclick={() => activateCandidate('/publish')}>{status?.publish_step_up_connector ? 'Verify and publish tested candidate' : 'Publish tested candidate'}</Button>
		<Button id="okta-rollback-candidate" class="mt-4 ml-2" type="button" variant="outline" disabled={busy || !status?.candidate_revision} onclick={() => activateCandidate('/rollback')}>Rollback to revision</Button>
		<label class="mt-4 block text-sm">Previously published revision to roll back to<Input aria-label="Rollback revision" type="number" min="1" bind:value={rollbackRevision} /></label>
		<Button id="okta-set-default" class="mt-4 ml-2" type="button" variant="outline" disabled={busy || !status?.active_revision} onclick={setDefault}>Set active as default</Button>
		<Button id="okta-clear-default" class="mt-4 ml-2" type="button" variant="outline" disabled={busy || !status?.default} onclick={clearDefault}>Clear cluster default</Button>
	</div>
	<section class="rounded-lg border p-4 space-y-3">
		<h2 class="font-semibold">Governance hierarchy</h2>
		<p class="text-sm text-muted-foreground">Read and set child targets with revision and target-version fencing.</p>
		<div class="grid gap-3 md:grid-cols-3">
			<label class="text-sm">Kind<Input bind:value={hierarchyKind} /></label>
			<label class="text-sm">Target ID<Input bind:value={hierarchyId} /></label>
			<label class="text-sm">Children JSON<Input bind:value={hierarchyChildren} /></label>
		</div>
		<div class="flex gap-2"><Button variant="outline" onclick={loadHierarchy} disabled={busy || !status}>Read hierarchy</Button><Button onclick={setHierarchyChildren} disabled={busy || !status || !hierarchy}>Set children</Button></div>
		{#if hierarchy}<p class="text-xs">Version {hierarchy.version ?? 'unknown'}</p><pre class="max-h-48 overflow-auto rounded-md bg-muted p-3 text-xs">{JSON.stringify(hierarchy.hierarchy ?? [], null, 2)}</pre>{/if}
	</section>
	<RuleOperator tenant={tenant} integration={integrationId} revision={status?.revision ?? -1} target={targetKey()} busy={busy || !status || observedTarget !== targetKey()} />
	<div class="rounded-lg border p-4 space-y-3">
		<h2 class="font-semibold">Assignment write-back (explicit consent)</h2>
		<p class="text-sm text-muted-foreground">Preview never sends a provider write. Confirmation is available only for the exact immutable plan returned by Preview.</p>
		<div class="grid gap-3 md:grid-cols-3">
			<label class="text-sm">Kind<select class="h-10 rounded-md border bg-background px-2" bind:value={writeKind}><option value="app">app</option><option value="group">group</option></select></label>
			<label class="text-sm">Target ID<Input aria-label="Write target ID" bind:value={writeId} /></label>
			<label class="text-sm">Upstream user ID<Input aria-label="Upstream user ID" bind:value={writeUpstreamId} /></label>
		</div>
		<div class="flex flex-wrap gap-2">
			<Button variant="outline" disabled={busy || !status || !writeId || !writeUpstreamId} onclick={previewWrite}>Preview exact edge</Button>
			<Button disabled={busy || !writePreview || writePreviewRevision !== status?.revision || writePreviewTarget !== targetKey()} onclick={confirmWrite}>Confirm this exact preview</Button>
			<Button variant="outline" disabled={busy || !status || !writeId || !writeUpstreamId} onclick={reconcileWrite}>Reconcile</Button>
		</div>
		{#if writePreview && writePreviewRevision === status?.revision && writePreviewTarget === targetKey()}
			<div class="rounded-md border p-3 text-sm">
				<strong>Planned edge (immutable)</strong>
				<p class="mt-2">Change: <code>{JSON.stringify(writePreview.change)}</code></p>
				<p>Required scope: <code>{JSON.stringify(writePreview.required_scope)}</code></p>
				<pre class="mt-2 overflow-auto text-xs">{JSON.stringify(writePreview, null, 2)}</pre>
			</div>
		{/if}
		{#if writeResult}<pre class="max-h-72 overflow-auto rounded-md bg-muted p-3 text-xs" aria-live="polite">{JSON.stringify(writeResult, null, 2)}</pre>{/if}
	</div>
</section>
