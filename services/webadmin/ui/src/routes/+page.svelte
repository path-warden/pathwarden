<script lang="ts">
	import { base } from '$app/paths';
	import { onMount } from 'svelte';
	import { Button } from '$lib/components/ui/button/index.js';
	import * as Card from '$lib/components/ui/card/index.js';
	import { logout } from '$lib/api/auth';
	import { buildHeaders, cookie } from '$lib/api/util';
	import ThemeToggle from '$lib/components/theme-toggle.svelte';

	let apps = $state<{ tenant: string; id: string }[]>([]);
	let samlError = $state('');
	let launching = $state(false);
	let approval = $state<{tenant: string; app: string; challenge: string; target: string; action: string} | null>(null);

	onMount(() => {
		void fetch('/web/api/saml/apps', { cache: 'no-store' }).then(async (response) => {
			if (response.status === 401) return;
			if (!response.ok) throw new Error();
			apps = await response.json();
		}).catch(() => { samlError = 'Could not load SAML applications.'; });
	});

	async function launch(tenant: string, id: string) {
		if (launching) return;
		launching = true;
		samlError = '';
		try {
			if (!cookie('csrf', document.cookie)) {
				const session = await fetch('/web/api/session', { cache: 'no-store' });
				if (!session.ok) throw new Error();
			}
			const headers = new Headers(buildHeaders('POST', false, cookie('csrf', document.cookie)));
			if (approval?.tenant === tenant && approval.app === id) headers.set('X-Approval-Id', approval.challenge);
			const response = await fetch(`/web/api/saml/apps/${encodeURIComponent(tenant)}/${encodeURIComponent(id)}/launch`, {
				method: 'POST',
				headers
			});
			if (!response.ok) throw new Error();
			const { url, challenge, target_digest, action_digest } = await response.json();
			if (challenge) {
				approval = {tenant, app: id, challenge, target: target_digest, action: action_digest};
				launching = false;
				return;
			}
			const target = new URL(url);
			if (target.protocol !== 'https:') throw new Error();
			window.location.assign(target.href);
		} catch {
			samlError = 'Application launch was denied or is unavailable.';
			approval = null;
			launching = false;
		}
	}

	async function doLogout() {
		await logout(`${base}/login`);
	}
</script>

<div class="flex min-h-screen flex-col items-center justify-center gap-6 p-6">
	<div class="absolute right-4 top-4"><ThemeToggle /></div>
	<Card.Root class="w-full max-w-sm">
		<Card.Header>
			<Card.Title class="text-2xl">pathwarden</Card.Title>
			<Card.Description>Cluster administration</Card.Description>
		</Card.Header>
		<Card.Content class="flex flex-col gap-3">
			<Button href={`${base}/okta`}>My Okta applications</Button>
			{#each apps as app (`${app.tenant}/${app.id}`)}
				<Button variant="outline" disabled={launching} onclick={() => launch(app.tenant, app.id)}>
					{app.id} ({app.tenant})
				</Button>
			{/each}
			{#if approval}
				<p>Verify launch of {approval.app} in a separate tab, then select the application again.</p>
				<dl class="break-all text-sm"><dt>Target fingerprint</dt><dd>{approval.target}</dd><dt>Action fingerprint</dt><dd>{approval.action}</dd></dl>
				<a href={`${base}/review/action?id=${encodeURIComponent(approval.challenge)}`} target="_blank" rel="noopener noreferrer">Verify application launch</a>
			{/if}
			{#if samlError}<p role="alert" class="text-sm">{samlError}</p>{/if}
			<Button href={`${base}/review`} variant="outline">Access reviews</Button>
			<Button variant="outline" onclick={doLogout}>Log out</Button>
		</Card.Content>
	</Card.Root>
</div>
