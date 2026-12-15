<script lang="ts">
	import { onMount } from 'svelte';
	import { base } from '$app/paths';
	import { goto } from '$app/navigation';
	import { login, connectors, routeIdentifier } from '$lib/api/auth';
	import type { LoginConnector } from '$lib/api/types';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import * as Card from '$lib/components/ui/card/index.js';
	import { Separator } from '$lib/components/ui/separator/index.js';
	import ThemeToggle from '$lib/components/theme-toggle.svelte';

	let username = $state('');
	let password = $state('');
	let identifier = $state('');
	let error = $state('');
	let busy = $state(false);
	let sso = $state<LoginConnector[]>([]);
	let loginTokenId = $state<string | undefined>(undefined);
	let returnTo = $state('');
	function startPath(path: string) {
		const query = new URLSearchParams();
		if (loginTokenId) query.set('login_token_id', loginTokenId);
		if (returnTo) query.set('return_to', returnTo);
		return query.size ? `${path}?${query}` : path;
	}

	onMount(async () => {
		const query = new URLSearchParams(window.location.search);
		loginTokenId = query.get('login_token') || undefined;
		const target = query.get('return_to') || '';
		if (/^\/web\/admin(?:\/[a-z-]+)?$/.test(target)) returnTo = target;
		sso = await connectors();
	});

	async function submitLocal(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		busy = true;
		const r = await login(username, password, loginTokenId);
		if (r.ok) {
			await goto(returnTo || `${base}/admin`);
		} else {
			error = r.error || 'Sign in failed.';
			busy = false;
		}
	}

	async function submitSso(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		busy = true;
		const value = identifier.trim();
		if (!value) {
			error = 'Enter your organization or email.';
			busy = false;
			return;
		}
		const route = await routeIdentifier(value);
		if (route?.connector) {
			window.location.assign(startPath(`/web/sso/${encodeURIComponent(route.connector)}/login`));
			return;
		}
		if (route?.preference === 'named_default') {
			window.location.assign(startPath('/web/auth/default/login'));
			return;
		}
		error = route?.preference === 'local'
			? 'Use local sign in below.'
			: 'No matching sign-in provider.';
		busy = false;
	}
</script>

<div class="flex min-h-screen items-center justify-center p-6">
	<div class="absolute right-4 top-4"><ThemeToggle /></div>
	<Card.Root class="w-full max-w-sm">
		<Card.Header>
			<Card.Title class="text-2xl">pathwarden</Card.Title>
			<Card.Description>Sign in to the admin console</Card.Description>
		</Card.Header>
		<Card.Content>
			<form class="flex flex-col gap-4" onsubmit={submitSso}>
				{#if error}
					<p class="text-sm text-destructive" role="alert">{error}</p>
				{/if}
				<div class="flex flex-col gap-1.5">
					<Label for="identifier">Organization or email</Label>
					<Input id="identifier" bind:value={identifier} autocomplete="username" placeholder="you@example.com" />
				</div>
				<Button type="submit" disabled={busy}>{busy ? 'Checking…' : 'Continue with SSO'}</Button>
			</form>
			<Separator class="my-4" />
			<form class="flex flex-col gap-4" onsubmit={submitLocal}>
				<div class="flex flex-col gap-1.5">
					<Label for="username">Username</Label>
					<Input id="username" bind:value={username} autocomplete="username" required />
				</div>
				<div class="flex flex-col gap-1.5">
					<Label for="password">Password</Label>
					<Input id="password" type="password" bind:value={password} autocomplete="current-password" required />
				</div>
				<Button type="submit" variant="outline" disabled={busy}>Sign in locally</Button>
			</form>

			{#if sso.length}
				<div class="my-4 flex items-center gap-3">
					<Separator class="flex-1" />
					<span class="text-xs text-muted-foreground">or</span>
					<Separator class="flex-1" />
				</div>
				<div class="flex flex-col gap-2">
					{#each sso as c (c.name)}
						<Button variant={c.default ? 'default' : 'outline'} href={startPath(c.login_path)}>{c.label || `Sign in with ${c.name}`}{c.default ? ' (default)' : ''}</Button>
					{/each}
				</div>
			{/if}
		</Card.Content>
	</Card.Root>
</div>
