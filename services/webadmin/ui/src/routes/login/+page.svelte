<script lang="ts">
	import { onMount } from 'svelte';
	import { base } from '$app/paths';
	import { goto } from '$app/navigation';
	import { login, connectors } from '$lib/api/auth';
	import type { LoginConnector } from '$lib/api/types';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Label } from '$lib/components/ui/label/index.js';
	import * as Card from '$lib/components/ui/card/index.js';
	import { Separator } from '$lib/components/ui/separator/index.js';
	import ThemeToggle from '$lib/components/theme-toggle.svelte';

	let username = $state('');
	let password = $state('');
	let error = $state('');
	let busy = $state(false);
	let sso = $state<LoginConnector[]>([]);
	let loginTokenId = $state<string | undefined>(undefined);

	onMount(async () => {
		loginTokenId = new URLSearchParams(window.location.search).get('login_token') || undefined;
		sso = await connectors();
	});

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		busy = true;
		const r = await login(username, password, loginTokenId);
		if (r.ok) {
			await goto(`${base}/admin`);
		} else {
			error = r.error || 'Sign in failed.';
		}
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
			<form class="flex flex-col gap-4" onsubmit={submit}>
				{#if error}
					<p class="text-sm text-destructive" role="alert">{error}</p>
				{/if}
				<div class="flex flex-col gap-1.5">
					<Label for="username">Username</Label>
					<!-- svelte-ignore a11y_autofocus -->
					<Input id="username" bind:value={username} autocomplete="username" autofocus required />
				</div>
				<div class="flex flex-col gap-1.5">
					<Label for="password">Password</Label>
					<Input
						id="password"
						type="password"
						bind:value={password}
						autocomplete="current-password"
						required
					/>
				</div>
				<Button type="submit" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</Button>
			</form>

			{#if sso.length}
				<div class="my-4 flex items-center gap-3">
					<Separator class="flex-1" />
					<span class="text-xs text-muted-foreground">or</span>
					<Separator class="flex-1" />
				</div>
				<div class="flex flex-col gap-2">
					{#each sso as c (c.name)}
						<Button variant={c.default ? 'default' : 'outline'} href={loginTokenId ? `${c.login_path}?login_token_id=${encodeURIComponent(loginTokenId)}` : c.login_path}>Sign in with {c.name}{c.default ? ' (default)' : ''}</Button>
					{/each}
				</div>
			{/if}
		</Card.Content>
	</Card.Root>
</div>
