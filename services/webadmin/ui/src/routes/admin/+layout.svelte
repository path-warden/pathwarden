<script lang="ts">
	import { onMount } from 'svelte';
	import { base } from '$app/paths';
	import { page } from '$app/state';
	import { api, getSession, AuthError, type Session } from '$lib/api/client';
	import type { TrustedCluster } from '$lib/api/types';
	import { logout } from '$lib/api/auth';
	import { goto } from '$app/navigation';
	import { Button } from '$lib/components/ui/button/index.js';
	import { Skeleton } from '$lib/components/ui/skeleton/index.js';
	import * as Sheet from '$lib/components/ui/sheet/index.js';
	import ThemeToggle from '$lib/components/theme-toggle.svelte';
	import MenuIcon from '@lucide/svelte/icons/menu';
	import LogOutIcon from '@lucide/svelte/icons/log-out';

	let { children } = $props();

	type State = 'loading' | 'ok' | 'forbidden';
	let status = $state<State>('loading');
	let session = $state<Session | null>(null);
	// A cluster is a "leaf" once it trusts at least one root; a root/default cluster trusts none.
	// This drives which federation view is offered: leaves manage the roots they trust, roots/default
	// clusters manage the leaves connected to them.
	let isLeaf = $state(false);

	// Federation entry sits directly below the dashboard, and is role-specific: leaves see only
	// "Trusted clusters" (the roots they trust); roots/default clusters see only "Remote clusters".
	const nav = $derived([
		{ href: '', label: 'Dashboard' },
		isLeaf
			? { href: '/trusted-clusters', label: 'Trusted clusters' }
			: { href: '/remote-clusters', label: 'Remote clusters' },
		{ href: '/relays', label: 'Relays' },
		{ href: '/hosts', label: 'Host agents' },
		{ href: '/pathways', label: 'Pathways' },
		{ href: '/connectors', label: 'Connectors' },
		{ href: '/roles', label: 'Roles' },
		{ href: '/webusers', label: 'Web users' },
		{ href: '/users', label: 'Users / groups' },
		{ href: '/config', label: 'Configuration' },
		{ href: '/audit', label: 'Audit log' },
		{ href: '/locks', label: 'Locks' }
	]);

	function isActive(href: string): boolean {
		const full = `${base}/admin${href}`;
		return href === '' ? page.url.pathname === `${base}/admin` : page.url.pathname.startsWith(full);
	}

	onMount(async () => {
		try {
			session = await getSession();
			// Classify this cluster's federation role. Any failure (e.g. federation disabled on a
			// non-durable cluster) leaves it as a root/default cluster, which is the safe default.
			try {
				const trusted = await api.get<TrustedCluster[]>('/federation/trusted');
				isLeaf = trusted.length > 0;
			} catch {
				isLeaf = false;
			}
			status = 'ok';
		} catch (e) {
			if (e instanceof AuthError && e.status === 403) status = 'forbidden';
			else await goto(`${base}/login`);
		}
	});

	async function doLogout() {
		await logout();
		await goto(`${base}/login`);
	}
</script>

{#snippet navLinks()}
	{#each nav as item (item.href)}
		<a
			href={`${base}/admin${item.href}`}
			class="block rounded-md px-3 py-2 text-sm font-medium transition-colors hover:bg-muted {isActive(
				item.href
			)
				? 'bg-muted text-foreground'
				: 'text-muted-foreground'}"
		>
			{item.label}
		</a>
	{/each}
{/snippet}

{#if status === 'loading'}
	<div class="space-y-3 p-8">
		<Skeleton class="h-8 w-48" />
		<Skeleton class="h-64 w-full" />
	</div>
{:else if status === 'forbidden'}
	<div class="flex min-h-screen items-center justify-center p-6">
		<div class="text-center">
			<h2 class="text-xl font-semibold">Insufficient privileges</h2>
			<p class="mt-2 text-muted-foreground">The admin console requires the 'admin' role.</p>
			<Button class="mt-4" variant="outline" onclick={doLogout}>Sign out</Button>
		</div>
	</div>
{:else}
	<div class="min-h-screen">
		<header class="flex items-center gap-3 border-b px-4 py-3">
			<div class="md:hidden">
				<Sheet.Root>
					<Sheet.Trigger>
						{#snippet child({ props })}
							<Button {...props} variant="ghost" size="icon" aria-label="Open navigation">
								<MenuIcon class="size-5" />
							</Button>
						{/snippet}
					</Sheet.Trigger>
					<Sheet.Content side="left" class="w-64">
						<Sheet.Header>
							<Sheet.Title>pathwarden</Sheet.Title>
						</Sheet.Header>
						<nav class="space-y-1 p-2">{@render navLinks()}</nav>
					</Sheet.Content>
				</Sheet.Root>
			</div>
			<a href={`${base}/admin`} class="font-semibold">pathwarden</a>
			<span class="text-sm text-muted-foreground">admin console</span>
			<div class="flex-1"></div>
			<span class="hidden text-sm text-muted-foreground sm:inline">{session?.username ?? ''}</span>
			<ThemeToggle />
			<Button variant="ghost" size="icon" title="Log out" aria-label="Log out" onclick={doLogout}>
				<LogOutIcon class="size-5" />
			</Button>
		</header>
		<div class="flex">
			<aside class="hidden w-56 shrink-0 border-r p-3 md:block">
				<nav class="space-y-1">{@render navLinks()}</nav>
			</aside>
			<main class="min-w-0 flex-1 p-6">{@render children()}</main>
		</div>
	</div>
{/if}
