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

	type NavLeaf = { href: string; label: string };
	type NavGroup = { label: string; href: string; children: NavLeaf[] };
	type NavItem = NavLeaf | NavGroup;

	// The infrastructure resources are grouped under "Resources" (a summary page + four children).
	// The 4th child is role-specific: a leaf cluster manages the roots it trusts ("Trusted clusters");
	// a root/default cluster manages the leaves connected to it ("Remote clusters").
	const nav = $derived<NavItem[]>([
		{ href: '', label: 'Dashboard' },
		{
			label: 'Resources',
			href: '/resources',
			children: [
				{ href: '/relays', label: 'Relays' },
				{ href: '/connector-agents', label: 'Connectors' },
				{ href: '/pathways', label: 'Pathways' },
				isLeaf
					? { href: '/trusted-clusters', label: 'Trusted clusters' }
					: { href: '/remote-clusters', label: 'Remote clusters' }
			]
		},
		{ href: '/hosts', label: 'Host agents' },
		{ href: '/connectors', label: 'SSO connectors' },
		{ href: '/okta', label: 'Okta enrollment' },
		{ href: '/webusers', label: 'Web users' },
		{ href: '/users', label: 'Users / groups' },
		{ href: '/config', label: 'Configuration' },
		{ href: '/audit', label: 'Audit log' },
		{ href: '/recordings', label: 'Session recordings' },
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
			else await goto(`${base}/login?return_to=${encodeURIComponent(page.url.pathname)}`);
		}
	});

	async function doLogout() {
		await logout();
		await goto(`${base}/login`);
	}
</script>

{#snippet navLink(href: string, label: string)}
	<a
		href={`${base}/admin${href}`}
		class="block rounded-md px-3 py-2 text-sm font-medium transition-colors hover:bg-muted {isActive(
			href
		)
			? 'bg-muted text-foreground'
			: 'text-muted-foreground'}"
	>
		{label}
	</a>
{/snippet}

{#snippet navLinks()}
	{#each nav as item (item.label)}
		{#if 'children' in item}
			{@render navLink(item.href, item.label)}
			<div class="ml-3 space-y-1 border-l pl-2">
				{#each item.children as child (child.href)}
					{@render navLink(child.href, child.label)}
				{/each}
			</div>
		{:else}
			{@render navLink(item.href, item.label)}
		{/if}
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
