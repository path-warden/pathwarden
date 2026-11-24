<script lang="ts">
	import { base } from '$app/paths';
	import { goto } from '$app/navigation';
	import { Button } from '$lib/components/ui/button/index.js';
	import * as Card from '$lib/components/ui/card/index.js';
	import { logout } from '$lib/api/auth';
	import ThemeToggle from '$lib/components/theme-toggle.svelte';

	async function doLogout() {
		await logout();
		await goto(`${base}/login`);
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
			<Button href={`${base}/review`} variant="outline">Access reviews</Button>
			<Button variant="outline" onclick={doLogout}>Log out</Button>
		</Card.Content>
	</Card.Root>
</div>
