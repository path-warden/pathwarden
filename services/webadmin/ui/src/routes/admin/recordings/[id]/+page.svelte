<script lang="ts">
	import { onMount, onDestroy } from 'svelte';
	import { base } from '$app/paths';
	import { page } from '$app/state';
	import { AuthError, handleAuthError, api } from '$lib/api/client';
	import type { RecordingIndex } from '$lib/api/types';
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import { parseCast, renderAt, type Cast } from '$lib/recordings/asciicast';

	const id = page.params.id;

	let meta = $state<RecordingIndex | null>(null);
	let cast = $state<Cast | null>(null);
	let error = $state('');
	let loading = $state(true);

	// Playback state.
	let playing = $state(false);
	let current = $state(0); // seconds
	let speed = $state(1);
	let timer: ReturnType<typeof setInterval> | null = null;
	let lastTick = 0;

	const duration = $derived(cast?.duration ?? 0);
	const screen = $derived(cast ? renderAt(cast, current) : '');
	const partial = $derived(meta ? meta.state === 'interrupted' || meta.state === 'truncated' : false);

	async function fetchStream(): Promise<string> {
		const resp = await fetch(`/admin/v1/recordings/${id}/stream`, { credentials: 'same-origin' });
		if (resp.status === 401 || resp.status === 403) throw new AuthError(resp.status);
		if (!resp.ok) throw new Error(`stream failed: ${resp.status}`);
		return resp.text();
	}

	onMount(async () => {
		try {
			meta = await api.get<RecordingIndex>(`/recordings/${id}`);
			cast = parseCast(await fetchStream());
		} catch (e) {
			if (e instanceof AuthError) return handleAuthError(e);
			error = (e as Error).message;
		} finally {
			loading = false;
		}
	});

	function stopTimer() {
		if (timer) {
			clearInterval(timer);
			timer = null;
		}
	}
	onDestroy(stopTimer);

	function tick() {
		const now = performance.now();
		const dt = ((now - lastTick) / 1000) * speed;
		lastTick = now;
		current = Math.min(duration, current + dt);
		if (current >= duration) {
			playing = false;
			stopTimer();
		}
	}

	function play() {
		if (!cast || playing) return;
		if (current >= duration) current = 0;
		playing = true;
		lastTick = performance.now();
		timer = setInterval(tick, 100);
	}
	function pause() {
		playing = false;
		stopTimer();
	}
	function toggle() {
		playing ? pause() : play();
	}
	function onSeek(e: Event) {
		current = Number((e.target as HTMLInputElement).value);
	}

	const fmt = (s: number) => {
		const m = Math.floor(s / 60);
		const sec = Math.floor(s % 60);
		return `${m}:${sec.toString().padStart(2, '0')}`;
	};
</script>

<div class="mb-4 flex items-center justify-between">
	<h1 class="text-2xl font-semibold">Recording</h1>
	<a href={`${base}/admin/recordings`} class="text-sm text-primary hover:underline">← All recordings</a>
</div>

{#if error}
	<p class="text-sm text-destructive">Error: {error}</p>
{:else if loading}
	<p class="text-sm text-muted-foreground">Loading…</p>
{:else if meta && cast}
	<div class="mb-3 flex flex-wrap items-center gap-x-6 gap-y-1 text-sm text-muted-foreground">
		<span><span class="font-medium text-foreground">{meta.user}</span> @ {meta.target}</span>
		<span>Kind: {meta.kind}</span>
		<span>State: <Badge variant={partial ? 'destructive' : 'secondary'}>{meta.state}</Badge></span>
		{#if meta.command}<span>Command: <code>{meta.command}</code></span>{/if}
	</div>

	{#if partial}
		<p class="mb-3 rounded border border-destructive/40 bg-destructive/10 p-2 text-sm text-destructive">
			This recording is <strong>{meta.state}</strong> — playback shows the captured portion only.
		</p>
	{/if}

	<pre class="h-[60vh] overflow-auto rounded bg-black p-3 font-mono text-sm leading-snug text-green-200">{screen}</pre>

	<div class="mt-3 flex items-center gap-3">
		<Button size="sm" onclick={toggle}>{playing ? 'Pause' : 'Play'}</Button>
		<span class="tabular-nums text-sm text-muted-foreground">{fmt(current)} / {fmt(duration)}</span>
		<input
			class="flex-1"
			type="range"
			min="0"
			max={duration || 0}
			step="0.1"
			value={current}
			oninput={onSeek}
		/>
		<label class="text-sm">
			Speed:
			<select class="ml-1 rounded border bg-background px-2 py-1" bind:value={speed}>
				<option value={1}>1x</option>
				<option value={2}>2x</option>
				<option value={4}>4x</option>
			</select>
		</label>
		<Button size="sm" variant="outline" href={`/admin/v1/recordings/${id}/export`} target="_blank">
			Export .cast
		</Button>
	</div>
{/if}
