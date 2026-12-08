<script lang="ts">
	import { untrack } from 'svelte';
	import { createChart, AreaSeries, ColorType, type IChartApi, type ISeriesApi, type UTCTimestamp } from 'lightweight-charts';
	import { mode } from 'mode-watcher';

	type Point = { time: number; value: number };
	type Props = { data: Point[]; height?: number; label?: string };
	let { data, height = 220, label = '' }: Props = $props();

	let container: HTMLDivElement;
	let chart: IChartApi | undefined;
	let series: ISeriesApi<'Area'> | undefined;

	// Theme-aware palette (Requirement 9.3): green series + theme-matched grid/text/background.
	const palette = $derived(
		mode.current === 'dark'
			? { line: '#22c55e', top: 'rgba(34,197,94,0.4)', bottom: 'rgba(34,197,94,0)', text: '#a1a1aa', grid: '#27272a' }
			: { line: '#16a34a', top: 'rgba(22,163,74,0.4)', bottom: 'rgba(22,163,74,0)', text: '#52525b', grid: '#e4e4e7' }
	);

	function applyTheme() {
		if (!chart || !series) return;
		chart.applyOptions({
			layout: { background: { type: ColorType.Solid, color: 'transparent' }, textColor: palette.text },
			grid: { vertLines: { color: palette.grid }, horzLines: { color: palette.grid } }
		});
		series.applyOptions({ lineColor: palette.line, topColor: palette.top, bottomColor: palette.bottom });
	}

	// Create the chart once. Palette/height are read untracked so a theme toggle does NOT tear the
	// chart down — the data effect below re-applies colors via applyTheme().
	$effect(() => {
		const p = untrack(() => palette);
		chart = createChart(container, {
			height: untrack(() => height),
			autoSize: true,
			layout: { background: { type: ColorType.Solid, color: 'transparent' }, textColor: p.text },
			grid: { vertLines: { color: p.grid }, horzLines: { color: p.grid } },
			rightPriceScale: { borderVisible: false },
			timeScale: { borderVisible: false, timeVisible: true, secondsVisible: false }
		});
		series = chart.addSeries(AreaSeries, { lineColor: p.line, topColor: p.top, bottomColor: p.bottom, lineWidth: 2 });
		return () => {
			chart?.remove();
			chart = undefined;
			series = undefined;
		};
	});

	// Push data + re-theme reactively.
	$effect(() => {
		if (!series) return;
		series.setData(data.map((p) => ({ time: p.time as UTCTimestamp, value: p.value })));
		applyTheme();
		if (data.length) chart?.timeScale().fitContent();
	});
</script>

<div class="relative w-full" style="height: {height}px">
	<div bind:this={container} class="h-full w-full"></div>
	{#if data.length === 0}
		<div class="absolute inset-0 flex items-center justify-center text-sm text-muted-foreground">
			{label ? `Collecting ${label}…` : 'Collecting data…'}
		</div>
	{/if}
</div>
