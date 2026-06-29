<script lang="ts" generics="TData">
	import {
		type ColumnDef,
		type SortingState,
		type PaginationState,
		getCoreRowModel,
		getSortedRowModel,
		getFilteredRowModel,
		getPaginationRowModel
	} from '@tanstack/table-core';
	import { createSvelteTable, FlexRender } from '$lib/components/ui/data-table/index.js';
	import * as Table from '$lib/components/ui/table/index.js';
	import { Input } from '$lib/components/ui/input/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import ChevronUp from '@lucide/svelte/icons/chevron-up';
	import ChevronDown from '@lucide/svelte/icons/chevron-down';
	import ChevronsUpDown from '@lucide/svelte/icons/chevrons-up-down';

	type Props = {
		data: TData[];
		columns: ColumnDef<TData>[];
		/** Show a global-filter search box (for long lists like audit). */
		filter?: boolean;
		filterPlaceholder?: string;
		/** Rows per page; 0 disables pagination. */
		pageSize?: number;
		emptyMessage?: string;
	};
	let {
		data,
		columns,
		filter = false,
		filterPlaceholder = 'Filter…',
		pageSize = 10,
		emptyMessage = 'Nothing to show.'
	}: Props = $props();

	let sorting = $state<SortingState>([]);
	let globalFilter = $state('');
	// The initial page size is intentionally a one-time read of the prop.
	// svelte-ignore state_referenced_locally
	let pagination = $state<PaginationState>({ pageIndex: 0, pageSize: pageSize > 0 ? pageSize : 1_000_000 });

	const table = createSvelteTable({
		get data() {
			return data;
		},
		get columns() {
			return columns;
		},
		state: {
			get sorting() {
				return sorting;
			},
			get globalFilter() {
				return globalFilter;
			},
			get pagination() {
				return pagination;
			}
		},
		getCoreRowModel: getCoreRowModel(),
		getSortedRowModel: getSortedRowModel(),
		getFilteredRowModel: getFilteredRowModel(),
		getPaginationRowModel: getPaginationRowModel(),
		onSortingChange: (u) => (sorting = typeof u === 'function' ? u(sorting) : u),
		onGlobalFilterChange: (u) => (globalFilter = typeof u === 'function' ? u(globalFilter) : u),
		onPaginationChange: (u) => (pagination = typeof u === 'function' ? u(pagination) : u)
	});

	const paginate = $derived(pageSize > 0 && table.getFilteredRowModel().rows.length > pageSize);
</script>

<div class="space-y-3">
	{#if filter}
		<Input
			class="max-w-xs"
			placeholder={filterPlaceholder}
			value={globalFilter}
			oninput={(e) => (globalFilter = e.currentTarget.value)}
		/>
	{/if}

	<div class="rounded-md border">
		<Table.Root>
			<Table.Header>
				{#each table.getHeaderGroups() as headerGroup (headerGroup.id)}
					<Table.Row>
						{#each headerGroup.headers as header (header.id)}
							<Table.Head>
								{#if !header.isPlaceholder}
									{#if header.column.getCanSort()}
										<button
											type="button"
											class="-ml-2 inline-flex items-center gap-1 rounded px-2 py-1 hover:bg-muted"
											onclick={header.column.getToggleSortingHandler()}
										>
											<FlexRender content={header.column.columnDef.header} context={header.getContext()} />
											{#if header.column.getIsSorted() === 'asc'}
												<ChevronUp class="size-3.5" />
											{:else if header.column.getIsSorted() === 'desc'}
												<ChevronDown class="size-3.5" />
											{:else}
												<ChevronsUpDown class="size-3.5 opacity-50" />
											{/if}
										</button>
									{:else}
										<FlexRender content={header.column.columnDef.header} context={header.getContext()} />
									{/if}
								{/if}
							</Table.Head>
						{/each}
					</Table.Row>
				{/each}
			</Table.Header>
			<Table.Body>
				{#each table.getRowModel().rows as row (row.id)}
					<Table.Row>
						{#each row.getVisibleCells() as cell (cell.id)}
							<Table.Cell>
								<FlexRender content={cell.column.columnDef.cell} context={cell.getContext()} />
							</Table.Cell>
						{/each}
					</Table.Row>
				{:else}
					<Table.Row>
						<Table.Cell colspan={columns.length} class="h-24 text-center text-muted-foreground">
							{emptyMessage}
						</Table.Cell>
					</Table.Row>
				{/each}
			</Table.Body>
		</Table.Root>
	</div>

	{#if paginate}
		<div class="flex items-center justify-end gap-2">
			<span class="text-sm text-muted-foreground">
				Page {table.getState().pagination.pageIndex + 1} of {table.getPageCount()}
			</span>
			<Button
				variant="outline"
				size="sm"
				onclick={() => table.previousPage()}
				disabled={!table.getCanPreviousPage()}>Previous</Button
			>
			<Button
				variant="outline"
				size="sm"
				onclick={() => table.nextPage()}
				disabled={!table.getCanNextPage()}>Next</Button
			>
		</div>
	{/if}
</div>
