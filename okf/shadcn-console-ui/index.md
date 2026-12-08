# Shadcn Console Ui

## Concepts (4)

- [[code-review-feedback-2026-06-29-12-35-08]] · API Reference, shadcn, console, code, review, feedback, 2026
  The re-platform onto SvelteKit + shadcn-svelte is comprehensive and well-executed: every console view reproduced, login/portal folded into the SPA, stable @tanstack/table-core chosen over the broken...

- [[design]] · API Reference, shadcn, console, design, document, overview, affected
  - DataTable (src/lib/components/data-table) — a reusable wrapper over @tanstack/svelte-table (sort + filter + page plugins) rendered with shadcn Table primitives; views supply column defs and rows.

- [[tasks]] · API Reference, shadcn, console, tasks, implementation, plan
  Sequenced so the toolchain + embed contract land first (and stay verifiable), then the shared frontend primitives, then view parity, then the backend auth/serving/CSP changes, then build/CI...

- [[requirements]] · Concept, shadcn, console, requirements, document, introduction, scope
  WHEN the console frontend is built THEN it SHALL be a SvelteKit application configured with adapter-static in SPA mode (SSR disabled, a fallback entry document for client routing), using...

