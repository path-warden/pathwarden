# Rust Musts
Must run cargo clippy. Do not use .unwrap() or .expect() under any circumstances; handle all errors via Result.

<!-- pyra managed instructions -->
# Pyra authority workflow (managed)

Apply these rules to equivalent specification, planning, implementation, and review work, regardless of skill, command, prompt, or workflow name.

## Plan

- Obtain explicit human approval before requirements → design and design → implementation planning.
- Before design: `get_artifact` approved requirements; `find_decisions`/`get_context` applicable Canon; preserve literal IDs and relationships.
- After requirements/design approval: `pyra project <file>` (`--write` if existing), then `pyra gate .`. Tasks must trace to approved requirements/design. Do not implement unapproved or failing authority.

## Implement

- Before code exploration/change, query Pyra MCP: `find_decisions` (area), `get_artifact` (governing Canon), `get_context` (Canon-first context).
- Accepted Canon is binding. On conflict, stop and report; never work around it.
- After authority status/relationship changes, run `pyra rebuild .` before further grounding.

## Review and complete

- For any code/change/pre-commit/equivalent review, check correctness, security, tests, clarity, and conventions; also run `pyra gate . --sarif` and `pyra relationships . --summary --validate`.
- Blocking gate findings block approval: cite known Canon, fix, and rerun.
- Claim completion only with test evidence, a passing gate, and no blocking relationship-integrity failures.
- Keep `pyra` on PATH; repository-local MCP configuration starts `pyra serve` automatically.
<!-- pyra managed instructions -->

<!-- >>> pyra managed instructions >>> -->
## Pyra authority workflow (managed)

Apply these rules to equivalent specification, planning, implementation, and review work, regardless of skill, command, prompt, or workflow name.

### Plan

- Obtain explicit human approval before requirements → design and design → implementation planning.
- Before design: `get_artifact` approved requirements; `find_decisions`/`get_context` applicable Canon; preserve literal IDs and relationships.
- After requirements/design approval: `pyra project <file>` (`--write` if existing), then `pyra gate .`. Tasks must trace to approved requirements/design. Do not implement unapproved or failing authority.

### Implement

- Before code exploration/change, query Pyra MCP: `find_decisions` (area), `get_artifact` (governing Canon), `get_context` (Canon-first context).
- Accepted Canon is binding. On conflict, stop and report; never work around it.
- After authority status/relationship changes, run `pyra rebuild .` before further grounding.

### Review and complete

- For any code/change/pre-commit/equivalent review, check correctness, security, tests, clarity, and conventions; also run `pyra gate . --sarif` and `pyra relationships . --summary --validate`.
- Blocking gate findings block approval: cite known Canon, fix, and rerun.
- Claim completion only with test evidence, a passing gate, and no blocking relationship-integrity failures.
- Keep `pyra` on PATH; repository-local MCP configuration starts `pyra serve` automatically.<!-- <<< pyra managed instructions <<< -->
