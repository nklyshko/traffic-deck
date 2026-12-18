## Agent skills

### Issue tracker

Tracked locally in Beads via the `td-dev` CLI shim (never call `bd` directly). See `docs/agents/issue-tracker.md`.

### Triage labels

Default five-role vocabulary (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout (`GLOSSARY.md` and `docs/adr/` at the repo root). See `docs/agents/domain.md`.

## Coding standards

### Comments

Write only "why"-comments (non-obvious invariants, trade-offs, ADR references); never write obvious "what"-comments that restate the code.
