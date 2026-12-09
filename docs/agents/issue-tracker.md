# Issue tracker: Beads (`td-dev`)

Issues and specs for this repo live in a local [Beads](https://github.com/gastownhall/beads) database (prefix `td`, IDs like `td-a1b2`) stored outside the checkout so it is never committed and is shared across all git worktrees.

**Always use the `td-dev` CLI shim for all operations — never invoke `bd` directly and never run `bd init` inside this repo or any worktree.**

## Conventions

- **Create an issue**: `td-dev create "<title>" --body-file -` (pipe multi-line body on stdin; use `-d "..."` for short descriptions, `-l a,b` for labels, `-p 0..4` for priority).
- **Read an issue**: `td-dev show <id> --json --include-comments` (or `td-dev show <id>` for human-readable output).
- **List issues**: `td-dev list --json` (add `-l <label>`, `--all` to include closed, `--parent <id>`, `--no-assignee`).
- **Make an issue a sub-issue of a parent**: `td-dev create "<title>" --parent <parent-id> ...`. Inspect children with `td-dev children <parent-id> --json`.
- **Blocking**: native Beads dependencies. Add an edge at creation with `td-dev create "<title>" --deps blocked-by:<blocker-id>` or afterwards with `td-dev dep <blocker-id> --blocks <blocked-id>` (equivalently `td-dev dep add <blocked-id> <blocker-id>`). A ticket is unblocked when every blocker is closed.
- **Check ready / unblocked work**: `td-dev ready --json` (or `td-dev ready --parent <id> --json` for ready descendants under a parent; `td-dev ready --explain` shows why issues are ready or blocked).
- **Comment on an issue**: `td-dev comment <id> "<text>"` (or pipe via `td-dev comment <id> --stdin`). List comments with `td-dev comments <id>`.
- **Apply / remove labels**: `td-dev label add <id> <label>` / `td-dev label remove <id> <label>` (or `td-dev update <id> --add-label <label>`). Labels are free-form strings — no pre-creation step is needed.
- **Claim / assign**: `td-dev update <id> --claim` (atomically sets assignee and status to `in_progress`).
- **Close**: post the explanation with `td-dev comment <id> "<explanation>"`, then `td-dev close <id> --reason "<short summary>"`.

## Pull requests as a triage surface

**PRs as a request surface: no.** _(Issues live in Beads, not GitHub Issues/PRs.)_

## When a skill says "publish to the issue tracker"

Create a Beads issue with `td-dev create`.

## When a skill says "fetch the relevant ticket"

Read it with `td-dev show <id> --json --include-comments`.

## Wayfinding operations

Used by `/wayfinder`. The **map** is a single issue with **child** issues as tickets.

- **Map**: a single issue labelled `wayfinder:map`, holding the Notes / Decisions-so-far / Fog body (`td-dev create "<title>" -l wayfinder:map --body-file -`).
- **Child ticket**: `td-dev create "<title>" --parent <map-id> -l wayfinder:<type> --body-file -` (`research`/`prototype`/`grilling`/`task`).
- **Blocking**: see **Blocking** under Conventions.
- **Frontier query**: `td-dev ready --parent <map-id> --json` (returns open, unassigned, unblocked descendants of the map).
- **Claim**: `td-dev update <id> --claim`, the session's first write.
- **Resolve**: `td-dev comment <id> "<answer>"`, then `td-dev close <id>`, then update the map's Decisions-so-far (`td-dev update <map-id> --append-notes "<pointer>"`).

## Local shim setup (new machine)

`td-dev` is a small executable wrapper on `PATH` (e.g. `~/.local/bin/td-dev`) pointing at an external Beads workspace backed by Dolt's shared server:

```sh
# One-time workspace init (outside the repo checkout)
mkdir -p ~/.local/share/traffic-deck-beads
cd ~/.local/share/traffic-deck-beads
bd init --shared-server --prefix td --skip-agents --skip-hooks --non-interactive
git config beads.role maintainer

# ~/.local/bin/td-dev (chmod +x)
#!/usr/bin/env sh
exec bd -C "${XDG_DATA_HOME:-$HOME/.local/share}/traffic-deck-beads" "$@"
```

If the shared Dolt server is stopped (e.g. after a reboot), start it with `td-dev dolt start` and verify with `td-dev dolt show`.
