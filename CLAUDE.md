# CLAUDE.md

Guidance for Claude Code (and every sub-agent) working in this repository.

## What this is

`librumble` is a from-scratch Rust implementation of the Mumble client protocol (a port and completion of
`libmumble`): `mumble-proto`, `mumble-crypto`, `mumble-client` and the reserved `mumble-server`. See `README.md`.
It is used by `librumble-bot` (the bot layer that `near` builds on) and by `rumble` (the desktop client); a change
to the public API of `mumble-client` breaks both.

## Where the work is planned: read this before starting

Work on `librumble`, `librumble-bot` and `rumble` is planned and decided **in the `near` repository**
(`https://github.com/Mello-Bot/near`). Before starting any work here, clone `near` next to this repository
(read-only is enough) and read:

| Path in `near` | Content |
| --- | --- |
| `docs/PROGRESS.md` | Current state of every work package, open follow-ups. Read first. |
| `docs/plans/WP-L*.md` | Plans and reviews of librumble work packages (`WP-B*`: librumble-bot, `WP-R*`: rumble). |
| `docs/decisions/NNNN-*.md` | ADRs, including dependency decisions (ADR-0011 crate baseline, ADR-0012, ADR-0015). |
| `docs/process/WORKFLOW.md`, `docs/process/LESSONS.md` | The agent pipeline and the lessons it produced. |

`near`'s plans and decisions take priority, unless they are wrong; then raise it with the owner. Execution logs of
this repository live in `porting/` (`STEP_*.md`, `WP-L*.md`). Shared behaviour that both `rumble` and
`librumble-bot` need belongs here, at the lowest common layer; the upper layers align afterwards, when the owner
says so.

## Build disk space in cloud sessions

Cloud sessions have a small, fixed disk allowance. This repository's `target/` is 2-3 GB; a `rumble` build next to
it is 10-20 GB. Do not delete build caches routinely (it makes rebuilds slow): clean only when free space drops below
about 15 GB, and clean up temporary worktrees and their `target/` when the work ends. See `rumble/CLAUDE.md` for the
full note.
