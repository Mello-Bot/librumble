# CLAUDE.md

Guidance for Claude Code (and every sub-agent) working in this repository.

## What this is

`librumble` is a from-scratch Rust implementation of the Mumble client protocol (a port and completion of
`libmumble`): `mumble-proto`, `mumble-crypto`, `mumble-client` and the reserved `mumble-server`. See `README.md`.
It is used by `librumble-bot` (the bot layer that `near` builds on) and by `rumble` (the desktop client); a change
to the public API of `mumble-client` breaks both.

## Where the work is planned and decided: read this before starting

The plans, design decisions and work logs of this library belong **in this repository**: `porting/` holds the
step logs (`STEP_*.md`) and work-package logs (`WP-L*.md`). `near` (the Mello backend) and `librumble-bot` may ask
for library work, but the library's decisions are recorded here.

Some librumble plans and ADRs ended up in the `near` repository by mistake (`docs/plans/WP-L01-*`, `WP-L02-*` and
their reviews; ADR-0012 and ADR-0015 in `docs/decisions/`). Until they are moved here, clone `near` next to this
repository (read-only is enough) and read them, with `near`'s `docs/PROGRESS.md`, before starting work. They are the
most recent records and take priority unless they are wrong; then raise it with the owner.

Shared behaviour that both `rumble` and `librumble-bot` need belongs here, at the lowest common layer; the upper
layers align afterwards, when the owner says so.

## Build disk space in cloud sessions

Cloud sessions have a small, fixed disk allowance. This repository's `target/` is 2-3 GB; a `rumble` build next to
it is 10-20 GB. Do not delete build caches routinely (it makes rebuilds slow): clean only when free space drops below
about 15 GB, and clean up temporary worktrees and their `target/` when the work ends. See `rumble/CLAUDE.md` for the
full note.
