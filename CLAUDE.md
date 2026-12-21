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

Plans and decisions: `porting/plans/` (work-package plans and their reviews, e.g. `WP-L01-*`, `WP-L02-*`) and
`porting/decisions/` (ADRs, e.g. ADR-0012, ADR-0015; their numbers are kept as stable names). These were moved here from
the `near` repository on 2026-12-05. New work packages (`WP-L03` onward) are planned here from the start.

Shared behaviour that both `rumble` and `librumble-bot` need belongs here, at the lowest common layer; the upper
layers align afterwards, when the owner says so.

**`librumble-bot` stays aligned (owner, 2026-12-21).** A change here that the bot has an equivalent of is followed by the
bot's alignment in the same piece of work, without asking again. `near` pins the bot's version, so this is safe for it:
tell the main `near` session what changed. Content the library hands over must suit both a consumer that keeps it in
memory (`rumble`) and one that stores it on disk (`near`, through the bot).

## Build disk space in cloud sessions

Cloud sessions have a small, fixed disk allowance. This repository's `target/` is 2-3 GB; a `rumble` build next to
it is 10-20 GB. Do not delete build caches routinely (it makes rebuilds slow): clean only when free space drops below
about 15 GB, and clean up temporary worktrees and their `target/` when the work ends. See `rumble/CLAUDE.md` for the
full note.

## General Rust skills (BeautifulRust)

The `beautiful-rust` plugin ([BeautifulRust](https://github.com/morganlinton/BeautifulRust), MIT) adds general Rust
guidance, the same as in `near` (`near/CLAUDE.md`, "General Rust skills"). Its skills and tools are **project tools**
(owner, 2026-12-21): load the matching skill before the work in the "When" column, also for small changes, and pass this
on to sub-agents that write or review Rust.

| Skill | When | Use |
| --- | --- | --- |
| `beautiful-rust:rust-best-practices` | planning or writing Rust | Idiomatic types, APIs, errors, ownership, async and tests. |
| `beautiful-rust:rust-review` | reviewing Rust | A prioritized review where every finding cites its rule and gives a fix. |
| `beautiful-rust:rust-port` | carrying behaviour over from another implementation | Behaviour-preserving checks of a port; the plans and work logs of this repository replace the `PORTING.md` the skill writes. |

The plugin's MCP server, `beautiful-rust` in `.mcp.json`, has these read-only tools:

| Tool | When |
| --- | --- |
| `search_guidance` | Quoting or citing a Rust rule, in a plan or a review. |
| `explain_lint` | Deciding what to do about a rustc or clippy lint. |
| `get_crate_versions` | Before adding or upgrading a dependency: newest version, minimum Rust version, features. |
| `get_crate_dependencies` | Before adding a dependency: what it pulls in. Documented, but not yet offered by the server on 2026-12-21; use crates.io until it is. |

The server is hosted by the plugin's author and, unlike the plugin, is not pinned to a commit. Send it only search
phrases, lint names and public crate names, never code or details of this project. When it is not reachable, use the
skills and crates.io directly.

**Precedence.** This repository's rules win over the plugin's: this file, its plans and decisions (ADRs) and the rules
it adopts from other files, in that order. Where the plugin advises otherwise (for example `expect` with a reason, a
lint level, a new crate), follow this repository and name the conflict in the plan or the review. The plugin's clippy
configuration (`lints/` in its repository) is not part of the gate, and a crate it suggests is a dependency like any
other: the owner decides it.

**Installation.** `.claude/settings.json` declares the plugin's marketplace, pinned to one commit of its repository,
and enables the plugin. Claude Code applies it once the folder is trusted; install the plugin once per clone:

```bash
claude plugin install beautiful-rust@beautiful-rust --scope project
```

Claude Code asks once per clone to approve the server in `.mcp.json`. Cloud sessions on claude.ai take their plugins from
the account, not from this file, and reach the server only if their environment allows `mcp.beautifulrust.dev`. Moving the pin is a reviewed
change: read the plugin's diff between the two commits before committing the new `sha`.
