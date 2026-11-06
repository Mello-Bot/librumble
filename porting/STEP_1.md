# STEP_1: Project scaffolding & `prost` generation

## Status
DONE

## Goal
Stand up the Cargo workspace and crate layout, with `proto/*.proto` sourced from current upstream
(not the fork's frozen copy) and `mumble-proto` generating types from them via a build script. No
protocol logic yet — this step only needed to produce a workspace that compiles with `mumble-proto`
types visible.

## Master spec
The living master document for this whole port is
the upstream Mumble repository's `porting/PORTING.md` (§3.1 for the scaffolding this
step realizes, §12 for the full roadmap). That repository is **not owned by this project and must not
be modified** — it stays a read-only reference. Execution logs (this file and future `STEP_<n>.md`)
therefore live here in `librumble/porting/` instead of alongside the master doc.

## Deviations from the spec (vs. PORTING.md §3.1)
- **[DEV-1] Workspace root = repo root.** `librumble` itself (already an existing empty repo the user
  had initialized) is the workspace root — not a `rust/` subdirectory. Matches PORTING.md's default
  assumption, just recorded explicitly per its own §0 "how to record changes" rule.
- **[DEV-2] Execution log location.** `STEP_<n>.md` files live in `librumble/porting/`, not
  `libmumble/porting/`, because `libmumble` is a separate, not-owned repository that must stay
  untouched. `PORTING.md` (the master doc) is only ever read from there, never written.
- **[DEV-3] protoc resolution: `protox`, not `protoc-bin-vendored`/system `protoc`.** Decided with the
  user: no `protoc` binary is installed on this machine, and a pure-Rust `FileDescriptorSet` generator
  keeps the build hermetic (matches STEP_1's original "pick whichever keeps the build hermetic" open
  question). `build.rs` calls `protox::compile(...)` then `prost_build::Config::skip_protoc_run()` +
  `.compile_fds(...)`.
- **[DEV-4] Generated file names are lowercase/snake_case, not the proto package name verbatim.**
  `prost-build` writes `OUT_DIR/mumble_proto.rs` and `OUT_DIR/mumble_udp.rs` for `package MumbleProto;`
  / `package MumbleUDP;` respectively (not `MumbleProto.rs`/`MumbleUDP.rs` as first assumed) — the
  `include!` paths in `crates/mumble-proto/src/lib.rs` reflect the actual generated names.
- Proto files were copied verbatim (only renamed `Mumble.proto` → `MumbleTCP.proto`); the internal
  `package MumbleProto;` statement was **not** renamed to `MumbleTCP` — PORTING.md's own §4.4 confirms
  upstream uses `package MumbleProto`, and no task in this step called for changing it. Flagged here in
  case a later step wants that renamed for consistency with the file name.

## Tasks
- [x] Decide and record workspace root location → repo root (`librumble/`, DEV-1).
- [x] Copy `mumble/src/Mumble.proto` → `proto/MumbleTCP.proto`, `mumble/src/MumbleUDP.proto` →
      `proto/MumbleUDP.proto` (source commit `dedc8fbf5b433b7a1ffec5f9b4f57dbfd0a7e215`, matching
      PORTING.md's recorded upstream commit — confirmed no drift).
- [x] Create `crates/mumble-proto` with `build.rs` (`protox` + `prost-build`) generating from
      `proto/*.proto`.
- [x] Create stub `crates/mumble-crypto`, `crates/mumble-client`, `crates/mumble-server`.
- [x] Wire workspace `Cargo.toml` members + features per PORTING.md §3.1 (`server` default off on
      `mumble-client`, `rustls`/`openssl` markers, `legacy-udp` default on — all inert at this step).
- [x] Choose and record MSRV + edition → Rust 1.85, edition 2021 (`[workspace.package]`).
- [x] Verify `cargo build --workspace` succeeds with default features.
- [x] Verify `cargo tree` (default features) does not include `mumble-server`.

## Dependencies added (user sign-off obtained before adding, per PORTING.md §3.1's standing rule)
- `prost = "0.14.4"` (mumble-proto, runtime)
- `prost-build = "0.14.4"` (mumble-proto, build-dependency)
- `protox = "0.9.1"` (mumble-proto, build-dependency — protoc-free FileDescriptorSet generation, DEV-3)

No other crate in the workspace has external dependencies yet (deferred to later steps: tokio,
tokio-rustls/tokio-native-tls, audiopus, rand, sha1, base64, etc., per PORTING.md §3/§9).

## Acceptance criteria
- [x] `cargo build --workspace` succeeds.
- [x] `mumble-proto`'s generated types are importable from `mumble-client` — verified with an actual
      passing test (`mumble_client::tests::mumble_proto_types_are_importable`, references
      `mumble_proto::tcp::Version::default()`), not just a bare `use`.
- [x] `cargo tree -p mumble-client` (default features) shows no `mumble-server` dependency.
- [x] `cargo tree -p mumble-client --features server` does show it.

## Notes / open questions carried forward
- Package-name mismatch between file name (`MumbleTCP.proto`) and in-file `package MumbleProto;`
  (see deviation above) — revisit if it causes confusion once TCP framing/wire-ID work (STEP 2) starts
  referencing `mumble_proto::tcp::*` types.
