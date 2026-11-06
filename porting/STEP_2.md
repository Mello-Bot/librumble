# STEP_2: TCP async framing and I/O

## Status
DONE

## Goal
Port §4.1's `NetHeader` wire framing (2-byte BE type ID + 4-byte BE payload length) as async
reader/writer functions, and hard-code §4.2's message-type-ID table, per the master roadmap's step 2
(`libmumble/porting/PORTING.md` §12). Pre-TLS, transport-agnostic — TLS wraps around this in a later
step.

## Master spec
See `librumble/porting/STEP_1.md`'s "Master spec" note — `libmumble/porting/PORTING.md` is the
read-only master document in a repository this project does not own and must not modify. Relevant
sections for this step: §4.1 (wire framing), §4.2 (message-type-ID table), §10 (proposed API
conventions — `bytes::Bytes` for received payloads).

## Prerequisites
STEP_1 (workspace + `mumble-proto` types).

## Scope

### Included
- `NetHeader`-equivalent framing: 6-byte header (2-byte BE type ID + 4-byte BE length), implemented as
  `read_frame`/`write_frame` generic over `tokio::io::{AsyncRead, AsyncWrite}` (not hard-wired to
  `TcpStream`, so it's testable over in-memory buffers; a real `TcpStream` — and, from STEP 4, a TLS
  stream — satisfies the same bounds).
- The 65535-byte incoming-payload cap (PORTING.md §4.1's confirmed-conservative legacy limit),
  enforced on read with an explanatory comment, not silently lifted to the wire field's full `u32`
  range.
- Hard-coded `MessageType` enum (0..=26, §4.2's table) + `TryFrom<u16>`/`From<MessageType> for u16`,
  independent of `prost`/`prost-build` descriptor ordering, per §4.2's `[DEV-1]`-flagged
  recommendation.
- `Frame { type_id: u16, payload: Bytes }` as the framing layer's output — deliberately keeps
  `type_id` as a raw `u16` rather than a `MessageType`, so an unrecognized wire ID doesn't fail framing
  itself (callers decide via `MessageType::try_from` whether to treat it as fatal).

### Excluded (deferred)
- TLS (STEP 4).
- Handshake / connection state machine driving these functions over a real socket (STEP 3).
- Parsing `Frame::payload` into actual `prost`-generated message types (STEP 3+, once the handshake
  needs specific messages).
- A unified crate-wide `Error` type (STEP 8, §10) — this step's `FramingError` is scoped to framing
  only; expect it to be folded into (or wrapped by) the eventual `mumble_client::Error` at STEP 8.

## Original-source references
- `libmumble/include/mumble/Pack.hpp:57-60` (`tcp::NetHeader`).
- `libmumble/src/Connection.cpp:97-128` (`Connection::process` read loop, the 65535 cap, the
  drain-while-pending loop).
- `libmumble/src/Pack.cpp:59,68` (wire-ID-from-descriptor-index derivation — the exact thing this step
  deliberately does *not* replicate).
- `libmumble/include/mumble/Message.hpp:167-195` (fork's `Message::Type` enum, cross-checked order
  against PORTING.md §4.2's table).

## C++ → Rust mapping
| C++ element | Rust counterpart | Crate/module |
|---|---|---|
| `tcp::NetHeader` (`Pack.hpp:57-60`) | `read_frame`/`write_frame` (6-byte header encode/decode) | `mumble-client::tcp` |
| `Connection::process`'s 65535-byte cap check (`Connection.cpp:109`) | `MAX_PAYLOAD_LEN` check in `read_frame`, returns `FramingError::PayloadTooLarge` | `mumble-client::tcp` |
| `Message::Type` enum (`Message.hpp:167-195`) + descriptor-index derivation (`Pack.cpp:59,68`) | hard-coded `MessageType` enum + `TryFrom<u16>` | `mumble-client::tcp` |
| `gsl::span`-based `BufView` payloads | `bytes::Bytes` (owned, cheaply cloneable) | `mumble-client::tcp::Frame` |
| `Code` (partial — only the framing-relevant slice) | `FramingError` (provisional, pre-STEP_8) | `mumble-client::tcp` |

## Tasks
- [x] Add `tokio` (io-util; +rt,macros in dev) and `bytes` to `mumble-client` — user sign-off obtained
      before editing `Cargo.toml`.
- [x] Implement `NetHeader` encode/decode as `read_frame`/`write_frame`.
- [x] Enforce the 65535-byte read cap with a comment explaining its wire-compatibility (not
      hard-protocol) origin.
- [x] Hard-code `MessageType` (0..=26) + `TryFrom<u16>`/`From<MessageType> for u16`.
- [x] Wire `pub mod tcp;` into `mumble-client`'s `src/lib.rs`.
- [x] Unit tests: header byte-layout, write→read round-trip, multi-frame drain from one buffer,
      oversized-payload rejection, truncated-header I/O error, `MessageType` round-trip + unknown-ID
      rejection.
- [x] `cargo build --workspace` and `cargo test --workspace` clean.
- [x] `cargo clippy --workspace --all-targets` clean (also fixed one pre-existing STEP_1 warning in
      `mumble-proto/build.rs`, `io::Error::new(ErrorKind::Other, e)` → `io::Error::other(e)` — trivial,
      unrelated to this step's scope but zero-risk to fix in passing).

## Deviations from the spec
- **[DEV-5] `MessageType` variant naming: `UdpTunnel`/`Acl`, not `UDPTunnel`/`ACL`.** Rust naming
  convention (`clippy::upper_case_acronyms`-style idiom) renames all-caps acronym segments to
  Pascal-case; the numeric discriminants (0..=26) are unchanged and still match §4.2's table exactly.
  Purely cosmetic, no wire impact.
- **[DEV-6] `read_frame`/`write_frame` are generic over `AsyncRead`/`AsyncWrite`, not hard-wired to
  `tokio::net::TcpStream`.** The roadmap's step-2 wording says "over `tokio::net::TcpStream`"; using
  the trait bounds instead (a) makes the functions testable without real sockets, and (b) is exactly
  what's needed for TLS (STEP 4) to wrap the same functions over a `TlsStream` later without
  duplicating them. A real `TcpStream` satisfies both bounds today, so nothing about STEP 3's usage
  changes. Recorded since it's a literal wording deviation, not because it changes behavior.
- **[DEV-7] `FramingError` is a new, step-scoped error type, not the fork's `Code` enum ported
  directly.** PORTING.md §10 assigns the unified `Error` type design to STEP 8. Introducing it now
  would mean guessing at variants steps 3–7 haven't motivated yet. `FramingError` covers exactly what
  this step needs (`Io`, `PayloadTooLarge`) and is expected to be absorbed into the STEP 8 `Error` enum
  (either as a variant wrapping it, or inlined) rather than surviving unchanged.

## Acceptance criteria
- [x] `read_frame`/`write_frame` round-trip a frame byte-for-byte (verified: `write_frame` output's
      first 6 bytes match hand-computed big-endian encoding; `read_frame` on that output reproduces the
      original `type_id`/payload).
- [x] Multiple frames queued in one buffer are drained correctly by repeated `read_frame` calls
      (mirrors `Connection::process`'s `while pending() >= sizeof(NetHeader)` loop, at the call-site
      level rather than inside a single function).
- [x] A header announcing a payload > 65535 bytes is rejected before attempting to read that much
      payload data.
- [x] `MessageType::try_from` round-trips all 27 known IDs and rejects an unknown one (27) instead of
      panicking.
- [x] `cargo build --workspace`, `cargo test --workspace`, `cargo clippy --workspace --all-targets` all
      clean.

## Notes / open questions
- `FramingError` currently has no `Display`/source chaining test — added `impl std::error::Error` +
  `Display` for good citizenship, but no unit test asserts the message text (text isn't part of any
  spec, low value to pin down now).
- STEP 3 (handshake state machine) will be the first real consumer driving `read_frame`/`write_frame`
  over an actual `tokio::net::TcpStream`; that's the point to confirm the generic trait-bound choice
  (DEV-6) doesn't need revisiting.
