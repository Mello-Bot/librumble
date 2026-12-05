> Moved from the `near` repository (`docs/decisions/0012-librumble-bot-readiness.md` at `b6a213c`) on 2026-12-05: plans and decisions live in the repository they are about. Paths inside the text are the original ones in `near`; ADR numbers are kept as stable names.

# ADR-0012: librumble bot-readiness changes (WP-L01)

**Status:** Accepted
**Date:** 2026-11-06
**Deciders:** Project owner
**Plan:** `docs/plans/WP-L01-librumble-bot-readiness.md` (rev. 3), review `WP-L01-librumble-bot-readiness.review.md`

## Context

ADR-0006 keeps librumble as the Mumble protocol library under `librumble-bot` and near. It decides a configurable
frame cap and the opus 0.4 move, and leaves the other fixes to the WP-L01 plan (question Q-C). The plan proposed them
one by one with alternatives; the adversary review found no blockers; the owner answered each item. This ADR records
the answers. Evidence (upstream Mumble sources at `08ac9b7`, scratch builds on gnu and musl) is in §2 of the plan.

## Decision

**Frame size and server limits**
- **Incoming frame limit** (D1): application-chosen through `ConnectionOptions`, default and ceiling the upstream
  protocol maximum `0x7fffff`, floor 64 KiB, values outside rejected. It is not derived from `ServerConfig`.
  Outgoing payloads above `0x7fffff` are refused without writing, as upstream does.
- **Server text limits are handled by the library** (D2, changed by the owner): every connection tracks
  `allow_html`, `message_length` and `image_message_length`, starting from the upstream client defaults
  (HTML on, 5000, 131072) and applying the full `ServerConfig` and every partial live update; the tracker is shared
  between split halves. Every `send_*` checks the message first and refuses an over-limit message with
  `SendError::Rejected(LimitExceeded)`: nothing written, connection fully usable, documented as non-fatal.
  `SendError::Failed` remains fatal. The checks report only rejections the server would certainly make
  (`Server::isTextAllowed` semantics, UTF-16 lengths).

**Codec and build**
- **opus 0.4** (`opusic-sys`, vendored libopus 1.6.1, always static); `OpusError` no longer exposes `opus::Error`
  (D3, option B).
- **ADR-0007 is amended** (D4): libopus comes from `opusic-sys`'s bundled CMake build (CMake ≥ 3.16); the
  `LIBOPUS_STATIC` and `CMAKE_POLICY_VERSION_MINIMUM` settings are obsolete; the Alpine builder still needs a C
  compiler and CMake. `opusic-sys` is considered at least as reliable as the unmaintained `audiopus_sys`.
- **Dependency floors** in librumble (D6): tokio ≥ 1.54.1, rustls ≥ 0.23.46, rustls-webpki ≥ 0.103.16, which brings
  aws-lc-rs 1.19 / aws-lc-sys 0.47 (verified on musl).
- **rustfmt baseline** (D5): one formatting-only commit, `max_width = 120`, `use_small_heuristics = "Max"`.

**Connection I/O**
- **Cancel-safe buffered reader** (D7): `next_event` loses no bytes when its future is dropped.
- **Read/write split** (D8): `Connection::into_split` over `tokio::io::split`; the stream closes when both halves are
  dropped; `shutdown()` writes any pending bytes, then sends `close_notify`.
- **Buffered writer** (D9): one write per message from a reused buffer; a dropped send leaves its tail to be written
  by the next send; `pending_len()` exposes the backlog.
- **TLS client-certificate hook** (D10): `client_config_with_client_auth` and `connect_with_config` let a bot present
  its registered identity certificate (PKCS#1, PKCS#8 or SEC1 key) with one shared config per identity; the
  accept-any server verifier stays private and the provider stays `aws-lc-rs`.

**Protocol and voice**
- **`version_v1`** (D11): sent (clamped, as upstream) and read as a fallback. Supported servers stay ≥ 1.5.
- **Voice receive** (D12): `forget_sender` (yes), raw undecoded receive `decode_packet_raw` (yes), stereo decoding
  (yes, low priority).
- **Pre-sync message log** (D13): deferred. librumble loses only `CodecVersion`, one `PermissionQuery` and a codec
  warning `TextMessage` before `ServerSync`.

**Mandatory hygiene and process**
- Types holding a password, token or key get a hand-written, redacting `Debug`.
- An integration check runs after the parallel lanes merge.
- rumble's pin moves in the same WP. rumble is changed so that it shows a send rejection (as a "text too long"
  denial) instead of disconnecting, and is verified at build level, with `libasound2-dev` installed in the work
  container if apt allows, a stub `alsa.pc` otherwise (D14).

## Consequences

**Positive**
- Large image messages and avatar blobs no longer kill a connection (the 64 KiB cap is gone).
- Callers cannot forget the server limits: over-limit sends fail locally, recoverably, before reaching the server.
- `select!`-based drivers (rumble's, a bot's) can no longer desynchronise the stream; bots can read and write from
  separate tasks.
- No advisory-affected `audiopus_sys`; no CMake 4 workaround; secrets no longer reach logs through `Debug`.

**Negative**
- Breaking API changes beyond ADR-0006's opus exception, allowed by the owner: `send_*` return `SendError`,
  `send_raw` requires `OutgoingMessage`, `OpusError` variants change. rumble needs a code change, not only a pin move.
- Between `ServerSync` and the `ServerConfig` right after it, the stricter client defaults apply, so a send in that
  window can be refused locally although the server would accept it.
- AWS-LC (native C) moves four minor versions; a further moving part in the musl build.
- Shared state appears inside librumble (an `Arc<Mutex<_>>` limit tracker shared by split halves).

## Alternatives considered

The option tables of each item are in the plan, §9 (D1-D14). Rejected for D2: caller-side checks only (rev. 2
recommendation), tracking without enforcement, enforcement through an error indistinguishable from I/O failures.

## Open

- Pre-sync message log (D13): revisit if a consumer needs `CodecVersion` or the pre-sync `PermissionQuery`.
- Exact pinning of `opusic-sys` and the `cargo-deny` licence allow-list live in near's manifests (WP-N01).
