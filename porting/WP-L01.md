# WP-L01: librumble fixes for bot use

## Status
DONE on the work branch.

## Goal
Make `mumble-client` usable as the foundation of a long-running, multi-connection bot, without adding a bot
layer: a bounded and cancel-safe reader, a write path that never tears a frame, a connection that can be
split between tasks, a TLS client-certificate hook, server-limit tracking with recoverable send errors, and
the secret and version hygiene a service needs. The design and its rationale live in the plan
`docs/plans/WP-L01-librumble-bot-readiness.md` of the `near` repository (revision 3) and in its ADR 0012.

## What changed

| Task | Change | Commit |
| --- | --- | --- |
| L0 | `rustfmt.toml` (max width 120) and a formatted workspace | `style: format the workspace with rustfmt` |
| LS | Hand-written `Debug` for `Credentials`, `HandshakeOutcome`, `Message` and `CryptSetupUpdate`: passwords, tokens, voice key and nonces are redacted | `fix(mumble-client): redact secrets in Debug output` |
| L3 | `opus` 0.4 over `opusic-sys` (vendored libopus 1.6.1, replaces `audiopus_sys`); `OpusError::Opus` becomes `OpusError::Codec { function, kind: OpusErrorKind }` | `build(deps)!: move opus to 0.4 ...` |
| L4 | Dependency floors: tokio 1.54.1, rustls 0.23.46, tokio-rustls 0.26.6; lock moves AWS-LC to `aws-lc-sys` 0.47.0 | `build(deps): raise tokio and rustls floors ...` |
| L2 | `limits` module: `ServerTextLimits`, `LimitExceeded`, `OutgoingMessage` | `feat(limits): ...` |
| L8 | `tls::client_config_with_client_auth` and `tls::connect_with_config` | `feat(tls): ...` |
| L10 | `VoiceSession::forget_sender`, `forget_all_senders`, `decode_packet_raw` (`RawVoiceEvent`), `DecodeChannels` | `feat(voice): ...` |
| L1+L5 | `FrameLimit`, `ConnectionOptions`, buffered cancel-safe reading, frame cap 64 KiB to `0x7fffff` | `feat(connection): add a frame limit ...` |
| L6 | One reused write buffer, one write call per message, `flush_pending`, `pending_len` | `feat(connection): write each message ...` |
| L7 | `Connection::into_split`, `ConnectionReader`, `ConnectionWriter`, `shutdown` | `feat(connection): split a connection ...` |
| L2b | The connection tracks the server limits; every `send_*` returns `Result<(), SendError>`; `send_raw` takes `M: OutgoingMessage`; `server_limits()` | `feat(connection)!: reject over-limit sends ...` |
| L9 | `version_v1` sent and read: `to_legacy_version`, `negotiated_version`; `wire_format_for` uses it | `feat(handshake): send version_v1 ...` |
| L13 | Integration check (below) | `test(tls): send limit-free messages ...` |

### Breaking changes for consumers
- `SendError` replaces `connection::Error` as the error of every `send_*`. Only `SendError::Failed` is fatal;
  `SendError::Rejected` means the message was refused locally (over a server limit or above the frame
  maximum), nothing was written and the connection is intact. `SendError::is_fatal()` tells them apart.
- `send_raw` requires `M: OutgoingMessage`, implemented for every `mumble_proto::tcp` message.
- `OpusError::Opus` is replaced by `OpusError::Codec`.

### Behaviour changes for consumers
- The incoming frame cap rises from 64 KiB to the protocol maximum `0x7fffff`; lower it per connection with
  `ConnectionOptions::with_frame_limit` (floor 64 KiB).
- `next_event` is cancel-safe (a `select!` arm or timeout can drop it without losing bytes).
- A `Version` message now carries `version_v1` as well, and a server that reports only `version_v1` is
  classified by it (a pre-1.5 server becomes `WireFormat::Legacy`).
- Between `ServerSync` and the `ServerConfig` that follows it, the stricter client defaults (HTML allowed,
  5000 and 131072 UTF-16 units) apply to sends; a send in that window can be refused locally although the
  server would take it.

## Deviations from the plan
- L11 (pre-sync message log) was deferred by the owner and is not implemented.
- The handshake tracks limits in a plain `ServerTextLimits` value that the `Connection` then wraps in its
  shared tracker, instead of sharing the tracker inside the handshake: the public `perform_handshake` has
  no connection to hand limits to.
- Two TLS tests of L7 (`split_halves_work_concurrently_over_tls`,
  `shutdown_writes_the_pending_tail_then_close_notify`) sent text messages larger than the default limits;
  with L2b they send a `PluginDataTransmission`, which has no text limit, so they still exercise frames larger
  than one TLS record.

## Verification (L13)
Run once on the integrated branch with `CARGO_BUILD_JOBS=2`:
- `cargo fmt --check`.
- `cargo clippy -p mumble-client --all-targets -- -D warnings`, also with
  `--no-default-features --features legacy-udp` and with `--no-default-features`; and
  `cargo clippy --workspace --all-targets -- -D warnings`.
- `cargo test -p mumble-client` (192 tests) and with `--no-default-features --features legacy-udp`
  (181 tests).
- `cargo test -p mumble-client --lib --target x86_64-unknown-linux-musl` (192 tests; AWS-LC builds with the
  cc builder).
- `cargo tree -p mumble-client -i audiopus_sys` matches no package.
- `RUSTDOCFLAGS='-D warnings' cargo doc -p mumble-client --no-deps` without warnings.

A live check against a real server is manual and optional (`COMPAT_TESTING.md`); it was not part of this
work package.
