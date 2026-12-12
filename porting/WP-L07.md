# WP-L07: review fixes, wave 2 (one breaking release)

## Status
T0-T13 are done on the work branch `claude/vibrant-planck-m2scxi-wp-l07` (pushed), with `main` merged in (the merge
brought only `.claude/agents/implementer.md`). Not done: the reviewer's Murmur conformance run (column C of the plan)
and the librumble-bot side of the consumer check (the bot's own migration is WP-B06's, see "Consumer checks"). No tag
was created: version tags are the owner's. The register rows are in `porting/FOLLOW-UPS.md`; the migration notes for the
consumers are `porting/MIGRATION-L07.md`.

## Goal
Fix the wave-2 findings of the Rust review of 2026-12-11 that need a breaking release, all in one. Plan:
`porting/plans/WP-L07-review-fixes-wave-2.md` (rev. 2) and its review; decisions: `porting/decisions/ADR-0063-review-fixes-wave-2.md`
(all as recommended, owner decisions of 2026-12-12: D-16 (A), the handshake limits 65,536 channels, 65,536 users and
16 MiB estimated, `ServerSync` without a session is an error while `Some(0)` stays valid, datagrams above 1028 bytes
dropped before decryption).

## What changed

| Task | Change | Commit |
| --- | --- | --- |
| T0 | Plan rev. 2 "Accepted" with the owner decisions; ADR-0063 (0062 is taken by near) | `docs(porting): accept the WP-L07 plan and record ADR-0063` |
| T1 | The public error enums are `#[non_exhaustive]`; protocol catalogs stay exhaustive on purpose; per enum one `compile_fail,E0004` doc test and a twin with a wildcard | `refactor!: mark the public error enums as non-exhaustive`; `docs: wrap the exhaustiveness notes of the public enums` |
| T2 | `Credentials` builder over `Zeroizing` buffers, redacted `Debug`, no public fields | `feat(handshake)!: keep the credentials in wiping buffers behind a builder` |
| T3 | `message::SecretCryptSetup` (self-wiping, `Clone`, redacted `Debug`, `classify()`, `as_proto()`), used by `Message`, `HandshakeOutcome`, `VoiceSession`; lenient repair disabled for `CryptSetup`; a second `CryptSetup` replaces the first | `feat(voice)!: carry received CryptSetup messages in a self-wiping type` |
| T4 | The read path wipes its copies of a `CryptSetup` frame (`FrameReader`, `grow_wiping`, `WipingSlice`); scanning-allocator test `tests/no_key_in_freed_memory.rs` | `fix(tcp): wipe the read-path copies of CryptSetup frames` |
| T5 | `HandshakeLimits`, `HandshakeLimit`, `ConnectionOptions::with_handshake_limits`, `HandshakeError::LimitExceeded` | `feat(handshake)!: bound the state collected before ServerSync` |
| T6 | `HandshakeOutcome` is `#[non_exhaustive]` | `refactor(handshake)!: make HandshakeOutcome non-exhaustive` |
| T7 | `VarintError::{UnexpectedEof, TooManyNegationMarkers}` | `feat(legacy-udp)!: report over-nested negation markers distinctly` |
| T8 | `DecryptError::TooLong`, `MAX_DATAGRAM_LEN` (1028), `ResyncRule::observe_datagram` | `feat(voice-crypto)!: refuse oversize datagrams before decryption`; `feat(voice): classify decode results for the resync rule` |
| T9 | `set_preset` keeps the configured rate, bitrate, VBR and phase inversion; `Channels`, `Vbr`, `PhaseInversion`, `&self` getters, `set_vbr`, `set_phase_inversion`; `DecodeChannels` replaced by `Channels` | `fix(codec): keep the configured rate, bitrate and switches across a preset change`; `feat(codec)!: type the channel layout and the encoder switches` |
| T10 | Typed `Reject`/`RejectKind` (no retry policy), `HandshakeError::MissingSession`, `on_udp_ping_sent()` | `feat(handshake)!: type the server's Reject and refuse a ServerSync without session`; `refactor(transport)!: drop the unused instant of on_udp_ping_sent` |
| T11 | The `openssl` and `server` features, `UdpFallbackPolicy`, `perform_handshake` (with `ExactSource`) and `ping::send_ping` are removed; the `perform_handshake` tests run over `Connection::from_stream`; `porting/MIGRATION-L07.md` | `refactor!: remove the reserved features and the parallel free functions`; `docs(porting): add the migration notes of WP-L07` |
| T12 | `main` merged; consumer checks | merge commit; this log |
| T13 | This log, README "Status", the register | this commit |

## Deviations from the plan
- **ADR number** 0063 (0062 is near's WP-N31).
- **prost's intermediate copy.** The scanning-allocator test found the key in freed memory although `FrameReader` wiped
  its own copies: prost's `bytes::merge` copies each `bytes` field through an intermediate `Bytes` that is freed unwiped.
  `WipingSlice` (a `Buf` whose `copy_to_bytes` returns `Bytes::from_owner(Zeroizing<Vec<u8>>)`) closes it. The plan did
  not list it as a residual; it is wiped, and a repeated `bytes` field in one payload stays a residual (F-L07-2).
- **T4 carries the rustdoc of the exact-read functions** that the plan assigned to T11 (the residual list).
- **`plain_grows_by_replacement`** was rewritten: an oversize datagram is now refused as `TooLong`, so the test reaches
  the plain buffer growth by another path (`PLAIN_CAPACITY` 2048 is never exceeded through UDP).
- **In-crate struct-literal test of `HandshakeOutcome`** is kept as a struct literal: clippy's
  `field_reassign_with_default` rejects the `default()` then assign form inside the crate that defines it.
- **`tests/transport_timeline.rs` and the `transport` simulator** dropped the `Instant` bookkeeping that only fed
  `_now` (`tick_at`, loop counters renamed `_`).
- **`cargo deny check`** is installed but the repository has no `deny.toml`: advisories, bans and sources pass, licenses
  fail for every package (no allow list). Unrelated to this change; the lockfile change is one removed edge
  (`mumble-client` to `mumble-server`).

## Tests and checks
Gate of every task: `cargo fmt --check`; clippy `-D warnings --all-targets` with default features, `--all-features`,
`--no-default-features --features legacy-udp` and `--no-default-features`; the whole `mumble-client` suite in three
feature sets; `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps`. Last run (head before the docs commit):

| Feature set | lib | `alloc_free_voice` | `no_key_in_freed_memory` | `transport_timeline` | doc tests |
| --- | --- | --- | --- | --- | --- |
| default | 412 | 13 | 1 | 8 | 33 |
| `--no-default-features --features legacy-udp` | 353 | 13 | 1 | 8 | 31 |
| `--no-default-features` | 326 | 11 | 1 | 8 | 29 |

(one ignored lib test in each set, as before). The Murmur conformance was not run (reviewer).

**Mutants** (each on a scratch copy with its own target directory; every one was caught):
- T1: `#[non_exhaustive]` removed from `DecryptError` fails its two doc tests.
- T2: a `Debug` printing the password fails `credentials_debug_redacts_password_and_tokens`; a plain `Option<String>`
  password and a removed `Debug` do not compile.
- T3: the lenient repair row restored fails `a_malformed_crypt_setup_is_not_repaired`; a `classify` branch requiring an
  absent `client_nonce` fails `secret_crypt_setup_classify_matches_upstream_shapes`; an empty `Zeroize` impl fails
  `secret_crypt_setup_wipes_by_its_field_type`; `get_or_insert` in the handshake fails
  `a_second_crypt_setup_before_server_sync_replaces_the_first`; a bare prost field does not compile.
- T4 (fail-before: the parent commit plus the new test finds the markers in freed memory 2 to 4 times each): no zeroing
  before `advance`; `reserve` instead of `grow_wiping`; `rest` not zeroed after a large-frame split; `copy_from_slice`
  for type 15; `Bytes::copy_from_slice` in `WipingSlice`.
- T5: default limit 0; counting messages instead of distinct ids; byte check removed; tokens left out of the estimate;
  id-less states ignored; one field left out of the size estimate.
- T7: reporting the marker error as `UnexpectedEof` fails three tests.
- T8: size check removed; `>=` instead of `>`; check removed in the allocation-counted path
  (`crypto_into_allocates_nothing`); `TooLong` counted as decrypted and as a failure in `observe_datagram`.
- T9: constant 48 kHz in `set_preset`; VBR not reapplied; the effective bitrate reapplied; a `sample_rate` getter that
  returns a constant. For `Bitrate::Max` libopus reports `Bits(1500000)`, so that assertion was dropped.
- T10: `unwrap_or_default` instead of `ok_or(MissingSession)` fails `server_sync_without_session_is_missing_session`.

## Consumer checks (T12)
The consumers do not compile against this release without their own changes (plan section 6.2).

- **rumble** (`origin/main` at `c882f78`, the plan's baseline): a scratch migration following section 8.2 passes
  `cargo check -p rumble --all-targets` and `cargo test -p rumble net::` (129 passed, 0 failed) against this branch. The
  gpui and cpal development packages are not installed, so the build used a stub `alsa.pc` and an empty stub of the two
  xkbcommon libraries (scratch, outside both repositories); nothing was committed in rumble. The diff is
  `porting/WP-L07-rumble-migration.diff` (rumble's coordinator is free to use it). It shows two points the plan did not
  state: `net/voice.rs` `send_udp_ping(.., now)` keeps a parameter that only fed `on_udp_ping_sent(now)` (renamed `_now`
  in the scratch; rumble can drop it and its callers), and the test
  `drive_connection_reports_disconnect_with_a_reason_on_stream_error` asserts the session of the default `ServerSync`
  (`0`): with `session: Some(1)` the assertion becomes `1`.
- **librumble-bot** at the WP-B06 head (`a91c40d`, which is lane 1 only): not migrated yet, so its suites cannot run. A
  scratch migration of the library code (`mumble-bot` and `mumble-bot-fake`, not their tests) compiles and is
  `porting/WP-L07-bot-migration-partial.diff`. Every compile error found maps to a row of section 8.1; two sites are not
  in that table: `mumble-bot-fake/src/conn.rs:101` matches `FramingError` exhaustively (add a wildcard) and
  `mumble-bot/src/io/inbound.rs:110` calls `len(m)` on a `Message::CryptSetup` (use `m.as_proto()`). The remaining
  errors, about 35 sites, are in test code and in the fake's self-tests: `Credentials` literals, `reject.r#type`,
  `HandshakeOutcome` literals, `Encoder::new(u8, ..)` and integer comparisons with `packet_channels`, as the table lists.
  The bot's whole suites and the Murmur conformance belong to WP-B06's last commit pinned to the merge commit.
- **near**: no direct use (section 8.3); not checked beyond that.

## Open items
`porting/FOLLOW-UPS.md` is updated in the same commit as this log. Closed: F-R1-3, -4, -4b, -4c, -6, -7, -15, -16, -17,
-1b, -1c; F-R1-A4 amended (`PermissionDenied` stays open). New: F-L07-1 (decoded `Authenticate` keeps plain strings),
F-L07-2 (the copies of key material that stay unwiped), F-L07-3 (one frame being decoded is outside the handshake byte
estimate).
