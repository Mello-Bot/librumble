# Migration notes of WP-L07

WP-L07 is one breaking release of `mumble-client`. This file is the single place the consumers' coordinators read:
the API table (before and after), then the notes per consumer. Line numbers are those of the consumers at the
commits named in each table; they move. The design and the reasons are in `porting/plans/WP-L07-review-fixes-wave-2.md`
and the work log `porting/WP-L07.md`.

## 1. Public API: before and after

Every line is breaking unless marked "additive".


| Before | After |
| --- | --- |
| `Credentials { username, password, tokens }` (pub fields) | `Credentials::new(username).with_password(p).with_token(t)`; `username()`, `has_password()`, `token_count()` |
| `HandshakeOutcome { .. }` literal | `#[non_exhaustive]`: `HandshakeOutcome::default()` then assign fields |
| `HandshakeOutcome::crypt_setup: Option<CryptSetup>` | `Option<SecretCryptSetup>` |
| `Message::CryptSetup(CryptSetup)` | `Message::CryptSetup(SecretCryptSetup)`; read `key()`, `client_nonce()`, `server_nonce()`; build with `SecretCryptSetup::from(prost)`; send with `as_proto()` |
| `VoiceSession::new(&CryptSetup, ..)` | `VoiceSession::new(&SecretCryptSetup, ..)`; from a prost value: `&SecretCryptSetup::from(setup)` |
| `VoiceSession::apply_crypt_setup_update(&CryptSetup)` | `(&SecretCryptSetup)` |
| `voice::classify_crypt_setup(&CryptSetup)` | `SecretCryptSetup::classify(&self)` |
| `HandshakeError::Rejected(mumble_proto::tcp::Reject)` | `Rejected(Reject { kind: RejectKind, reason })` (no retry policy in `RejectKind`); plus `LimitExceeded(HandshakeLimit)`, `MissingSession`; `#[non_exhaustive]` |
| `ConnectionOptions` | additive: `handshake_limits` field, `with_handshake_limits(HandshakeLimits { max_channels, max_users, max_state_bytes })` |
| error enums listed in §3.5 | `#[non_exhaustive]`: add a wildcard arm |
| `DecryptError::{TooShort, Rejected}` | `+ TooLong` (`#[non_exhaustive]`); additive `ResyncRule::observe_datagram` |
| `udp::legacy::UnexpectedEof` | `udp::legacy::VarintError::{UnexpectedEof, TooManyNegationMarkers}`; `LegacyVoiceError::Truncated` → `Varint` |
| `Encoder::new(u8, ..)`, `Decoder::new(u8, ..)`, `channels() -> u8`, `packet_channels -> u8` | `Channels::{Mono, Stereo}` |
| `voice::DecodeChannels` | `codec::Channels` |
| `sample_rate(&mut self) -> Result<u32>`, `preset(&mut self) -> Result<Preset>`, `uses_vbr(&mut self) -> Result<bool>`, `uses_phase_inversion(&mut self) -> Result<bool>` | `sample_rate(&self) -> u32`, `preset(&self) -> Preset`, `vbr(&self) -> Vbr`, `phase_inversion(&self) -> PhaseInversion` |
| `toggle_vbr(bool)`, `toggle_phase_inversion(bool)` | `set_vbr(Vbr)`, `set_phase_inversion(PhaseInversion)` |
| `OpusError::InvalidChannelCount(u8)` | removed |
| `TransportPolicy::on_udp_ping_sent(now)` | `on_udp_ping_sent()` |
| `handshake::perform_handshake` | removed: `Connection::from_stream` (buffered) or `Connection::establish` (bounded) |
| `ping::send_ping(writer, ts, stats)` | removed: `Connection::send_ping`, `ConnectionWriter::send_ping`, or `message::write_message(w, MessageType::Ping, &build_ping_message(..))` |
| `udp::UdpFallbackPolicy` | removed: `transport::TransportPolicy` |
| features `openssl`, `server` | removed |

Behaviour changes without a signature change: a `ServerSync` without session fails the handshake; a handshake past the
limits (distinct channels, distinct users, estimated bytes) fails; datagrams above `MAX_DATAGRAM_LEN` are
`Decrypt(TooLong)`; `set_preset` keeps the sample rate, the configured bitrate, VBR and phase inversion; a malformed
`CryptSetup` is no longer repaired leniently (a decode error, §3.3).

---

## 2. Consumer notes

Ordering (owner's split): **WP-L07 merges first; WP-B06 moves the bot's pin to WP-L07's merge commit; then near moves
its bot pin to WP-B06's merge, and rumble moves its librumble pin to WP-L07's merge.** In practice WP-B06's adaptation is
written against WP-L07's head commit before the merge (T12 needs it). The merge commit's tree equals the tested head's
only when the head already contains `main` (header, "Keeping the base current"); WP-B06 therefore pins the merge
commit in its last commit and reruns its gate there, and reruns its column-C checks if the tree differs from the one
it tested (WP-B06 §8.1). No consumer merges while its pin points to a branch-only commit.

### 2.1 librumble-bot

| Change | Sites at `9591402` | Migration |
| --- | --- | --- |
| `Credentials` | `bot/src/connect.rs:481-521` (`CredentialsGuard`, literal at `:493`), `bot/src/io/mod.rs:23`, `examples/conformance_setup.rs:68`, `tests/conformance.rs:141`, `tests/scenarios/mod.rs:285, 304`; bot-repository sites in the fake: `fake/selftest_users.rs:147, 328`, `fake/selftest.rs:29, 154, 192` | `Credentials::new(name).with_password(Zeroizing::new(secret.expose().to_owned()))`; `CredentialsGuard` removed in the pin-move commit (its fields become private here, so it cannot compile after the move; WP-B06 MN-6) |
| `FramingError` | `fake/src/conn.rs:107` (exhaustive match) | wildcard arm (the enum is `#[non_exhaustive]`) |
| `Message::CryptSetup` length | `bot/src/io/inbound.rs:110` (`len(m)`) | `len(m.as_proto())` |
| `HandshakeError` | `bot/src/connect.rs:421-428` (nested exhaustive match) | `Rejected(reject)` → bot `RejectKind::from(reject.kind)`; `LimitExceeded` → bot's typed protocol error (WP-B06 B4); `MissingSession` likewise; wildcard arm |
| `SendError` | `bot/src/io/writer.rs:117-120, 179-182` | wildcard arm (treat as `Failed`) |
| `CryptSetup` received | `bot/src/voice/mod.rs:39, 131, 181, 291-304`, `bot/src/voice/task.rs:377, 426-450`, `bot/src/actor/mod.rs:403, 521-523`, `bot/src/actor/live.rs:434, 585`, `bot/src/io/writer.rs:420` (test) | `SecretCryptSetup` everywhere a received one travels; the manual `zeroize()` calls go away (kept harmless if left); outgoing (`SendCryptSetup`, `build_resync_request`, `build_decrypt_iv_reply`, `bot/src/io/writer.rs:402-408`) stay prost |
| `DecryptError::TooLong` | `bot/src/voice/task.rs:555-574` | **must not** fall into `Err(_) => on_decrypted`: use `udp.resync.observe_datagram(&result, now)` |
| Codec | `bot/src/voice/mod.rs:295-303` (`Encoder::new(count u8)`, `toggle_vbr(false)`), tests `task.rs:974`, `tests/voice.rs:81`; `codec::packet_channels` compared with integers at `bot/src/voice/task.rs:799, 1621, 1635` and `tests/scenarios/voice.rs:14, 151, 241` (R7-10) | `Channels` from `AudioChannels`; `set_vbr(Vbr::Off)`; compare with `Channels::Mono`/`Stereo` |
| `on_udp_ping_sent(now)` | `bot/src/voice/task.rs:482` | `on_udp_ping_sent()` |
| `HandshakeOutcome` literals | `bot/src/command.rs:1280, 1447`, `actor/commands.rs:564, 839`, `actor/mod.rs:573`, `state/apply.rs:798, 1756, 1798`, `correlate.rs:412` (all tests) | `default()` then assign |
| Handshake limits | none today | the bot passes `HandshakeLimits` from `ResourceLimits::{max_users, max_channels, inbound_bytes}` unchanged (distinct ids, so no doubling; closes "the bot's cap applies after the outcome is in memory", review 6) |
| `ServerSync` without session | test `bot/src/connect.rs:1065` (`closing_before_the_server_config_is_a_handshake_error`) | send `session: Some(..)`, so the test still reaches the close before `ServerConfig` (R7-03) |
| Fakes | the fake encodes **`Message`** values: `fake/wire.rs:48-71` (`encode_message`, arm `Message::CryptSetup(m) => typed!(CryptSetup, m)`); it builds `Message::CryptSetup(proto::CryptSetup { .. })` at `fake/handshake.rs:415` and `fake/transcript.rs:422`; it reads client frames with `read_message`/`read_frame` | `typed!(CryptSetup, m.as_proto())`; `Message::CryptSetup(SecretCryptSetup::from(proto::CryptSetup { .. }))`; where the fake reads a client-sent `CryptSetup` it uses the accessors; the exact-read functions stay (D-11 (A)). (rev. 1 said "unchanged", which was false: R7-01) |

### 2.2 rumble

| Change | Sites at `c882f78` | Migration |
| --- | --- | --- |
| `Credentials` | `net/bridge.rs:1064-1065`, test `:1991-1992` | `Credentials::new(params.username).with_password(..)` when `params.password` is `Some`; `ConnectParams::password` can become `Option<Zeroizing<String>>` (rumble's own `CLAUDE.md` asks for zeroizing secrets) |
| `HandshakeError::Rejected` | `net/bridge.rs:1128-1146`, test `:1996` | match `reject.kind` (`RejectKind::InvalidUsername` …) instead of `RejectType::try_from(reject.r#type)`; fallback `reject.reason`; test builds `Reject::new(RejectKind::WrongServerPassword, ..)`; add a wildcard (non-exhaustive) |
| `crypt_setup` | `net/bridge.rs:1192` (`Zeroizing::new(outcome.crypt_setup.take())`), `:1520-1525`, fake `:2331` (`Message::CryptSetup(reply)` then field reads), `net/voice.rs:636, 1127-1130` | compiles as is for the `Zeroizing` wrapper (the type implements `Zeroize`), which can be dropped; field reads become `reply.client_nonce()`; `VoicePath::apply_crypt_setup_update(&SecretCryptSetup)` |
| `VoiceSession::new` in tests | `net/voice.rs:1215, 1375, 1441, 1464, 2191, 2581` | `&SecretCryptSetup::from(prost_setup)` |
| `Encoder::new(u8, ..)` | 17 sites; production `net/voice.rs:633` (`channels as u8`) | `Channels::Mono`/`Stereo` |
| `preset()` no longer returns `Result` | `net/voice.rs:1787, 1932` (`encoder.preset().unwrap()`, R7-10) | `encoder.preset()` |
| `on_udp_ping_sent(now)` | `net/voice.rs:1023`; `send_udp_ping(.., now)` at `net/voice.rs:971`, whose `now` only fed it | `on_udp_ping_sent()`; drop the `now` parameter of `send_udp_ping` and its callers |
| `HandshakeOutcome` literals | `net/voice.rs:1259, 1353, 1420, 2133` (tests) | `default()` then assign |
| `VoiceSessionError`/`DecryptError` | `net/voice.rs:1093-1116` | compiles (wildcards present); `TooLong` falls into `Decrypt(_)` → not decrypted, as wanted; `ResyncRule::observe_datagram` may replace the datagram match (not the tunnel one, `:1093-1096`) |
| Handshake limits, session check | test `net/bridge.rs:2664` sends `ServerSync::default()` (`drive_connection_reports_disconnect_with_a_reason_on_stream_error`) and unwraps `Connection::from_stream` | add `session: Some(1)` and expect session 1 instead of 0 in its assertion (R7-03; rev. 1 said "breaks none", which was false); the other fakes send a session (`net/bridge.rs:2215`); the default limits apply |
| Exact-read functions | ≈100 sites in fakes | unchanged (D-11 (A)) |
| `DecodeChannels` | comment only (`net/voice.rs:56`) | update the comment |
| Feature flags | default features | unchanged (`rustls`, `legacy-udp`) |

The pin move also brings WP-L07 behaviour: oversize datagrams refused (rumble already reads into 2048-byte buffers,
`net/bridge.rs` per WP-L06 §2.3), a server whose state before `ServerSync` passes 65 536 distinct channels or users or
about 16 MiB (estimated) refused.

### 2.3 near

near does not depend on librumble directly (`git grep mumble_client` in `near/crates` finds only a test name,
`near-clients/src/client/tests.rs:908`, on `main` and on WP-N31's branch head `4c8207b`). The bot's WP-B06 removes the librumble re-exports from its API (bot M4), so near's migration is
the bot's (WP-B06 §8.3, which also lists WP-N31's connectors). near reaches `SecretCryptSetup` only through the bot fake's
internals (`mumble_bot_fake::FakeServer`), which WP-B06 adapts; near's tests construct no `Message`. After WP-B06, near's `Cargo.lock` still contains `mumble-client` through the
bot; `cargo deny` there sees no new package (none is added here).

---
