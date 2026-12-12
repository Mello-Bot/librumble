# WP-L07 — librumble: review fixes, wave 2 (one breaking release)

**Status:** Accepted (2026-12-12), rev. 2. The owner answered §12 on 2026-12-12: every decision as recommended in rev. 2,
plus the points of §14; ADR-0063 (`porting/decisions/ADR-0063-review-fixes-wave-2.md`) records them. The adversarial
review of rev. 1 is `porting/plans/WP-L07-review-fixes-wave-2.review.md` (R7-01..R7-17; answers in §13).
**Target repository:** `librumble`, worktree `/home/user/librumble-wp-l07`, branch
`claude/vibrant-planck-m2scxi-wp-l07`. **Base:** `origin/main` at `073fd70` (PR #13, the `# Security` notes and tests
of `tls.rs`, merged into this branch with a merge commit, `2f21c0f`); rev. 1 was written on `8784018`, and the
`src/…` citations below were spot-checked on the merged tree (`tcp.rs`, `message.rs`, `codec.rs`, `handshake.rs`,
`connection.rs`, `tls.rs`); `073fd70` moved only lines of `tls.rs`. Crates:
`mumble-client` (almost everything), `mumble-proto` (build attribute only, D-9), `mumble-server` (feature edge, D-12).
`mumble-crypto` is not touched.
**Consumers that move their pins together** (owner, 2026-12-11: "wave 2 is one release with every breaking change, with
the consumers' pins moved together"): `librumble-bot` (WP-B06, planned in that repository:
`docs/plans/WP-B06-review-fixes-wave-2.md`), then `near` (`crates/near-mumble`, through the bot only) and `rumble`
(`planning/WP-R03-librumble-review-alignment.md`, Part 2, a stub that this plan fills with facts). Their coordinators
("Near - Principale", "Rumble - Principale") adapt them.
**Origin:** the Rust review of 2026-12-11 (`porting/reviews/2026-12-11-rust-review.md`, "the review"), findings
numbered 1-17 there; this plan's ids L3, L6, L7, L15, L16, L17 are those numbers. The register `porting/FOLLOW-UPS.md`
rows marked wave 2: F-R1-3, F-R1-4, F-R1-6, F-R1-7, F-R1-15, F-R1-16, F-R1-17, F-R1-1b, F-R1-1c, and the rows that
belong with them: F-R1-4b (read-path copies of `CryptSetup`), F-R1-4c (a second handshake `CryptSetup` overwrites the
first unwiped), and the `Reject` half of F-R1-A4 (typed `Reject`), because L15 and L17 rewrite the same variant.
**What wave 1 did and left:** WP-L06 (`porting/WP-L06.md`, plan `WP-L06-review-fixes-wave-1.md` rev. 3, ADR-0058) kept
every public signature. It made `CryptSetupUpdate` zeroize on drop, gave the prost `CryptSetup` a `Zeroize` impl (no
`Drop`, which would break struct-update syntax, E0509) and documented that consumers wipe the copies they own; it left
`Drop` on the prost type, `HandshakeOutcome`, `Message` and `Event` to this wave (ADR-0058 D-9, R-1, R-3).
**Out of scope:** A1, the shared server-state model (separate plan and ADR after both waves, owner 2026-12-11); its
interactions are in §10. Findings 8 (lints) and 13 (comments) are owner rows not tied to a wave (§12, D-15).
**Keeping the base current (R7-06).** `main` can move while this WP is in flight. The branch takes `main` by merge
(never rebase: the branch is pushed and reviewed). A merge of `main` changes the tree, so "the merge commit has the
same tree as the tested head" does not hold in general and is not used as an argument anywhere in this plan. Instead:
(1) before T12 the implementer merges the current `origin/main` into the branch; (2) if `main` moves again before the
pull request is merged, the branch merges it once more, the gate (§6.1) reruns, and if the merged-in commits touch a
file of column C (§7) the consumer check of §6.2 and the reviewer's Murmur conformance rerun too; (3) the pull request is
merged only when its head already contains `main` (GitHub "up to date with the base"), so the merge commit's tree is
the tree that was tested.

## Citation conventions

| Prefix | Revision |
| --- | --- |
| `src/…` | librumble `2f21c0f` (this branch after merging `073fd70`), `crates/mumble-client/src/` |
| `proto/…`, `server/…` | librumble `2f21c0f`, `crates/mumble-proto/`, `crates/mumble-server/` |
| `bot/…` | `librumble-bot` `9591402` (WP-B05 merged, pin `27e057e`); `bot/src/` = `crates/mumble-bot/src/`, `fake/` = `crates/mumble-bot-fake/src/` |
| `rumble/…` | `rumble` `origin/main` `c882f78` (pin `27e057e`); `net/` = `crates/rumble/src/net/` |
| `near/…` | `near` `origin/main` `1e50bf7`, `crates/near-mumble/src/` (pin of the bot `4175b21`); WP-N31 on near's branch `claude/tender-turing-yan0p4` (head `4c8207b`, bot pin `9591402`) |
| `upstream:` | `mumble-voip/mumble` at `ca092bfa` (the revision WP-L03, WP-L05 and WP-L06 used) |
| `review N` | finding N of `porting/reviews/2026-12-11-rust-review.md` |

---

## 1. Goal, scope, non-goals

### Goal

Make every breaking change the review and the register deferred, once, coherently, so that the consumers move their
pins a single time: secrets in types that wipe themselves, a bounded handshake, error enums that can grow, a public API
without rough edges and without parallel or dead surface, and own types where a generated type carried secrets or
needed interpretation.

### In scope

| Id | Source | Change | Kind |
| --- | --- | --- | --- |
| L3 | review 3, F-R1-3 | `handshake::Credentials`: private fields, secrets in `Zeroizing<String>`, builder, redacted `Debug`, wiped on drop | breaking |
| L4 | review 4, F-R1-4, -4b, -4c | A library-owned `SecretCryptSetup` (wiped on drop, redacted, no `Display`) replaces the prost `CryptSetup` in `Message`, `HandshakeOutcome`, `VoiceSession::{new, apply_crypt_setup_update}`; the frame reader wipes `CryptSetup` frames | breaking |
| L6 | review 6, F-R1-6 | `HandshakeLimits` in `ConnectionOptions`; `HandshakeError::LimitExceeded` | breaking (new variant) |
| L7 | review 7, F-R1-7 | `#[non_exhaustive]` on every public error enum, and a written rule for the data enums | breaking |
| L1b | F-R1-1b | `VarintError { UnexpectedEof, TooManyNegationMarkers }` replaces `UnexpectedEof` in `udp::legacy` | breaking |
| L1c | F-R1-1c, ADR-0058 D-8 | `DecryptError::TooLong`: a datagram above the limit (D-6) is refused before decryption; `ResyncRule::observe_datagram` classifies a datagram's decode result | breaking + additive |
| L15 | review 15, F-R1-15 | `codec::Channels`; cached `&self` getters; `set_vbr(Vbr)`, `set_phase_inversion(PhaseInversion)`; no `_now` in `on_udp_ping_sent`; `ServerSync` without `session` is an error; typed `Reject` with a plain `Display` | breaking |
| L16 | review 16, F-R1-16 | Remove the `openssl` and `server` features, `UdpFallbackPolicy`, `handshake::perform_handshake`, `ping::send_ping`; keep and document the exact-read frame functions (D-11) | breaking |
| L17 | review 17, F-R1-17 | Own types where a generated type carries secrets or needs interpretation (`SecretCryptSetup`, `Reject`); the rest of the catalog stays prost, by a written rule (D-2) | breaking |
| L15f | found while planning | `Encoder::set_preset` rebuilds the encoder and restores only the bitrate: a VBR or phase-inversion setting is silently reset (`src/codec.rs:237-247`) | fix |
| HO | with L6/L17 | `HandshakeOutcome` becomes `#[non_exhaustive]` (D-8) | breaking |

### Non-goals

- A1 (shared state model), A2 (blobs), A3 (adaptive frame limit inside the reader), A5 (voice driver), W3, W4, W5,
  F-R1-10b/-10c/-10g, F-R1-5b, F-R1-UDP: all additive or separate; listed with the reason in §10.2 so the owner can
  pull one in (D-14).
- `PermissionDenied` typed kinds (the other half of F-R1-A4): additive later (a method on the prost message or an own
  type in `Message`); it changes `Message` again only if the owner wants an own type there (D-14).
- Lints table and missing docs (F-R1-8), timeless comments (F-R1-13): owner rows; §12 D-15.
- No change to OCB2, TLS, certificate pins, transport policy or keep-alive semantics.

---

## 2. Evidence

### 2.1 librumble at `2f21c0f` (rev. 1 at `8784018`; the facts below are unchanged by `073fd70` except where a `tls.rs` line is cited)

| Topic | Fact | Source |
| --- | --- | --- |
| `Credentials` | `#[derive(Clone, Default)]`, `pub username: String`, `pub password: Option<String>`, `pub tokens: Vec<String>`; hand-written redacting `Debug`; no wiping | `src/handshake.rs:97-115` |
| Copy of the secrets | `build_authenticate_message` clones password and tokens into the prost `Authenticate`, held by the private `SecretAuthenticate` that wipes on drop; the frame is encoded into a `Zeroizing<Vec<u8>>` | `src/handshake.rs:131-166`, `:294-313` |
| `HandshakeOutcome` | `#[derive(Clone, Default)]`, all fields `pub`, `crypt_setup: Option<mumble_proto::tcp::CryptSetup>`; rustdoc tells the caller to `zeroize()` it | `src/handshake.rs:168-216` |
| Second `CryptSetup` before `ServerSync` | `outcome.crypt_setup = Some(crypt_setup)` drops the previous value without wiping (F-R1-4c) | `src/handshake.rs:329` |
| Unbounded collection | `channel_states.push`, `user_states.push` until `ServerSync`; bound only by time (`establish`) or none (`from_stream`, `perform_handshake`) | `src/handshake.rs:319-343` |
| `ServerSync` without session | `outcome.session = server_sync.session.unwrap_or_default()` | `src/handshake.rs:334` |
| `HandshakeError` | not `#[non_exhaustive]`; `Rejected(mumble_proto::tcp::Reject)`; `Display` prints the `Reject` with `{:?}` | `src/handshake.rs:218-233` |
| `perform_handshake` | public, unbuffered, fixed on `ClientType::Regular`; the only user of `ExactSource` | `src/handshake.rs:250-264`, `:345-366` |
| `Message::CryptSetup` | prost payload; `Message` and `Event` derive `Clone, PartialEq`; no `Drop` | `src/message.rs:27-67`, `src/connection.rs:93-104` |
| Frame reader | a payload up to 64 KiB is copied out with `Bytes::copy_from_slice`; the bytes stay in `buf` after `advance`; a larger one is split off | `src/tcp.rs:345-372` |
| `VoiceSession` key input | `new(&mumble_proto::tcp::CryptSetup, ..)`, `apply_crypt_setup_update(&mumble_proto::tcp::CryptSetup)`, `classify_crypt_setup(&CryptSetup)` | `src/voice.rs:806-866`, `:265-285` |
| Outgoing `CryptSetup` | `build_resync_request()` (empty) and `build_decrypt_iv_reply()` (this client's encrypt nonce) return the prost type; they are sent, never received | `src/voice.rs:290-292`, `:341-343` |
| Error enums not `#[non_exhaustive]` | `SendError` (`src/connection.rs:217`), `MessageError` (`src/message.rs:116`), `FramingError` (`src/tcp.rs:182`), `HandshakeError` (`src/handshake.rs:218`), `VoiceSessionError` (`src/voice.rs:349`), `EncryptError`, `DecryptError` (`src/voice_crypto.rs:39, 59`), `UdpDecodeError` (`src/udp.rs:50`), `OpusError`, `OpusErrorKind` (`src/codec.rs:85, 120`), `LegacyVoiceError` (`src/udp/legacy.rs:492`) | listed |
| Already `#[non_exhaustive]` | `ConnectError`, `ConnectStage`, `EstablishError`, `ClientType`, `ConnectionOptions`, `Timeouts`, `FallbackCause`, `LimitExceeded`, `PinAlgorithm`, `PinParseError` | `src/connect.rs:62, 161, 190`, `src/connection.rs:109, 124, 148`, `src/transport.rs:223`, `src/limits.rs:32`, `src/tls.rs:237, 392` |
| Varint error | `UnexpectedEof` covers both a short buffer and a ninth nested `0xF8` marker | `src/udp/legacy.rs:22-33`, `:118-140` |
| Datagram size | no limit before decryption (ADR-0058 D-8 (B)); `MAX_PACKET_LEN` = 1024 | `src/voice_crypto.rs:30-36`, ADR-0058 R-3 |
| `ResyncRule` contract | `Ok(_)` or any error other than `Decrypt` counts as decrypted, `Decrypt(Rejected)` as a failure, `Decrypt(TooShort)` as neither | `src/voice.rs:294-340`, consumers below |
| Codec | `Encoder::new(channels: u8, ..)`, `Decoder::new(channels: u8, ..)` fail at run time on other counts; getters `sample_rate`, `preset`, `bitrate`, `uses_vbr`, `in_dtx`, `uses_phase_inversion` take `&mut self`; `toggle_vbr(bool)`, `toggle_phase_inversion(bool)`; `voice::DecodeChannels` is a second channel enum | `src/codec.rs:166-347`, `src/voice.rs:425-448` |
| `set_preset` | rebuilds `opus::Encoder` and reapplies only the bitrate | `src/codec.rs:237-247` |
| `on_udp_ping_sent(&mut self, _now: Instant)` | parameter unused | `src/transport.rs:373-380` |
| Dead or parallel surface | feature `openssl = []`; feature `server` enables the empty `mumble-server` crate (`server/src/lib.rs` is empty); `#[deprecated] udp::UdpFallbackPolicy`; `ping::send_ping` (free function over `write_message`) | `crates/mumble-client/Cargo.toml` `[features]`, `src/udp.rs:150-186`, `src/ping.rs:220-227` |
| Exact-read functions | `tcp::read_frame`, `tcp::write_frame`, `message::read_message`, `message::write_message`: unbuffered, not cancel-safe, documented as such | `src/tcp.rs:236-292`, `src/message.rs:155, 269` |
| Package versions | `version = "0.1.0"` in each crate (not `0.0.0`); no git tag in the repository | `crates/*/Cargo.toml`; `git tag` empty |

### 2.2 Upstream (`mumble@ca092bfa`)

| Topic | Upstream behaviour | Source |
| --- | --- | --- |
| `ServerSync` | `ClientUser::get(msg.session())`; no user for that session → "Server sync protocol violation. No user profile received." and disconnect; otherwise `uiSession = msg.session()` | `upstream:src/mumble/Messages.cpp`, `MainWindow::msgServerSync`, about lines 124-131 (read with WebFetch on 2026-12-12; T6 re-reads the exact lines) |
| `Reject` | `msgReject` switches on `msg.type()` for the user's text | `upstream:src/mumble/Messages.cpp`, `MainWindow::msgReject`, about line 87 |
| Datagram size, client | a datagram above 1024 is discarded before decryption | `upstream:src/mumble/ServerHandler.cpp:236-247` (ADR-0058 plan §2.1) |
| Datagram size, server | Murmur sends up to 1028 (1024 plaintext + 4-byte OCB2 header) | `upstream:src/murmur/Server.cpp:1096-1133` |
| Varint nesting | a ninth `0xF8` marker sets the stream's single validity flag | `upstream:src/PacketDataStream.h:242-256` |
| Handshake state | Murmur sends one `ChannelState` per channel, then a **second** `ChannelState { channel_id, links }` for every channel that has links ("Transmit links"), then one `UserState` per user, before `ServerSync`. Defaults: `users` 1000, `channelcountlimit` 1000. A comment, texture or description of 128 bytes or more is sent as a hash | `upstream:src/murmur/Messages.cpp:416-462` (`Server::msgAuthenticate`; rev. 1 said "one per channel", corrected after R7-17); `upstream:src/murmur/Meta.cpp:101, 143`; the bot fake models the second pass (`fake/handshake.rs:462-470`) |

### 2.3 Consumers (what breaks; full table in §8)

- **librumble-bot** builds `Credentials` with a struct literal (`bot/src/connect.rs:493`; tests and examples: 10 more
  sites), wraps it in `CredentialsGuard` to wipe it (`bot/src/connect.rs:481-521`), matches `HandshakeError`
  exhaustively inside `EstablishError` (`bot/src/connect.rs:421-428`) and `SendError` exhaustively
  (`bot/src/io/writer.rs:117-120, 179-182`), hand-wipes every prost `CryptSetup` it owns (`bot/src/actor/mod.rs:521-523`,
  `bot/src/actor/live.rs:434`, `bot/src/voice/task.rs:426-450`), builds `Encoder::new(u8, ..)` and calls
  `toggle_vbr(false)` (`bot/src/voice/mod.rs:295-303`), calls `on_udp_ping_sent(now)` (`bot/src/voice/task.rs:482`),
  maps `DecryptError` with a wildcard that counts as decrypted (`bot/src/voice/task.rs:555-574`: a new `TooLong`
  would be counted as good, §3.6), and builds `HandshakeOutcome` with struct literals in 9 test sites.
- **rumble** builds `Credentials` with a struct literal (`rumble/net/bridge.rs:1064-1065`, test `:1991-1992`), reads
  `HandshakeError::Rejected(reject)` and its `r#type` (`:1128-1146`, test `:1996`), wraps
  `outcome.crypt_setup.take()` in `Zeroizing` (`:1192`), applies `Message::CryptSetup` (`:1520-1525`), reads a
  client-sent `CryptSetup` in a fake server (`:2331`), builds `Encoder::new(1|2|channels as u8, ..)` (17 sites,
  `net/voice.rs:633` in production), `VoiceSession::new(&prost, ..)` (`net/voice.rs:636`, tests `:1215, 1375, 1441,
  1464, 2191, 2581`), `on_udp_ping_sent(now)` (`net/voice.rs:1023`), `HandshakeOutcome` literals in 4 tests. Its many
  fake servers use `tcp::read_frame` and `message::write_message`/`read_message` (≈100 sites in `net/bridge.rs`).
- **near** uses no librumble type directly (`git grep mumble_client` in `near/crates` finds none); it sees librumble only
  through the bot's re-exports (`LimitExceeded`, `ServerTextLimits`, `FrameLimit`), which WP-B06 removes (bot M4).

---

## 3. Design

### 3.1 Files touched

| File | Items |
| --- | --- |
| `src/handshake.rs` | L3 `Credentials`; L6 limits, id sets, `retained_size`; L15 session check; L15/L17 `Reject`, `RejectKind`; `HandshakeError` variants; HO; removal of `perform_handshake` and `ExactSource` (its tests move to `Connection::from_stream`, T11) |
| `src/message.rs` | L4 `SecretCryptSetup`, `Message::CryptSetup`; decode into the `Zeroizing` wrapper; L7 |
| `src/lenient.rs` | no repair for `CryptSetup` (`fields_for` row removed, §3.3) |
| `src/tcp.rs` | L4b wiping of `CryptSetup` frames in `FrameReader` (`try_decode`, `grow_wiping`, the large branch's remainder); rustdoc of the exact-read functions (they do not wipe); L7 `FramingError` |
| `src/connection.rs` | L6 `ConnectionOptions::with_handshake_limits`; L7 `SendError`; rustdoc of `Message`/`Event` exhaustiveness; `Credentials` test literal (`:1510`); four `ServerSync::default()` tests (`:1010, 1051, 1216, 1242`) |
| `src/connect.rs` | `Credentials` literal (`:388`) |
| `src/tls.rs` | `Credentials` test literals (`:736, 1449`); its `perform_handshake` test (`:733`) moves to `Connection::from_stream` (T11) |
| `src/voice.rs` | L4 `VoiceSession::{new, apply_crypt_setup_update}` over `SecretCryptSetup`, `classify_crypt_setup` folded into `SecretCryptSetup::classify`; L1c datagram limit (the tunnel is unchanged), `ResyncRule::observe_datagram`; L15 `DecodeChannels` → `codec::Channels`; L7 |
| `src/voice_crypto.rs` | L1c `DecryptError::TooLong`, the check; L7 |
| `src/codec.rs` | L15 `Channels`, cached getters, `Vbr`, `PhaseInversion`; L15f; L7 |
| `src/transport.rs` | L15 `on_udp_ping_sent(&mut self)` |
| `src/udp.rs`, `src/udp/legacy.rs` | L16 remove `UdpFallbackPolicy`; L1b `VarintError`; L7 |
| `src/ping.rs` | L16 remove `send_ping` |
| `src/lib.rs` | test fixtures (`credentials()`) |
| `crates/mumble-client/Cargo.toml` | L16 features `openssl`, `server` removed; `mumble-server` dependency removed |
| `examples/{l02_check, l03_check, live_compat}.rs` | migrate to the new `Credentials` (and `Reject`) |
| `tests/alloc_free_voice.rs`, `tests/transport_timeline.rs` | migrate (`SecretCryptSetup`, `Channels`, `on_udp_ping_sent`) |
| `tests/no_key_in_freed_memory.rs` (new, own binary) | the scanning-allocator test (§6, L4-4) |
| `proto/build.rs` | none, unless D-9 (B) |
| `README.md`, `porting/MIGRATION-L07.md` (new), `porting/WP-L07.md` (log), `porting/FOLLOW-UPS.md` | docs |

### 3.2 L3 — `Credentials`

```rust
// src/handshake.rs
/// The username and the secrets sent in `Authenticate`.
///
/// The password and the access tokens are kept in [`Zeroizing`] buffers and wiped when the value (or any clone) is
/// dropped. `Debug` prints the username and the number of secrets, never a secret; there is no `Display`.
#[derive(Clone, Default)]
pub struct Credentials {
    username: String,
    password: Option<Zeroizing<String>>,
    tokens: Vec<Zeroizing<String>>,
}

impl Credentials {
    /// Credentials with a username and no secret.
    pub fn new(username: impl Into<String>) -> Self;
    /// Sets the server or user password. A `String` is accepted and moved into a wiping buffer; prefer passing a
    /// `Zeroizing<String>` built where the secret is read, so no plain copy is left behind.
    #[must_use]
    pub fn with_password(self, password: impl Into<Zeroizing<String>>) -> Self;
    /// Adds an access token (`Authenticate.tokens`).
    #[must_use]
    pub fn with_token(self, token: impl Into<Zeroizing<String>>) -> Self;
    /// Replaces the access tokens.
    #[must_use]
    pub fn with_tokens<I, T>(self, tokens: I) -> Self where I: IntoIterator<Item = T>, T: Into<Zeroizing<String>>;
    pub fn username(&self) -> &str;
    /// Whether a password is set (never the password).
    pub fn has_password(&self) -> bool;
    /// The number of access tokens.
    pub fn token_count(&self) -> usize;
}
// Debug: hand-written, as today (`src/handshake.rs:107-115`), from the accessors.
```

- `Zeroizing<String>: From<String>` exists in `zeroize` 1.9 (`impl<Z: Zeroize> From<Z> for Zeroizing<Z>`), so
  `impl Into<Zeroizing<String>>` accepts both a plain `String` and a `Zeroizing<String>`.
- The username is not wrapped: it is not a secret (it is shown to every user of the server). The bot wipes its own copy
  today (`bot/src/connect.rs:510`); D-3 asks whether the library should too.
- `build_authenticate_message` keeps the one clone into the prost `Authenticate`, held by `SecretAuthenticate` (wiped)
  and encoded into a `Zeroizing<Vec<u8>>` (unchanged). The plaintext TLS records rustls keeps stay out of reach (R-1 of
  ADR-0058, unchanged).
- No getter returns a secret: the library is the only reader (`build_authenticate_message`, private access).
- Consequence: the bot's `CredentialsGuard` (`bot/src/connect.rs:481-521`) becomes a plain `Credentials` built per
  attempt; rumble's `ConnectParams::password` becomes the source of a `Zeroizing<String>` (§8).

### 3.3 L4 / L17 — `SecretCryptSetup`, and where the generated types stay

**Rule (D-2 (A), recommended; amended in rev. 2 after R7-08).** The public API keeps the generated `mumble_proto` types
as the message catalog (they are the protocol, version-locked in the same workspace, and re-exported as
`mumble_client::mumble_proto`), **except** where the library adds meaning, or where a value that a **client receives**
carries a secret: there the library owns the type, converts at the module boundary and documents the rule in the crate
docs and in `Message`'s rustdoc. In this wave that means two types: `SecretCryptSetup` (secret) and `Reject`
(interpretation, §3.8).

- **Written exception, `Message::Authenticate`.** `Message::Authenticate(mumble_proto::tcp::Authenticate)`
  (`src/message.rs:40`) carries a password and tokens in plain `String`s when it is *decoded*. Only a server decodes it;
  this crate is a client library, and the readers that can produce it (`message::read_message`, the decode of
  `Connection`) receive it only from a peer that is not a Mumble server (a test client talking to a fake). The rule says
  so, and register row F-L07-1 (§11) reopens it when `mumble-server` gets code (D-12). The sending side is already
  wiped (`SecretAuthenticate`, `src/handshake.rs:131-150`). D-2 offers wrapping it now as (A2).
- **Outgoing `CryptSetup`** builders keep the prost type: they carry no key (an empty request, or this client's encrypt
  nonce, which travels inside TLS and is not secret for OCB2; WP-R03 §1.6 reached the same conclusion).

```rust
// src/message.rs (re-exported from `voice` for discoverability)
/// A `CryptSetup` message received from the server: the OCB2 key and nonces, or a nonce resync.
///
/// The generated message lives inside a [`Zeroizing`] wrapper, so it is wiped when dropped (and each clone on its own
/// drop) without a hand-written `Drop`. `Debug` prints which fields are present, never their bytes; there is no
/// `Display`. `PartialEq` is D-16.
#[derive(Clone, Default)]
pub struct SecretCryptSetup(Zeroizing<mumble_proto::tcp::CryptSetup>);   // private field

impl SecretCryptSetup {
    pub fn key(&self) -> Option<&[u8]>;
    pub fn client_nonce(&self) -> Option<&[u8]>;
    pub fn server_nonce(&self) -> Option<&[u8]>;
    /// The three shapes of upstream's handler (`Messages.cpp:1082-1098`), as `classify_crypt_setup` today.
    pub fn classify(&self) -> Result<CryptSetupUpdate, CryptSetupFieldLengthError>;
    /// The generated message, borrowed: for a peer that sends one (a server, a test fake) through
    /// `message::write_message` or `encode`. A clone of it is a plain prost value that does not wipe itself.
    pub fn as_proto(&self) -> &mumble_proto::tcp::CryptSetup;
}
impl From<mumble_proto::tcp::CryptSetup> for SecretCryptSetup { /* moves the value into the wrapper; no copy */ }
impl Zeroize for SecretCryptSetup { /* delegates to the wrapper */ }
impl ZeroizeOnDrop for SecretCryptSetup {}  // true by the field's type, asserted at compile time (§6, L4-2)
impl fmt::Debug for SecretCryptSetup { /* "SecretCryptSetup { key: present, client_nonce: absent, .. }" */ }
// PartialEq + Eq: D-16 — (A) derived, documented as not constant-time (recommended); (B) `subtle::ConstantTimeEq`.
```

- **Why a `Zeroizing` field and not `impl Drop` (R7-04).** `zeroize` 1.9.2 gives `Zeroizing<Z>` `Default` and
  `PartialEq` (derived, `zeroize/src/lib.rs:582`), `Clone` (`:604`), `Zeroize` (`:671`), `ZeroizeOnDrop` (`:680`) and
  `Drop` (`:682`); the prost `CryptSetup` is `Zeroize` (`proto/build.rs:24`). The wiping is then a property of the
  field's type: there is no `Drop` impl a later edit can delete, and a compile-time assertion on the field fails to
  compile if the field stops being `ZeroizeOnDrop`.
- **`Drop` sits on the payload, not on the containers.** `Message`, `Event` and `HandshakeOutcome` get no `Drop`, so
  `match` arms that move a payload out and `outcome.channel_states` moves keep compiling; the secret wipes itself
  wherever it goes. The prost `CryptSetup` stays `Zeroize`-only (D-9 (A)), and the server-side and test code that builds
  it with `..Default::default()` (`src/voice.rs:342`, `bot/src/io/writer.rs:408`, `bot/src/voice/task.rs:1439`) is
  unaffected.
- **A send path (R7-01).** A server-side writer (the bot fake, a future `mumble-server`) sends a `Message::CryptSetup`
  through `as_proto()`: the bot fake's `encode_message` arm becomes `Message::CryptSetup(m) => typed!(CryptSetup,
  m.as_proto())` (`fake/wire.rs:66`), and its builders wrap their prost value with `SecretCryptSetup::from(..)`
  (`fake/handshake.rs:415`, `fake/transcript.rs:422`). The encoded bytes the fake writes are the fake's own buffer
  (test code, not wiped; stated in the migration notes). librumble's own round-trip tests compare
  `Message::CryptSetup(SecretCryptSetup::from(sent))`.
- `Zeroize` is implemented so that a consumer's existing `Zeroizing<Option<SecretCryptSetup>>` or `.zeroize()` keeps
  compiling (rumble `net/bridge.rs:1192`); it becomes redundant, which the migration notes say.
- **Changed signatures:** `Message::CryptSetup(SecretCryptSetup)`; `HandshakeOutcome::crypt_setup:
  Option<SecretCryptSetup>`; `VoiceSession::new(crypt_setup: &SecretCryptSetup, server_version, encoder)`;
  `VoiceSession::apply_crypt_setup_update(&mut self, msg: &SecretCryptSetup)`. `classify_crypt_setup` is removed
  (folded into `SecretCryptSetup::classify`; no consumer calls it, §8).
- **F-R1-4c** is closed by construction: overwriting `outcome.crypt_setup` drops the old `SecretCryptSetup`, which
  wipes. The scanning-allocator test covers it (§6, L4-4).
- **Decode path.** `decode_typed` decodes type 15 straight into the wrapper: `let mut target =
  Zeroizing::new(CryptSetup::default()); target.merge(payload)?; Message::CryptSetup(SecretCryptSetup(target))`. A
  payload that fails half-way is wiped when `target` drops; there is no `mem::take` and no second buffer.
- **No lenient repair for `CryptSetup` (rev. 2).** The repair path (`src/message.rs:186-191`) rebuilds a payload into
  fresh, growing buffers inside `lenient::repair`, which would leave key bytes in reallocated blocks. It exists for
  messages that *another user* caused the server to forward (`src/lenient.rs:4-5`); a `CryptSetup` is built by the
  server for this client only and is never forwarded, and Murmur builds it with the C++ protobuf runtime, which never
  emits a wrong wire type. So `lenient::fields_for(MessageType::CryptSetup)` returns `None` (`src/lenient.rs:58` loses
  its row): a malformed `CryptSetup` is a decode error, as any malformed message that the repair cannot fix. Behaviour
  change, listed in §4.
- **F-R1-4b, the frame reader (rev. 2, after R7-05).** In `FrameReader` (`src/tcp.rs:345-412`):
  1. `try_decode`, `type_id == CryptSetup`: the payload is copied into a `Zeroizing<Vec<u8>>` built with
     `Vec::with_capacity(size)` (it never grows) and handed out as `Bytes::from_owner(zeroizing)` (bytes 1.12.2,
     `src/bytes.rs:254`; `Zeroizing<Vec<u8>>: AsRef<[u8]>`, `zeroize/src/lib.rs:649`), so the last `Bytes` clone to
     drop wipes it; then `buf[..size]` is overwritten with zeros **before** `advance`. A type-15 frame above 64 KiB
     takes the same branch (a well-formed one has three 16-byte fields).
  2. `read_frame`, a **partial** type-15 frame buffered (header seen, payload incomplete): the buffer grows through a
     private `grow_wiping(additional)` — allocate a fresh `BytesMut::with_capacity(len + additional)`, copy the
     buffered bytes, zero the old buffer's bytes, replace — and never through `BytesMut::reserve`, which either
     reallocates (freeing the old block, partial key included, unwiped) or reclaims by copying to the front of the
     same allocation (leaving the source bytes in spare capacity) (`src/tcp.rs:394-395`). A partial type-15 frame can
     only be at the front of the buffer (a frame behind it means the front one is complete), so checking the buffered
     header is enough.
  3. The large-payload branch (> 64 KiB, `src/tcp.rs:361-368`): after the remainder `rest` is copied into `fresh`, `rest`
     is zeroed (it shares the large payload's allocation, which is freed later with the payload), so a partial
     `CryptSetup` that followed a large frame leaves no copy there.
  Cost: one extra allocation per `CryptSetup` frame (a handful per connection) and, only for a split `CryptSetup`, one
  copy of fewer than 64 bytes; voice and state frames are untouched.
- **What stays unwiped (known limits, not "unconditional"; register row F-L07-2, rustdoc of `SecretCryptSetup`).**
  1. rustls's plaintext buffers (the TLS layer decrypts records into its own buffers before `FrameReader` sees them;
     ADR-0058 R-1).
  2. The exact-read functions `tcp::read_frame`/`message::read_message` (`src/tcp.rs:246-258`): `read_to_end` over a
     `take` grows a `Vec` and, on a partial read, reads through tokio's 32-byte stack probe
     (`tokio-1.54.1/src/io/util/read_to_end.rs:77-96`). They are kept for servers and fakes (D-11) and are not the
     client's path (`Connection` uses `FrameReader`); their rustdoc says they do not wipe.
  3. prost's merge of a `bytes` field that appears twice in one payload: `clear(); reserve(len)` frees the first
     allocation unwiped when the second value is longer (`prost-0.14.6/src/encoding.rs:675-678`). A conforming server
     never repeats a field, and the only party able to trigger it is the server, which holds the key already.
  4. Stack copies made by moves of values and by `Copy` arrays (zeroize's documented limit).
  5. Copies a consumer makes itself (`key().to_vec()`, `as_proto().clone()`), and pages swapped out before a wipe
     (no `mlock`).

### 3.4 L6 — bounded handshake state

```rust
// src/handshake.rs
/// Bounds on what the handshake collects before `ServerSync`.
///
/// The memory the handshake keeps is bounded by `max_state_bytes` (an estimate of the decoded size, see below) plus the
/// id sets (at most `max_channels + max_users` `u32`s in two `HashSet`s, about 1.5 MiB at the defaults). One frame being
/// decoded is not in the estimate: it is bounded by the frame limit, and decoding can make it up to about 16 times
/// larger (empty repeated strings) before it can be measured; that holds for every message after `ServerSync` too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HandshakeLimits {
    /// Distinct `ChannelState.channel_id`s (default 65 536).
    pub max_channels: usize,
    /// Distinct `UserState.session`s (default 65 536).
    pub max_users: usize,
    /// Estimated memory of the kept `ChannelState`s and `UserState`s (default 16 MiB, D-4).
    pub max_state_bytes: usize,
}
impl Default for HandshakeLimits { /* the defaults above, D-4 */ }
impl HandshakeLimits {
    #[must_use] pub fn with_max_channels(self, n: usize) -> Self;
    #[must_use] pub fn with_max_users(self, n: usize) -> Self;
    #[must_use] pub fn with_max_state_bytes(self, bytes: usize) -> Self;
}

/// Which bound of [`HandshakeLimits`] was passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HandshakeLimit {
    Channels { limit: usize },
    Users { limit: usize },
    StateBytes { limit: usize },
}

// src/connection.rs
impl ConnectionOptions {
    /// Sets the bounds on the state the handshake collects (default [`HandshakeLimits::default`]).
    pub fn with_handshake_limits(self, limits: HandshakeLimits) -> Self;
}
pub struct ConnectionOptions { pub frame_limit, pub client_type, pub handshake_limits: HandshakeLimits }  // non_exhaustive already
```

- **Distinct ids, not messages (rev. 2, after R7-17).** `collect_outcome` keeps a `HashSet<u32>` of the
  `channel_id`s and one of the `session`s it has seen; a state whose id is already in its set does not count again. The
  limit is checked before the state is kept. Murmur sends a second `ChannelState` for every linked channel (§2.2), and
  can send more than one `UserState` per session, so counting messages (rev. 1) would refuse a conforming server below
  the cap (90 channels, 15 of them linked: 105 messages). The consumers think in entities (the bot's
  `max_users`/`max_channels`, a server's `users` and `channelcountlimit`), so they pass their entity caps unchanged.
- **A state without an id** (`channel_id` or `session` absent) cannot be matched to an entity. It is **counted as a new
  entity each time** (and kept in the outcome, as today), and the rustdoc says so. Why this and not a protocol error:
  a conforming server always sets the id in the handshake (`Messages.cpp:416-462` sets `channel_id` in both passes; T5 re-reads the user loop of
  `msgAuthenticate` and cites the line that sets `session`), so the choice never refuses a conforming server; it cannot be used to slip past the cap (each one counts);
  and it does not change what the consumers see today (the bot ignores a sessionless `UserState`,
  `bot/src/state/apply.rs:311`), whereas a protocol error would refuse servers the bot accepts at `9591402`. Repeated
  states for one id cost memory, which the byte estimate counts.
- **The byte estimate (rev. 2, after R7-02).** The payload length undercounts what decoding builds: an empty
  `temporary_access_tokens` entry is 3 wire bytes and a 24-byte `String` in a `Vec` that grows by doubling; a packed
  `uint32` is 1 wire byte and 4 decoded. So the bound counts, for each kept state, after it is decoded:
  `size_of::<T>()` plus the `capacity()` of every owned buffer (`String`, `Vec<u8>`), plus `capacity() ×
  size_of::<elem>()` of every repeated field, plus the capacity of each `String` of a repeated `string` field. A private
  `fn retained_size(&Message) -> usize` in `handshake.rs` does it, one arm per message type that accumulates
  (`ChannelState`, `UserState`); its test builds both messages with an **exhaustive** struct literal (no
  `..Default::default()`), so a field added to the `.proto` breaks the test's compilation until `retained_size` counts
  it. Capacities are public API of `String`/`Vec`, so the estimate depends on no prost internals.
- **Default 16 MiB (D-4).** By field count, `size_of::<UserState>()` is about 330 bytes and `ChannelState` about 180
  (T5 measures both and writes the numbers and the admitted counts into the rustdoc). A user with a short name costs
  about 350 bytes, with an inline comment just under Murmur's 128-byte hash threshold about 480: 16 MiB admits about
  35 000-47 000 users, and a Murmur at its defaults (1000 users, 1000 channels) needs about 0.6 MiB. 8 MiB would admit
  about half; 16 MiB is the bot's `ResourceLimits::inbound_bytes` default (`bot/src/config.rs:344`), so the bot passes
  its value with no surprise, and it is the most one connection to a hostile server can keep before `ServerSync`
  (plus the transient frame above). near runs many bots in one process; 100 connections to hostile servers at once
  would hold at most about 1.6 GiB, and the consumer can lower it.
- **The count caps and the byte bound.** At the defaults the byte bound trips first for large counts (65 536 users need
  more than 16 MiB); the count caps matter when a consumer sets them lower than the byte bound allows. The rustdoc
  says so.
- Only `ChannelState` and `UserState` accumulate; `Version`, `CryptSetup`, `ServerConfig` overwrite one slot; other
  messages are dropped. The outcome's two `Vec`s grow by doubling, so their spare capacity can add as much again as
  the `size_of` part of the estimate; the worst case the rustdoc states is therefore `2 × max_state_bytes`, plus the id
  sets and one frame being decoded.
- Time is still bounded only by `Connection::establish`; `from_stream`/`from_stream_with_options` stay unbounded in time
  (documented, unchanged).

### 3.5 L7 — which enums can grow

**Rule (written in the crate docs, D-5 (A)).** An enum whose new variant a consumer can handle generically (errors,
kinds) is `#[non_exhaustive]`. An enum whose new variant needs the consumer to act (a new protocol message, a new kind of
voice event, a new transport change) stays exhaustive, and its rustdoc says so and why: the compiler then shows every
consumer the new case.

| Becomes `#[non_exhaustive]` | Stays exhaustive (rustdoc line added) |
| --- | --- |
| `SendError`, `MessageError`, `FramingError`, `HandshakeError`, `VoiceSessionError`, `EncryptError`, `DecryptError`, `UdpDecodeError`, `OpusError`, `OpusErrorKind`, `LegacyVoiceError`, new `VarintError`, new `HandshakeLimit`, new `RejectKind` | `Message` (protocol catalog; unknown ids already go to `Other(Frame)`), `Event`, `RawVoiceEvent`, `RawVoiceEventRef`, `VoiceEvent`, `DecodedVoice`, `CryptSetupUpdate`, `TransportChange`, `TransportState`, `TransportMode`, `VoiceRoute`, `WireFormat`, `UdpMessage`, `UdpMessageType`, `LegacyType`, `LegacyPing`, `LegacyVoiceCodec`, `Preset`, `Bitrate`, `Tick` (already documented), new `Channels`, `Vbr`, `PhaseInversion` |

Structs with public fields that the consumers build (`ClientInfo`, `Frame`, `PingStats`, `CryptSetupFieldLengthError`,
`LegacyVoiceHeader`) are not changed (no finding asks for it; `ClientInfo` is built with `..Default::default()` at
`rumble/net/bridge.rs:1058`, `bot/src/connect.rs:611`). `HandshakeOutcome` is the exception (§3.9, D-8).

### 3.6 L1b, L1c — varint error and datagram size

**L1b.** In `udp::legacy`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VarintError {
    /// The buffer ended inside the field.
    UnexpectedEof,
    /// More than 8 nested `0xF8` negation markers (upstream refuses a ninth, `PacketDataStream.h:247`).
    TooManyNegationMarkers,
}
```

Every `VarintReader` method returns `Result<_, VarintError>` (one error type for the reader, rather than two);
`UnexpectedEof` the struct is removed; `LegacyVoiceError::Truncated(UnexpectedEof)` becomes
`LegacyVoiceError::Varint(VarintError)`; `skip_celt_or_speex_frames` and `parse_opus_frame` likewise. The
`VoiceSession` mapping (`UnrecognizedPacket`) is unchanged: both are malformed packets after decryption. No consumer
names `UnexpectedEof` or `VarintReader` (§8).

**L1c.** `DecryptError::TooLong` (new variant, possible once `DecryptError` is `#[non_exhaustive]`):
`VoiceCryptState::decrypt*` refuses a datagram longer than `MAX_DATAGRAM_LEN` before any decryption work, counter or
nonce change. The value is D-6; recommended (B) 1028 = `MAX_UDP_PACKET_SIZE + WIRE_HEADER_LEN`, the largest datagram a
conforming Murmur sends (`upstream:src/murmur/Server.cpp:1096-1133`), a deliberate deviation from the official client's
1024 (`upstream:src/mumble/ServerHandler.cpp:236-247`), which drops Murmur's own 1025-1028-byte datagrams.

**Two constants, two directions (rev. 2, R7-14).** `voice_crypto::MAX_PACKET_LEN` (1024 = `MAX_PLAINTEXT_LEN` 1020 +
4, `src/voice_crypto.rs:30-37`) is the largest datagram **this client sends**; its rustdoc ("the protocol's max UDP
voice packet size") is rewritten to say that. `MAX_DATAGRAM_LEN` (1028) is the largest datagram **this client
accepts**. Each rustdoc names the other. The TCP tunnel is unchanged: a tunnelled packet is bounded by the frame limit
and by WP-L06's tunnel rules, and never passes the datagram check.

`ResyncRule` gains the classification, so consumers stop re-deriving it:

```rust
// src/voice.rs
impl ResyncRule {
    /// Applies the outcome of decoding one **UDP datagram** to the rule and returns whether to send
    /// `build_resync_request()` now. `Ok(_)` and errors after successful authentication count as decrypted;
    /// `Decrypt(Rejected)` is a failure; `Decrypt(TooShort | TooLong)` count as neither (dropped before decryption,
    /// as the official client does). A tunnelled packet is not a datagram and is not passed here: the name says so.
    pub fn observe_datagram<T>(&mut self, result: &Result<T, VoiceSessionError>, now: Instant) -> bool;
}
```

`on_decrypted`/`on_decrypt_failure` stay (for consumers with their own match). The migration note warns that a
wildcard arm counting "any other error" as decrypted (`bot/src/voice/task.rs:574`) would count `TooLong` as good; the
bot moves to `observe_datagram` (WP-B06). rumble's match already treats every `Decrypt(_)` as not decrypted
(`rumble/net/voice.rs:1093-1096`).

### 3.7 L15 — codec and small rough edges

```rust
// src/codec.rs
/// The channel layout of an Opus encoder or decoder.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Channels { #[default] Mono, Stereo }
impl Channels { pub const fn count(self) -> usize; }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Vbr { Off, On }                         // libopus default: On
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PhaseInversion { Disabled, Enabled }   // libopus default: Enabled

impl Encoder {
    pub fn new(channels: Channels, sample_rate: u32, preset: Preset) -> Result<Self, OpusError>;
    pub fn channels(&self) -> Channels;
    pub fn sample_rate(&self) -> u32;            // cached at construction
    pub fn preset(&self) -> Preset;              // cached; set_preset is the only writer
    pub fn vbr(&self) -> Vbr;                    // cached
    pub fn set_vbr(&mut self, vbr: Vbr) -> Result<(), OpusError>;
    pub fn phase_inversion(&self) -> PhaseInversion;
    pub fn set_phase_inversion(&mut self, value: PhaseInversion) -> Result<(), OpusError>;
    /// The bitrate libopus is using: with `Bitrate::Auto` this is the value libopus computed, so it queries the
    /// encoder (`OPUS_GET_BITRATE`), which needs `&mut self` in the binding.
    pub fn bitrate(&mut self) -> Result<Bitrate, OpusError>;
    /// Whether the last frame was DTX: encoder run-time state, queried (`&mut self`).
    pub fn in_dtx(&mut self) -> Result<bool, OpusError>;
    // set_preset, set_bitrate, encode_* unchanged
}
impl Decoder {
    pub fn new(channels: Channels, sample_rate: u32) -> Result<Self, OpusError>;
    pub fn channels(&self) -> Channels;
    pub fn sample_rate(&self) -> u32;
    pub fn phase_inversion(&self) -> PhaseInversion;
    pub fn set_phase_inversion(&mut self, value: PhaseInversion) -> Result<(), OpusError>;
    pub fn in_dtx(&mut self) -> Result<bool, OpusError>;
}
pub fn packet_channels(packet: &[u8]) -> Result<Channels, OpusError>;
```

- `OpusError::InvalidChannelCount(u8)` is removed (the type makes it unrepresentable); `OpusError` is
  `#[non_exhaustive]` from this wave, so the removal is the last breaking change of that kind.
- `voice::DecodeChannels` is replaced by `codec::Channels` (`VoiceSession::{decode_channels, set_decode_channels}` take
  and return `Channels`): one channel enum (review 15, first bullet). No consumer names `DecodeChannels` in code (only a
  rumble comment, `rumble/net/voice.rs:56`).
- **L15f (rev. 2, after R7-07).** `set_preset` (`src/codec.rs:237-247`) has three defects, not one: it rebuilds with
  the constant `SAMPLE_RATE` (48 000), not the rate the encoder was built with (`Encoder::new(channels, sample_rate,
  preset)`, `:187`); it reapplies `get_bitrate()`, which is the *effective* bitrate, so `Bitrate::Auto` or
  `Bitrate::Max` become a fixed `Bits(n)`; and it drops VBR and phase inversion. The fix caches the **configured**
  values (`sample_rate` at construction; `Bitrate` as last passed to `new`/`set_bitrate`; `Vbr`; `PhaseInversion`)
  and reapplies all of them on the rebuild. Not reached by the consumers (the bot builds at 48 kHz, sets CBR and never
  changes the preset, `bot/src/voice/mod.rs:296-303`; rumble changes the preset but builds at 48 kHz and never sets
  VBR), but wrong for any other caller. `fix(codec)`, first commit of T9.
- **`on_udp_ping_sent(&mut self)`**: the unused `_now` is dropped (`src/transport.rs:377`).
- **`ServerSync` without `session`** (D-7 (A)): `HandshakeError::MissingSession`. Upstream disconnects with "protocol
  violation" when no user matches the session (§2.2), so an absent session (read as 0 today, `src/handshake.rs:334`)
  ends the handshake there too, through the user lookup. (B), upstream's full check (no `UserState` with that session
  before `ServerSync`), is the established rule but breaks dozens of consumer fakes that send `ServerSync` with a
  session and no matching `UserState`; offered, not recommended for this wave.
  - **`Some(0)`** is not treated as missing: upstream's rule is "no user with that session", not "session 0", and a
    special case for 0 would be a half-rule without a source. Under (A) only an absent field fails; (B) would catch a
    0 with no user.
  - **Sites that send `ServerSync` without a session (R7-03; rev. 1 said "none").** librumble
    `src/connection.rs:1010, 1051, 1216, 1242` (tests; T10 adds `session: Some(..)` to each, keeping what each tests);
    rumble `crates/rumble/src/net/bridge.rs:2664` (test `drive_connection_reports_disconnect_with_a_reason_on_stream_error`,
    which calls `Connection::from_stream(..).unwrap()` and would panic: rumble's migration adds a session); the bot
    `src/connect.rs:1065` (test `closing_before_the_server_config_is_a_handshake_error`: it would keep passing, but
    for the wrong reason, failing on `MissingSession` instead of the close before `ServerConfig`; WP-B06 adds
    `session: Some(..)` so the test still reaches the close). All six go into §8 and `MIGRATION-L07.md`. T10 greps
    `ServerSync` in the three repositories again before committing.

### 3.8 L15 / L17 / F-R1-A4 — typed `Reject`

```rust
// src/handshake.rs
/// The `Reject` of the server: why it refused the login.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Reject { pub kind: RejectKind, pub reason: Option<String> }
impl Reject { pub fn new(kind: RejectKind, reason: Option<String>) -> Self; }
impl From<mumble_proto::tcp::Reject> for Reject { /* the mapping below */ }

/// `Reject.type` (`MumbleTCP.proto`, `RejectType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RejectKind {
    None, WrongVersion, InvalidUsername, WrongUserPassword, WrongServerPassword, UsernameInUse, ServerFull,
    NoCertificate, AuthenticatorFail, NoNewConnections,
    /// A value this crate does not know.
    Unknown(i32),
}
impl fmt::Display for RejectKind { /* plain words */ }
impl fmt::Display for Reject { /* "{kind}" or "{kind}: {reason}" */ }

pub enum HandshakeError {   // #[non_exhaustive]
    Message(MessageError),
    Rejected(Reject),
    LimitExceeded(HandshakeLimit),
    MissingSession,
}
// Display of Rejected: "the server rejected the connection: {reject}" (no `{:?}`).
```

- **No retry policy in the library (rev. 2, R7-15).** `is_configuration` (whether a retry can succeed) is the bot's
  reconnect policy, so it stays in the bot, which keeps its own `RejectKind` and converts at its boundary.
- Lifted from the bot (`bot/src/connect.rs:63-143`, `RejectKind`, its `Display` and `from_raw`), which
  the owner allows under the shared `MIT OR Apache-2.0` licence (librumble-bot ADR-0014 D21 covers rumble→bot; the
  same licence on both sides makes bot→library reuse possible; a comment names the source file). An absent `type` is
  `None` (proto2 default).
- rumble's own texts per kind (`rumble/net/bridge.rs:1128-1146`) stay rumble's: it matches on `RejectKind`.
- The bot keeps its own `RejectKind` in its public API and converts at its boundary (bot M4 principle; WP-B06).

### 3.9 HO — `HandshakeOutcome` (D-8)

`#[non_exhaustive]` on `HandshakeOutcome`, fields stay `pub`, `Default` stays, `Clone` stays (the secret field clones
and wipes on its own). Consumers that build an outcome in tests write
`let mut outcome = HandshakeOutcome::default(); outcome.session = 1; …` instead of a struct literal (13 sites, §8). It
lets the library add a field (for example the first `ServerConfig`, F-R1-W5, or what A1 needs) without another
breaking release.

### 3.10 L16 — dead and parallel surface (D-11, D-12)

| Item | Action | Users |
| --- | --- | --- |
| feature `openssl = []` | removed | none (rumble: default features; bot: `rustls` only) |
| feature `server`, optional dependency `mumble-server` | removed from `mumble-client`; the crate stays a reserved workspace member (D-12 (A)) | none |
| `udp::UdpFallbackPolicy` (deprecated since WP-L05) | removed | none |
| `handshake::perform_handshake` (fixed `Regular`, unbuffered) and the private `ExactSource` | removed | none (`git grep` in both consumers) |
| `ping::send_ping` (free function) | removed; `Connection::send_ping` and `ConnectionWriter::send_ping` remain | none (all consumer `send_ping` calls are the methods) |
| `tcp::read_frame`, `tcp::write_frame`, `message::read_message`, `message::write_message` | **kept** (D-11 (A)); rustdoc says they are for a peer that hands the stream on, a server, or a test fake, and points clients to `Connection` | rumble's fakes ≈100 sites (`net/bridge.rs`), bot fake (`fake/conn.rs`, `wire.rs`, `selftest*.rs`), bot test scenarios |

### 3.11 Ownership, concurrency, cancellation

No task, lock or channel is added: every change is a value type or a check in an existing synchronous step.
`collect_outcome` stays cancel-safe (the byte counter lives in the future; a dropped future drops it). The frame-reader
wipe happens inside `try_decode`, synchronously, so cancellation cannot interleave with it. `Credentials` and
`SecretCryptSetup` are `Send + Sync` (plain buffers).

---

## 4. Public API: before → after (the migration list)

Every line is breaking unless marked "additive". The migration notes for each consumer are in §8; the same table goes
into `porting/MIGRATION-L07.md` (T11) so the consumers' coordinators have one place to read.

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

## 5. Cryptographic primitives touched (RFC 7696)

| Primitive | Where | Change in this WP | Named in one place / carried by data / replacement |
| --- | --- | --- | --- |
| OCB2-AES-128 (voice) | `voice_crypto`, `mumble-crypto` | none to the primitive; the key's container (`SecretCryptSetup`) and a size check before decryption | Fixed by the Mumble protocol and chosen by the server (`CryptSetup`); `CryptOcb2` is the one place; a replacement is an upstream protocol change |
| SHA-256 certificate pins | `tls` | none | ADR-0058 (`PinAlgorithm`, `sha256:` prefix) |
| TLS (rustls, aws-lc-rs) | `tls` | none | ADR-0012, ADR-0058 |

`zeroize` is memory hygiene, not a primitive. No new package: `zeroize` (ADR-0058 D-10) and `bytes` are already direct
dependencies of `mumble-client`; `Bytes::from_owner` needs `bytes` ≥ 1.9, the lock has 1.12.2 and the manifest asks
for `1.12.2`. The comparison of `SecretCryptSetup` (D-16) is not a primitive either: option (B) would add `subtle`
2.6.1 as a direct dependency of `mumble-client`; it is already in the workspace and the lock, as a dependency of
`mumble-crypto` (`crates/mumble-crypto/Cargo.toml:12`, used for the OCB2 tag check, `crates/mumble-crypto/src/lib.rs:16`),
so (B) adds an edge, not a package.

---

## 6. Tests

All in-process, no real server. A test that proves a fix is first run against the unfixed code in a scratch copy with its
own `CARGO_TARGET_DIR` (LESSONS L9, L10, L16, L18), and the fail-before result goes in the commit body. Tests of new
API have no fail-before run; their mutants are listed instead (L22 practice of WP-L06).

| Row | Task | Test (module) | Proves | Fail-before / mutant |
| --- | --- | --- | --- | --- |
| L3-1 | T2 | `credentials_debug_prints_no_secret` (`handshake`) | `Debug` shows username and counts only | mutant: derive `Debug` |
| L3-2 | T2 | `credentials_keep_secrets_in_wiping_buffers` (`handshake`): `fn assert_zeroize_on_drop<T: ZeroizeOnDrop>(_: &T) {}` applied to `&credentials.password` and `&credentials.tokens` (`Option<Z>` and `Vec<Z>` are `ZeroizeOnDrop` when `Z` is, `zeroize/src/lib.rs:409, 521`). No `needs_drop` assertion (it is true for any `String`, R7-04) | the secrets are in wiping buffers | mutant: `password: Option<String>` does not compile (recorded in the commit body) |
| L3-3 | T2 | `authenticate_carries_password_and_tokens` (existing tests adapted) | the wire bytes are unchanged | — |
| L4-1 | T3 | `secret_crypt_setup_debug_is_redacted`, `..._classify_matches_upstream_shapes` (the three shapes and the length error, moved from `classify_crypt_setup`'s tests), `..._round_trips_through_as_proto` (encode `as_proto()`, decode, compare) | redaction, classification, the send path | mutant: classify by tuple pattern (second branch requiring `client_nonce` absent) |
| L4-2 | T3 | `secret_crypt_setup_wipes_by_its_field_type`: `assert_zeroize_on_drop(&secret.0)` (compile time) and an in-place `zeroize()` after which the accessors return empty (the `Zeroize` impl) | wiping is structural | mutant: field `mumble_proto::tcp::CryptSetup` does not compile (the prost type is not `ZeroizeOnDrop`); mutant: `Zeroize` impl empty fails the run-time half |
| L4-3 | T3 | `a_second_crypt_setup_before_server_sync_replaces_the_first` (`handshake`, duplex fake): the outcome holds the second | F-R1-4c, functional half; the wipe of the first is L4-4 | mutant: `outcome.crypt_setup.get_or_insert(..)` (keeps the first) |
| L4-4 | T4 | **`tests/no_key_in_freed_memory.rs`** (own binary, like `tests/alloc_free_voice.rs`): a `#[global_allocator]` over `System` that hands out **zeroed** blocks (`alloc` forwards to `alloc_zeroed`) and, while armed (an `AtomicBool`), scans every block it frees for marker byte strings (the test's 16-byte key and nonces); `realloc` is implemented as allocate-zeroed, copy, scan the old block, free it, so a block freed by a reallocation is scanned too. One `#[test]` in the binary. Input: the server bytes come from a reader that serves them from a `Zeroizing<Vec<u8>>` **one to three bytes per read** (the `Trickle` pattern of the `tcp` tests), so every frame arrives split; the client side writes into a sink. Steps under one armed window: a handshake through `Connection::from_stream` with a `CryptSetup`, a **second** `CryptSetup` before `ServerSync`, a `ChannelState` above 64 KiB followed directly by a resync `CryptSetup` after `ServerSync`, that one passed to `VoiceSession::new` and `apply_crypt_setup_update`, a clone of a `SecretCryptSetup`; then every value and the connection are dropped. Assert: no freed block contained a marker. **Positive control** in the same test: a plain `Vec<u8>` with the marker dropped while armed must be found (else the scanner is broken and the test fails) | F-R1-4, -4b, -4c at run time, on the read path of `Connection` | fail-before on the unfixed code (the copy of `Bytes::copy_from_slice`, the consumed region of `buf`, the prost buffers): markers found. Mutants: no zeroing before `advance`; `reserve` instead of `grow_wiping` (caught because the trickle splits the frame); the large branch's `rest` not zeroed; `copy_from_slice` for type 15; the wrapper removed (with L4-2's assertion removed too). `SAFETY` comments: the scan reads `layout.size()` bytes of a block that is still allocated and fully initialised (zeroed at allocation), as the `GlobalAlloc` contract allows until `dealloc` returns; the file carries the same justification style as `alloc_free_voice.rs` |
| L4-5 | T4 | `a_crypt_setup_payload_is_owned_by_a_wiping_buffer` (`tcp`): `Bytes` of a type-15 frame is owner-backed (`is_unique` is `false`, bytes `src/bytes.rs:1145`) and other types keep the `copy_from_slice` path | the owner path is taken only for type 15 | mutant: owner path for every type (allocation test in `alloc_free_voice.rs` for tunnels catches it) |
| L4-6 | T3 | `a_malformed_crypt_setup_is_not_repaired` (`message`): a type-15 payload whose `key` field has the wrong wire type is a decode error; the same defect in a `TextMessage` is still repaired | no lenient copy of key material | fail-before: old code repairs and decodes it |
| L6-1 | T5 | `handshake_stops_at_the_channel_limit`, `..._user_limit`, `..._byte_limit` (`connection`, duplex fake): `limit` distinct ids pass, `limit + 1` is `LimitExceeded(Channels/Users { limit })`; bytes likewise with `StateBytes` | the bounds | fail-before: on old code the handshake completes (written against the old API in the scratch copy with a counting assertion) |
| L6-2 | T5 | `a_limit_ends_the_handshake_at_the_offending_frame`: the fake sends `limit + 1` channel states and then **nothing** (no `ServerSync`, stream open); under a paused clock the handshake returns `LimitExceeded` at once | refusal before `ServerSync`, not at it | fail-before: old code waits for `ServerSync` (the test's `timeout` fires). The rev. 1 mutant "check after push" is dropped (R7-16): one more message is inside the stated bound and is not observable |
| L6-3 | T5 | `default_limits_admit_a_default_murmur`: 1000 users with names and 127-byte comments, 1000 channels, 100 of them linked (second `ChannelState` each) | defaults do not refuse a normal server | mutant: default 0; mutant: count messages with a cap of 1000 |
| L6-4 | T5 | `linked_channels_do_not_count_twice` (R7-17 test 1): N channel states, then K links messages for K of those ids, in upstream's order; `max_channels = N` succeeds, `N - 1` fails with `Channels { limit: N - 1 }` | distinct ids | mutant: count messages (refuses the first case) |
| L6-5 | T5 | `repeated_states_for_one_id_are_bounded_by_bytes` (R7-17 test 2): many `ChannelState`s for one id pass the id cap and stop at `StateBytes` | repeats cost memory | mutant: byte check removed |
| L6-6 | T5 | `a_session_sent_twice_counts_once` (R7-17 test 3): the own `UserState` twice, `max_users = users` succeeds | distinct sessions | mutant: count messages |
| L6-7 | T5 | `states_without_an_id_count_as_new_entities` (R7-17 test 4): `max_channels` sessionless/idless states pass, one more fails | the documented choice | mutant: idless states ignored |
| L6-8 | T5 | `empty_access_tokens_trip_the_estimate_not_the_wire_bytes` (R7-02): one `UserState` with N empty `temporary_access_tokens` (3 wire bytes, at least 24 decoded each); `max_state_bytes` set between the wire size and the estimate → `StateBytes` | the estimate, not the payload length | mutant: count the payload length (passes the handshake) |
| L6-9 | T5 | `retained_size_counts_every_field`: both messages built with an exhaustive struct literal, every buffer with a known capacity; the estimate equals the hand sum | completeness of `retained_size` | mutant: one field left out; a new `.proto` field breaks compilation |
| L7-1 | T1 | one `compile_fail,E0004` doc test **per enum** (an exhaustive `match` from outside the crate), so removing one `#[non_exhaustive]` makes exactly that doc test compile, and fail; the `legacy-udp` enums (`LegacyVoiceError`, `VarintError`) in a doc module behind `#[cfg(feature = "legacy-udp")]`, so `--no-default-features` does not fail them for the wrong reason (R7-09) | `#[non_exhaustive]` present | mutant: the attribute removed from one enum |
| L1b-1 | T7 | `a_ninth_negation_marker_is_too_many_markers`, `a_short_buffer_is_unexpected_eof` (`udp::legacy`) | distinct errors | fail-before: old code returns `UnexpectedEof` for both |
| L1c-1 | T8 | `a_datagram_above_the_limit_is_too_long_and_changes_nothing` (`voice_crypto`): counters, nonce, history unchanged; `MAX_DATAGRAM_LEN` passes (if it authenticates), `+1` is `TooLong` | pre-decryption refusal | fail-before: old code decrypts (and fails authentication as `Rejected`, moving the resync clock) |
| L1c-2 | T8 | `resync_rule_observe_datagram_follows_the_contract` (`voice`, paused clock): `Ok`, `UnrecognizedPacket` → decrypted; `Rejected` → failure; `TooShort`, `TooLong` → neither | `observe_datagram` | mutants: `TooLong` as decrypted; `TooLong` as failure |
| L1c-3 | T8 | `alloc_free_voice.rs`: an oversize datagram allocates nothing | the check is before any buffer growth | mutant: check after `grow_by_replacement` |
| L15-1 | T9 | codec: `channels_round_trip`, `getters_read_the_configured_values`, `set_vbr_and_phase_inversion_are_read_back` | new codec API | mutants: getter returns default |
| L15-2 | T9 | `set_preset_keeps_the_configuration` (R7-07): (a) a CBR, phase-inversion-off encoder keeps both after `set_preset` (libopus queried); (b) a **16 kHz** encoder encodes a 20 ms frame (320 samples) after `set_preset`; (c) an `Auto` encoder: a `#[cfg(test)]` record of the bitrate the rebuild applied is `Auto` | L15f | fail-before: (a) VBR back on; (b) the rebuilt 48 kHz encoder refuses 320 samples; (c) `Bits(n)` reapplied |
| L15-3 | T10 | `server_sync_without_session_is_missing_session` (`handshake`); the four `connection.rs` tests adapted | D-7 | fail-before: old code yields `session == 0` |
| L15-4 | T10 | `reject_is_typed_and_displayed_in_words`: every `RejectType` value and an unknown value; `Display` has no `{`/`}` | typed `Reject` | fail-before: old `Display` contains `Reject {` |
| L16-1 | T11 | `cargo check -p mumble-client --features server` fails (manual, in the log); `cargo tree -e features` shows no `mumble-server` edge; the `perform_handshake` tests of `handshake.rs` (`:495, 531, 662`) and `tls.rs` (`:733`) rewritten over `Connection::from_stream`, keeping what they assert; a test of `ExactSource` alone (not over-reading the stream) is deleted with the reason in the commit body (the type is gone) | removal | — |
| ALL | every task | gate §6.1 | — | — |

### 6.1 Gate (every task)

One command joined with `&&` (LESSONS L12): `cargo fmt --check` && `cargo clippy -p mumble-client --all-targets -- -D
warnings` (default features) && the same with `--no-default-features --features legacy-udp` and with
`--no-default-features` && `cargo test -p mumble-client` in the same three feature sets (all test binaries, doc tests
included; LESSONS L6, L14) && `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps -p mumble-client` && for a task that
changes `Cargo.lock` or features, `cargo deny check` (not installed on this machine during WP-L06: if still absent, the
reviewer runs it). `CARGO_BUILD_JOBS=2`; at most two agents compile at once (CLAUDE.md of near).

### 6.2 Consumer verification (T12, before the merge)

The consumers do not compile against this WP without their own changes, so "compiles unchanged" (WP-L06's bar) cannot
apply. The bar is: (1) **librumble-bot** WP-B06's branch, pinned to this WP's head commit, passes its whole suites
(`cargo test -p mumble-bot`, `cargo test -p mumble-bot-fake`) and the reviewer's **Murmur conformance** run (this WP
touches the connection: handshake limits, session check, credentials; and voice: key container, datagram limit; so the
conformance is required, `librumble-bot/CLAUDE.md`); (2) **rumble**: a scratch migration following §8.2 passes
`cargo check -p rumble --all-targets` and `cargo test -p rumble --lib net::` against this WP's head (the method of
WP-L06 T11: stub `.pc` files if the gpui/cpal development packages are still absent; nothing committed in rumble;
scratch target deleted; `df -h /` first, a rumble build needs 10-20 GB). A failure that needs an API change returns to
its task. The scratch migration's diff is attached to the work log as the evidence that §8.2 is complete; rumble's
coordinator is free to use it.

---

## 7. Tasks

One implementer, one worktree, tasks in order; Conventional Commits; files staged by explicit path; push after every
commit (LESSONS L8). Breaking commits use `!` (LESSONS L5). Before each commit that changes a public signature, the
whole `mumble-client` suite runs in the three feature sets (LESSONS L6). Column C: touches connection, voice or
keep-alive paths (conformance needed at the end, §6.2).

| # | Task | Files | Tests | Commit | C | Depends |
| --- | --- | --- | --- | --- | --- | --- |
| T0 | Owner decisions in an ADR (next free number of the shared sequence, checked in `near/docs/decisions` and in the three library repositories at T0; ADR-0062 is taken by near's WP-N31); plan "Accepted"; plan revised where the answers differ | `porting/decisions/ADR-<n>-review-fixes-wave-2.md`, this plan | — | `docs(porting): accept the WP-L07 plan and record ADR-<n>` | | owner |
| T1 | L7: `#[non_exhaustive]` on the error enums of §3.5; rustdoc lines on the exhaustive ones; crate-doc rule; one `compile_fail,E0004` doc test per enum | all `src/*.rs` listed | L7-1 | `refactor!: mark the public error enums as non-exhaustive` | | T0 |
| T2 | L3 `Credentials`; test fixtures, examples | `src/handshake.rs`, `src/lib.rs`, `src/connect.rs` (`:388`), `src/connection.rs` (`:1510`), `src/tls.rs` (`:736, 1449`), `examples/*.rs` | L3-1..3 | `feat(handshake)!: keep the credentials in wiping buffers behind a builder` | yes | T1 |
| T3 | L4 `SecretCryptSetup` (`Zeroizing` field, `as_proto`); `Message`, `HandshakeOutcome`, `VoiceSession`; `classify_crypt_setup` folded; decode into the wrapper; no repair for type 15 | `src/message.rs`, `src/lenient.rs`, `src/handshake.rs`, `src/voice.rs`, `tests/alloc_free_voice.rs`, `tests/transport_timeline.rs` | L4-1..3, L4-6 | `feat(voice)!: carry received CryptSetup messages in a self-wiping type` | yes | T2 |
| T4 | L4b frame-reader wiping (`try_decode`, `grow_wiping`, the large branch's remainder); rustdoc of the residuals (§3.3) and of the exact-read functions | `src/tcp.rs`, `src/message.rs` (rustdoc), `tests/no_key_in_freed_memory.rs` (new) | L4-4, L4-5 | `fix(tcp): wipe the read-path copies of CryptSetup frames` | yes | T3 |
| T5 | L6 `HandshakeLimits`, `HandshakeLimit`, `with_handshake_limits`; distinct-id sets; `retained_size` | `src/handshake.rs`, `src/connection.rs` | L6-1..9 | `feat(handshake)!: bound the state collected before ServerSync` | yes | T1 |
| T6 | HO `HandshakeOutcome` non-exhaustive; test literals rewritten | `src/handshake.rs`, tests | build | `refactor(handshake)!: make HandshakeOutcome non-exhaustive` | | T3, T5 |
| T7 | L1b `VarintError` | `src/udp/legacy.rs`, `src/voice.rs` (mapping) | L1b-1 | `feat(legacy-udp)!: report over-nested negation markers distinctly` | yes | T1 |
| T8 | L1c `DecryptError::TooLong`, `MAX_DATAGRAM_LEN` and the reconciled `MAX_PACKET_LEN` rustdoc, `ResyncRule::observe_datagram` (additive, separate commit) | `src/voice_crypto.rs`, `src/voice.rs`, `tests/alloc_free_voice.rs` | L1c-1..3 | `feat(voice-crypto)!: refuse oversize datagrams before decryption`; `feat(voice): classify decode results for the resync rule` | yes | T1 |
| T9 | L15 codec: `Channels`, `Vbr`, `PhaseInversion`, cached getters, `DecodeChannels` removed; L15f in its own commit first | `src/codec.rs`, `src/voice.rs`, tests | L15-1, L15-2 | `fix(codec): keep the configured rate, bitrate and switches across a preset change`; `feat(codec)!: type the channel layout and the encoder switches` | yes | T1 |
| T10 | L15 `ServerSync` session (and the four `ServerSync::default()` tests), typed `Reject`, `on_udp_ping_sent()` | `src/handshake.rs`, `src/connection.rs`, `src/transport.rs`, `tests/transport_timeline.rs` | L15-3, L15-4 | `feat(handshake)!: type the server's Reject and refuse a ServerSync without session`; `refactor(transport)!: drop the unused instant of on_udp_ping_sent` | yes | T5 |
| T11 | L16 removals; features; the `perform_handshake` tests moved to `Connection::from_stream`; `porting/MIGRATION-L07.md` (the §4 table plus §8's per-consumer notes) | `Cargo.toml` (crate), `Cargo.lock`, `src/udp.rs`, `src/handshake.rs`, `src/tls.rs` (test `:733`), `src/ping.rs`, `src/tcp.rs` and `src/message.rs` (rustdoc), `porting/MIGRATION-L07.md` | L16-1 | `refactor!: remove the reserved features and the parallel free functions`; `docs(porting): add the migration notes of WP-L07` | | T2-T10 |
| T12 | Merge the current `origin/main` into the branch (header, "Keeping the base current"), gate; then consumer verification §6.2 (bot through WP-B06's branch, rumble scratch) | `porting/WP-L07.md` | consumer suites | merge commit | | T11, WP-B06 T11 |
| T13 | Work log `porting/WP-L07.md`; README "Status"; register rows moved/closed (§11) | `porting/WP-L07.md`, `README.md`, `porting/FOLLOW-UPS.md` | — | `docs(porting): add the WP-L07 work log` | | T12 |

**Parallel lanes (optional, D-13).** After T1, two lanes touch disjoint files: lane A T2, T3, T4, T5, T6, T10
(`handshake.rs`, `message.rs`, `tcp.rs`, `connection.rs`, `voice.rs` for T3) and lane B T7, T8, T9 (`udp/legacy.rs`,
`voice_crypto.rs`, `codec.rs`). They meet in `src/voice.rs` (T3 key input; T7 mapping; T8 `observe_datagram`; T9
`DecodeChannels`), so lane B's `voice.rs` edits wait for T3. The plan recommends one implementer in order: the
breaking release is small enough, and two lanes take both compile slots while WP-B06 also builds.

**Before the merge.** If `main` moved after T12, merge it again, rerun the gate, and rerun §6.2 and the conformance
when the merged-in commits touch a column-C file (header, "Keeping the base current").

**Commit types (LESSONS L5).** `feat!` for new public API that also breaks (T2, T3, T5, T7, T8 first, T9 second, T10
first), `refactor!` where only shape changes (T1, T6, T10 second, T11 first), `fix` for T4 and T9 first, `feat` for T8
second (additive).

---

## 8. Consumer impact and migration

Ordering (owner's split): **WP-L07 merges first; WP-B06 moves the bot's pin to WP-L07's merge commit; then near moves
its bot pin to WP-B06's merge, and rumble moves its librumble pin to WP-L07's merge.** In practice WP-B06's adaptation is
written against WP-L07's head commit before the merge (T12 needs it). The merge commit's tree equals the tested head's
only when the head already contains `main` (header, "Keeping the base current"); WP-B06 therefore pins the merge
commit in its last commit and reruns its gate there, and reruns its column-C checks if the tree differs from the one
it tested (WP-B06 §8.1). No consumer merges while its pin points to a branch-only commit.

### 8.1 librumble-bot (WP-B06 does it; listed here so the plan is checked against real uses)

| Change | Sites at `9591402` | Migration |
| --- | --- | --- |
| `Credentials` | `bot/src/connect.rs:481-521` (`CredentialsGuard`, literal at `:493`), `bot/src/io/mod.rs:23`, `examples/conformance_setup.rs:68`, `tests/conformance.rs:141`, `tests/scenarios/mod.rs:285, 304`; bot-repository sites in the fake: `fake/selftest_users.rs:147, 328`, `fake/selftest.rs:29, 154, 192` | `Credentials::new(name).with_password(Zeroizing::new(secret.expose().to_owned()))`; `CredentialsGuard` removed in the pin-move commit (its fields become private here, so it cannot compile after the move; WP-B06 MN-6) |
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

### 8.2 rumble (its coordinator adapts it, WP-R03 Part 2)

| Change | Sites at `c882f78` | Migration |
| --- | --- | --- |
| `Credentials` | `net/bridge.rs:1064-1065`, test `:1991-1992` | `Credentials::new(params.username).with_password(..)` when `params.password` is `Some`; `ConnectParams::password` can become `Option<Zeroizing<String>>` (rumble's own `CLAUDE.md` asks for zeroizing secrets) |
| `HandshakeError::Rejected` | `net/bridge.rs:1128-1146`, test `:1996` | match `reject.kind` (`RejectKind::InvalidUsername` …) instead of `RejectType::try_from(reject.r#type)`; fallback `reject.reason`; test builds `Reject::new(RejectKind::WrongServerPassword, ..)`; add a wildcard (non-exhaustive) |
| `crypt_setup` | `net/bridge.rs:1192` (`Zeroizing::new(outcome.crypt_setup.take())`), `:1520-1525`, fake `:2331` (`Message::CryptSetup(reply)` then field reads), `net/voice.rs:636, 1127-1130` | compiles as is for the `Zeroizing` wrapper (the type implements `Zeroize`), which can be dropped; field reads become `reply.client_nonce()`; `VoicePath::apply_crypt_setup_update(&SecretCryptSetup)` |
| `VoiceSession::new` in tests | `net/voice.rs:1215, 1375, 1441, 1464, 2191, 2581` | `&SecretCryptSetup::from(prost_setup)` |
| `Encoder::new(u8, ..)` | 17 sites; production `net/voice.rs:633` (`channels as u8`) | `Channels::Mono`/`Stereo` |
| `preset()` no longer returns `Result` | `net/voice.rs:1787, 1932` (`encoder.preset().unwrap()`, R7-10) | `encoder.preset()` |
| `on_udp_ping_sent(now)` | `net/voice.rs:1023` | `on_udp_ping_sent()` |
| `HandshakeOutcome` literals | `net/voice.rs:1259, 1353, 1420, 2133` (tests) | `default()` then assign |
| `VoiceSessionError`/`DecryptError` | `net/voice.rs:1093-1116` | compiles (wildcards present); `TooLong` falls into `Decrypt(_)` → not decrypted, as wanted; `ResyncRule::observe_datagram` may replace the datagram match (not the tunnel one, `:1093-1096`) |
| Handshake limits, session check | test `net/bridge.rs:2664` sends `ServerSync::default()` (`drive_connection_reports_disconnect_with_a_reason_on_stream_error`) and unwraps `Connection::from_stream` | add `session: Some(..)` (R7-03; rev. 1 said "breaks none", which was false); the other fakes send a session (`net/bridge.rs:2215`); the default limits apply |
| Exact-read functions | ≈100 sites in fakes | unchanged (D-11 (A)) |
| `DecodeChannels` | comment only (`net/voice.rs:56`) | update the comment |
| Feature flags | default features | unchanged (`rustls`, `legacy-udp`) |

The pin move also brings WP-L07 behaviour: oversize datagrams refused (rumble already reads into 2048-byte buffers,
`net/bridge.rs` per WP-L06 §2.3), a server whose state before `ServerSync` passes 65 536 distinct channels or users or
about 16 MiB (estimated) refused.

### 8.3 near

near does not depend on librumble directly (`git grep mumble_client` in `near/crates` finds only a test name,
`near-clients/src/client/tests.rs:908`, on `main` and on WP-N31's branch head `4c8207b`). The bot's WP-B06 removes the librumble re-exports from its API (bot M4), so near's migration is
the bot's (WP-B06 §8.3, which also lists WP-N31's connectors). near reaches `SecretCryptSetup` only through the bot fake's
internals (`mumble_bot_fake::FakeServer`), which WP-B06 adapts; near's tests construct no `Message`. After WP-B06, near's `Cargo.lock` still contains `mumble-client` through the
bot; `cargo deny` there sees no new package (none is added here).

---

## 9. Release and version

- The workspace has **no release tag** (`git tag` is empty). With commit-versioning's rules the version counts from
  `0.0.0`; the script counts five breaking commits in the history (among them `build(deps)!`, `feat(connection)!`,
  `refactor(limits)!`, `fix(mumble-crypto)!`), and without a tag every `!` after the first adds nothing. Computed:
  `1.1.79` on `8784018` and on `27e057e`, `1.1.83` on `073fd70`, the head of `main` when this revision was written
  (`next_version.py`, verified by the adversary, R7-11). Without a tag, WP-L07's `!` commits do **not** move the major.
- **Tag (D-10 (A), rev. 2).** The owner tags the **head of `main` at the time of tagging**, with the version computed
  there (`v1.1.83` on `073fd70` if nothing lands first), not an older commit: PR #13 is part of wave 1 in substance,
  and tagging `8784018` would leave it out. Through a release workflow or by hand (commit-versioning: tag, never a
  version edit). After that tag, WP-L07's merge computes to **`v2.1.<patches>`**, not `2.0.x`: the major moves once
  (one or more `!`), and the minor then moves once because WP-L07 contains a plain `feat` (`feat(voice): classify
  decode results for the resync rule`, T8). Tag it after T13 and after WP-B06 is green against it; the number is
  recomputed at that moment.
- The `0.1.0` in the crates' manifests is not the release version and is not edited (the consumers' git dependencies
  name `version = "0.1.0"`; changing it would break their manifests for nothing). Noted as a deviation from near's
  "`0.0.0`" rule, which this repository does not state; D-10 asks whether to align it in a later, separate commit.

---

## 10. Interactions and what stays out

### 10.1 A1 (shared server-state model)

- A1 would add a reducer over `ChannelState`/`UserState`. This WP's `HandshakeLimits` bound the input of any reducer
  during the handshake, and `HandshakeOutcome` being `#[non_exhaustive]` lets A1 add a reduced snapshot to it without
  another breaking release.
- The rule of §3.3 (own types only where secrets or interpretation) is the default A1 would revisit: a reducer with typed
  ids is "interpretation", so A1 would own its types. Nothing here forecloses that.

### 10.2 Considered and left out (additive, so not worth the breaking release)

| Item | Why not here |
| --- | --- |
| W4 frame length with each message | additive as `ConnectionReader::last_frame_len()`; the `Event::Message` shape need not change |
| W5 wait for the first `ServerConfig` | additive `ConnectionOptions` flag + `HandshakeOutcome` field (non-exhaustive after T6) |
| A3 adaptive frame limit | behaviour of `Connection`; additive option |
| A4 `PermissionDenied` kinds | additive method, or an own type in `Message` (breaking): D-14 |
| F-R1-10g / F-B05-3 verifier helpers | additive in `tls` |
| W3 `peek_audio_sender` | additive |
| F-R1-8 lints / F-R1-13 comments | owner rows; D-15 |

---

## 11. Register rows (T13)

Closed by this WP: F-R1-3, F-R1-4, F-R1-4b (with the residuals of F-L07-2), F-R1-4c, F-R1-6, F-R1-7, F-R1-15, F-R1-16,
F-R1-17 (with the rule of §3.3), F-R1-1b, F-R1-1c; F-R1-A4 amended (the `Reject` half closed, `PermissionDenied`
open). New rows:

- **F-L07-1** (`deferred`, reopened by `mumble-server`): a decoded `Message::Authenticate` keeps the password and tokens
  in plain `String`s; written exception of the D-2 rule (R7-08).
- **F-L07-2** (`accepted`, known limits): the copies of `CryptSetup` key material that are not wiped, as listed in
  §3.3 (rustls buffers; exact-read functions; a repeated `bytes` field in one payload; stack copies; consumer copies;
  swap).
- **F-L07-3** (`accepted`): one frame being decoded is outside the handshake byte estimate; decoding can amplify it up to
  about 16 times (§3.4). Belongs with A3 (adaptive frame limit).

New rows if the owner declines an option: D-7 (B) upstream's own-user check; D-12 (B) the `mumble-server` crate. In
librumble-bot's register, F-R1-W1 is closed by WP-B06 when it drops `CredentialsGuard`.

---

## 12. Decisions for the owner

Each item: options, recommendation. No new package is proposed by this WP; D-16 (B) would add a direct dependency edge
to a crate the workspace already uses. Rev. 2 changes the recommendation or the content of D-2, D-4, D-7, D-10 and adds
D-16; the others are as in rev. 1, re-read against the review's positions (all of which agreed).

### D-1 — One breaking release, scope as in §1
- (A) **Recommended:** everything in §1 "In scope", nothing from §10.2.
- (B) (A) plus selected items of §10.2 (named by the owner).
- (C) Split again (e.g. L3/L4 first): two pin moves for each consumer, against the owner's "one release".

### D-2 — Generated protocol types in the public API (review 17)
- (A) **Recommended:** own types only where a value **received by a client** carries a secret, or needs interpretation
  (`SecretCryptSetup`, `Reject`); the rest stays prost by a written rule, with the written exception of a decoded
  `Authenticate` (only a server receives it; F-L07-1). `SecretCryptSetup` has a send path (`as_proto`).
- (A2) (A) and also a public `SecretAuthenticate` in `Message::Authenticate` now: the rule then has no exception, at
  the cost of one more own type and one more change in every fake that reads a client's `Authenticate` (the bot fake's
  `selftest*.rs`, rumble's fakes) for a case no client meets.
- (B) Own types for the whole `Message` catalog (≈27 types): every consumer match changes; it duplicates what A1 would
  design; months of churn for no secret or bug fixed.
- (C) Prost everywhere, `Drop` on the prost `CryptSetup`: breaks struct-update syntax in librumble, the bot and every
  server-side fake (E0509); outgoing messages would wipe too, harmlessly.

### D-3 — The username in `Credentials`
- (A) **Recommended:** plain `String` (not a secret; Murmur shows it to everyone).
- (B) `Zeroizing<String>` as well (the bot wipes it today; costs nothing; but a getter returning `&str` of a "secret"
  sends a mixed message).

### D-4 — Default handshake limits (rev. 2)
- (A) **Recommended:** 65 536 distinct channels, 65 536 distinct users, **16 MiB** of estimated decoded state (§3.4:
  about 35 000-47 000 users fit; a default Murmur needs about 0.6 MiB; 16 MiB is the bot's `inbound_bytes` default).
- (B) 8 MiB of estimated state, same counts: half the exposure per hostile connection, admits about 17 000-23 000
  users, still about 13 times a default Murmur.
- (C) Rev. 1's 32 MiB of **wire** bytes: withdrawn; the wire size undercounts the memory by up to about 16 times
  (R7-02).
- (D) No default limit (opt-in): keeps today's exposure for callers who do not configure it.

### D-5 — Exhaustiveness rule (§3.5)
- (A) **Recommended:** errors and kinds `#[non_exhaustive]`; protocol catalogs, voice events and transport changes
  exhaustive with a rustdoc line. Tested with one `compile_fail,E0004` doc test per enum.
- (B) Everything public `#[non_exhaustive]`: consumers lose the compiler's help when a message or event is added.

### D-6 — The datagram limit before decryption (F-R1-1c)
- (A) 1024, as the official client (`ServerHandler.cpp:236-247`): also drops Murmur's own 1025-1028-byte datagrams.
- (B) **Recommended:** 1028, the largest datagram a conforming Murmur sends (`Server.cpp:1096-1133`); deviation from the
  official client, written in the rustdoc, next to `MAX_PACKET_LEN` (what this client sends).

### D-7 — `ServerSync` without a session
- (A) **Recommended:** `HandshakeError::MissingSession` when the field is absent; `Some(0)` passes as today. Six test
  sites in the three repositories add a session (§3.7).
- (B) Upstream's full rule: refuse when no `UserState` for that session arrived before `ServerSync`. Breaks dozens of
  consumer test fakes; a later, separate change if wanted.
- (C) Keep `0` (today).

### D-8 — `HandshakeOutcome` non-exhaustive
- (A) **Recommended:** yes; 13 test sites in the consumers change from a literal to `default()` + assignments.
- (B) No: every future field (W5, A1) is another breaking release.

### D-9 — The prost `CryptSetup`
- (A) **Recommended:** stays `Zeroize`-only (no `Drop`); it is only built by senders and fakes after this WP.
- (B) Also `Drop`: breaks struct-update syntax in librumble (`src/voice.rs:342`), the bot (`bot/src/io/writer.rs:408`,
  `bot/src/voice/task.rs:1439`) and fakes, for buffers that hold no key.

### D-10 — Version tag (rev. 2)
- (A) **Recommended:** before WP-L07 merges, tag the head of `main` at that moment with the version computed there
  (`v1.1.83` on `073fd70` if nothing lands first); WP-L07's merge then computes to `v2.1.x` (one major for the `!`
  commits, one minor for the plain `feat` of T8); tag it once WP-B06 is green against it. Same pattern in
  librumble-bot (WP-B06 §9).
- (B) No tag now: WP-L07's release is still `1.x`; the "major" is visible only in the commit types.
- Separately: the manifests' `0.1.0` stays (consumers name it); aligning it to `0.0.0` would be its own coordinated
  change, not recommended now.

### D-11 — Exact-read frame functions (review 16)
- (A) **Recommended:** keep `tcp::read_frame`/`write_frame`, `message::read_message`/`write_message`, documented for
  peers, servers and fakes, and documented as not wiping (§3.3); ≈120 consumer test sites depend on them.
- (B) `#[doc(hidden)]`: hides an API that two consumers use on purpose.
- (C) Move them to a `peer` module or behind a feature: churn in every fake for a rename.

### D-12 — The `mumble-server` crate
- (A) **Recommended:** drop the `server` feature of `mumble-client`; keep the empty crate as a reserved workspace member
  (README names it).
- (B) Also delete the crate (re-create it when a server is planned).

### D-13 — One implementer or two lanes
- (A) **Recommended:** one implementer in order (§7); WP-B06's bot-only tasks run in parallel in the other repository.
- (B) Two lanes after T1 (both compile slots, plus WP-B06: over the "at most two agents compile" rule).

### D-14 — `PermissionDenied` (the other half of F-R1-A4)
- (A) **Recommended:** not in this wave (additive method later; the bot already types it, `bot/src/command.rs`).
- (B) An own `PermissionDenied` type in `Message` now (a second own type in the catalog, against D-2 (A)'s narrowness).

### D-15 — Lints and comments (F-R1-8, F-R1-13)
- (A) **Recommended:** not in this wave; they change no API (a lints table with `missing_docs = "warn"` would need 197
  doc items first). A separate small package after the release.
- (B) In this wave.

### D-16 — Comparing two `SecretCryptSetup` values (new in rev. 2, R7-13)
`PartialEq` exists so that `Message: PartialEq` keeps compiling for tests that compare messages; no code path compares
keys where timing matters (the key is the server's, sent to this client inside TLS). Rev. 1's hand-written
"length-then-xor-fold" is withdrawn: the compiler gives no constant-time guarantee for it.
- (A) **Recommended:** the comparison `Zeroizing<CryptSetup>` derives (`zeroize/src/lib.rs:582`), documented in the
  rustdoc as **not constant-time**, as `CertificatePin::matches` is documented (`src/tls.rs:325-329`). No dependency
  change.
- (B) `subtle::ConstantTimeEq` over the three fields: `subtle` 2.6.1 becomes a **direct dependency of `mumble-client`**.
  It is already in the workspace and in `Cargo.lock` as a dependency of `mumble-crypto` (`crates/mumble-crypto/Cargo.toml:12`,
  used for the OCB2 tag check, `src/lib.rs:16`), so no new package, licence (BSD-3-Clause) or musl question; a new
  edge, and an ADR row. Worth it only if the owner wants every comparison of key material constant-time by rule.

---

## 13. Response to review (Risposte alla revisione, rev. 2)

The review is `porting/plans/WP-L07-review-fixes-wave-2.review.md` (`fbd3b4c`, `bccfcac`). Every finding is adopted;
where the plan does something other than the review's first option, the reason is given.

| Finding | Answer | Where |
| --- | --- | --- |
| R7-01 `SecretCryptSetup` cannot be encoded | **Adopted.** `as_proto(&self) -> &CryptSetup` (a borrow; the accessors already expose the bytes), chosen over an `OutgoingMessage` impl because the fake encodes through `write_message`, which takes `M: prost::Message`. The bot fake's three sites are named; "fakes unchanged" withdrawn | §3.3 "A send path", §8.1 "Fakes", L4-1 |
| R7-02 the memory bound is wrong by about 10× | **Adopted.** The byte bound counts a decoded-size estimate (`size_of` plus buffer capacities, `retained_size`), not wire bytes; the default falls from 32 MiB of wire bytes to 16 MiB estimated (D-4, with 8 MiB as (B) and the reasons); the rustdoc states the real worst case (`2 × max_state_bytes`, the id sets, one frame being decoded); an amplifying-payload test (L6-8) and a completeness test (L6-9). The transient amplification of one frame is a known limit (F-L07-3) | §3.4, D-4, L6-8, L6-9, §11 |
| R7-03 D-7 (A) breaks or silently changes six tests | **Adopted.** The six sites are listed, the bot test gets a session so it keeps testing the close before `ServerConfig`, librumble's four are adapted in T10. `Some(0)`: decided not to treat it as missing (upstream's rule is "no user with that session"; a 0-only rule has no source); (B) remains the faithful option | §3.7, §8.1, §8.2, D-7 |
| R7-04 the wiping tests cannot fail on their mutants | **Adopted**, both halves. The field is `Zeroizing<CryptSetup>` (no hand-written `Drop` to delete); compile-time `ZeroizeOnDrop` assertions on the fields of `SecretCryptSetup` and `Credentials`; the vacuous `needs_drop` assertions and the drop counter are gone; one scanning-allocator test in its own binary covers the run-time property, with a positive control so that a broken scanner fails rather than passes | §3.3, L3-2, L4-2, L4-3, L4-4 |
| R7-05 the frame-reader wipe is not unconditional | **Adopted.** Case 1 (split frame and `BytesMut::reserve`) is fixed with `grow_wiping`; the large branch's remainder is zeroed too (a case the review did not name). Case 2 (exact-read `read_to_end`) and case 3 (a repeated `bytes` field) are documented residuals with the reasons, together with rustls's buffers, stack copies, consumer copies and swap (F-L07-2); the word "unconditional" is withdrawn. Case 2 is not fixed because the exact-read functions are not the client's path (D-11). The `unsafe` accessor of rev. 1's L4-4 is gone; L4-4 is the scanning allocator fed by a trickle | §3.3, L4-4, §11 |
| R7-06 stale base; "same tree" is false | **Adopted, by merge rather than rebase.** The branch is pushed and reviewed, so `073fd70` was merged (`2f21c0f`), not rebased. The "same tree" argument is withdrawn everywhere and replaced by the rule in the header: merge `main` before T12 and again if it moves, rerun the gate and (for column-C files) the consumer check and conformance, and merge the pull request only when its head contains `main`. T2 and T11 list `tls.rs`, `connect.rs`, `connection.rs`; T11 says which `perform_handshake` tests move and which are deleted | header, §3.1, §7 (T2, T11, T12), §8 |
| R7-07 `set_preset` also drops the sample rate and `Auto`/`Max` | **Adopted.** The configured sample rate and bitrate are cached and reapplied; L15-2 has a 16 kHz case and an `Auto` case (through a `#[cfg(test)]` record of the applied bitrate, because libopus reports `Auto` and a fixed value alike) | §3.7, L15-2, T9 |
| R7-08 D-2's rule versus `Message::Authenticate` | **Adopted** as a written exception (only a server decodes `Authenticate`), with register row F-L07-1; wrapping it now is offered as D-2 (A2) | §3.3, D-2, §11 |
| R7-09 one `compile_fail` block cannot detect one missing attribute | **Adopted.** One `compile_fail,E0004` doc test per enum; the `legacy-udp` ones behind the feature | L7-1, T1 |
| R7-10 migration tables miss sites | **Adopted.** `packet_channels` sites in the bot, `preset().unwrap()` in rumble, the fake's `selftest*.rs` labelled as bot-repository sites | §8.1, §8.2 |
| R7-11 version arithmetic and tag target | **Adopted.** Tag the head of `main` at tagging time (`v1.1.83` on `073fd70` now); WP-L07 is `2.1.x` | §9, D-10 |
| R7-12 wrong WP-B06 task | **Adopted.** T12 depends on WP-B06 T11 | §7 |
| R7-13 hand-written constant-time `PartialEq` | **Adopted.** Withdrawn; D-16 offers the derived comparison documented as not constant-time (recommended) or `subtle` as a direct dependency (verified: `subtle = "2.6.1"` in `crates/mumble-crypto/Cargo.toml:12`, used in `crates/mumble-crypto/src/lib.rs:16`; BSD-3-Clause; already in the lock) | §3.3, §5, D-16 |
| R7-14 `observe` easy to misuse; two "max packet" constants | **Adopted.** `observe_datagram`; the two rustdocs say which direction each constant bounds; the tunnel row says nothing changes | §3.6 |
| R7-15 `is_configuration` is retry policy | **Adopted.** It stays in the bot | §3.8, §4 |
| R7-16 L6-2 and L4-6 under-specified | **Adopted.** L6-2 observes the refusal before `ServerSync` (the fake never sends it); the unobservable "check after push" mutant is dropped with the reason. L4-6 is replaced: the partial-decode wipe is structural (decode into the wrapper) and covered by L4-4; the new L4-6 tests that a malformed `CryptSetup` is not repaired | §6 |
| R7-17 counting messages rejects linked-channel servers | **Adopted, option (a).** Distinct ids per kind; fields renamed `max_channels`/`max_users`, variants `Channels`/`Users`; a state without an id counts as a new entity (reasons in §3.4: never refuses a conforming server, cannot bypass the cap, changes nothing the bot sees today); the four tests the review lists (L6-4..L6-7); the conformance step with a linked pair at the exact cap is WP-B06's (its §6.2), with L6-4 as the stand-in if `conformance_setup` cannot create the link. §2.2's row corrected | §2.2, §3.4, §6 |

**Positions on the decisions.** The review's positions are taken over: D-4 (distinct ids, estimated bytes, 8-16 MiB:
16 MiB chosen with the reasons, 8 MiB offered), D-6 with the reconciled constants, D-7 with the corrected site list
and a decision on `Some(0)`, D-10 with the new tag target and `2.1.x`. D-12 stays (A): the review is neutral, and
keeping the empty crate costs nothing while the README names it.

---

## 14. Owner decisions (2026-12-12)

All of §12 as recommended in rev. 2, recorded in ADR-0063, with these points:

- **D-16 (A):** a plain comparison of `SecretCryptSetup` values (the one `Zeroizing` derives), documented as not
  constant-time; no `subtle` in `mumble-client`.
- **D-4:** the handshake limits are 65,536 distinct channels, 65,536 distinct users and 16 MiB of estimated decoded
  state.
- **D-7 (A):** `ServerSync` without a session is an error; `Some(0)` stays valid.
- **D-6 (B):** datagrams over 1028 bytes are dropped before decryption.
- **D-10 (A):** the version tags are placed by the owner on the current heads of `main` (librumble `v1.1.83` at
  `073fd70`); the tag push is blocked in the agent environment, so the implementer creates no tag.
