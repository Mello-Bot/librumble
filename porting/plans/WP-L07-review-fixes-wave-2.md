# WP-L07 — librumble: review fixes, wave 2 (one breaking release)

**Status:** Draft, rev. 1 (2026-12-12), for the adversarial review and then the owner. Nothing here is decided until
the owner answers §12 and an ADR records it (T0).
**Target repository:** `librumble`, worktree `/home/user/librumble-wp-l07`, branch
`claude/vibrant-planck-m2scxi-wp-l07`, base `origin/main` at `8784018` (WP-L06 merged as `27e057e`, plus the register
rows of rumble's WP-R03). Crates: `mumble-client` (almost everything), `mumble-proto` (build attribute only, D-9),
`mumble-server` (feature edge, D-12). `mumble-crypto` is not touched.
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
**In flight next to it:** worktree `/home/user/librumble-pin-docs` (branch `claude/vibrant-planck-m2scxi-pin-docs`),
request R4 of near's WP-N31 (rustdoc of what a pin bypasses, `tls.rs`). This plan does not touch `tls.rs` except
where §3.3 says; whichever merges second rebases (rustdoc only, no semantic conflict).

## Citation conventions

| Prefix | Revision |
| --- | --- |
| `src/…` | librumble `8784018`, `crates/mumble-client/src/` |
| `proto/…`, `server/…` | librumble `8784018`, `crates/mumble-proto/`, `crates/mumble-server/` |
| `bot/…` | `librumble-bot` `9591402` (WP-B05 merged, pin `27e057e`); `bot/src/` = `crates/mumble-bot/src/`, `fake/` = `crates/mumble-bot-fake/src/` |
| `rumble/…` | `rumble` `origin/main` `c882f78` (pin `27e057e`); `net/` = `crates/rumble/src/net/` |
| `near/…` | `near` `origin/main` `1e50bf7`, `crates/near-mumble/src/` (pin of the bot `4175b21`) |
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
| L1c | F-R1-1c, ADR-0058 D-8 | `DecryptError::TooLong`: a datagram above the limit (D-6) is refused before decryption; `ResyncRule::observe` classifies a decode result | breaking + additive |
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

### 2.1 librumble at `8784018`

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
| Handshake state | Murmur sends one `ChannelState` per channel and one `UserState` per user before `ServerSync`; its defaults: `users` 1000 (`upstream:src/murmur/Meta.cpp:101, 332`) | as cited |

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
| `src/handshake.rs` | L3 `Credentials`; L6 limits and counting; L15 session check; L15/L17 `Reject`, `RejectKind`; `HandshakeError` variants; HO; removal of `perform_handshake` and `ExactSource` |
| `src/message.rs` | L4 `SecretCryptSetup`, `Message::CryptSetup`; decode path and repair path wipe; L7 |
| `src/tcp.rs` | L4b wiping of `CryptSetup` frames in `FrameReader::try_decode` and in `read_frame`; L7 `FramingError` |
| `src/connection.rs` | L6 `ConnectionOptions::with_handshake_limits`; L7 `SendError`; rustdoc of `Message`/`Event` exhaustiveness |
| `src/voice.rs` | L4 `VoiceSession::{new, apply_crypt_setup_update}` over `SecretCryptSetup`, `classify_crypt_setup` folded into `SecretCryptSetup::classify`; L1c tunnel and datagram limits, `ResyncRule::observe`; L15 `DecodeChannels` → `codec::Channels`; L7 |
| `src/voice_crypto.rs` | L1c `DecryptError::TooLong`, the check; L7 |
| `src/codec.rs` | L15 `Channels`, cached getters, `Vbr`, `PhaseInversion`; L15f; L7 |
| `src/transport.rs` | L15 `on_udp_ping_sent(&mut self)` |
| `src/udp.rs`, `src/udp/legacy.rs` | L16 remove `UdpFallbackPolicy`; L1b `VarintError`; L7 |
| `src/ping.rs` | L16 remove `send_ping` |
| `src/lib.rs` | test fixtures (`credentials()`) |
| `crates/mumble-client/Cargo.toml` | L16 features `openssl`, `server` removed; `mumble-server` dependency removed |
| `examples/{l02_check, l03_check, live_compat}.rs` | migrate to the new `Credentials` (and `Reject`) |
| `tests/alloc_free_voice.rs`, `tests/transport_timeline.rs` | migrate (`SecretCryptSetup`, `Channels`, `on_udp_ping_sent`) |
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

**Rule (D-2 (A), recommended).** The public API keeps the generated `mumble_proto` types as the message catalog (they are
the protocol, version-locked in the same workspace, and re-exported as `mumble_client::mumble_proto`), **except** where
the library adds meaning or where a value carries a secret: there the library owns the type, converts at the module
boundary and documents the rule in the crate docs and in `Message`'s rustdoc. In this wave that means two types:
`SecretCryptSetup` (secret) and `Reject` (interpretation, §3.8). The outgoing `CryptSetup` builders keep the prost type:
they carry no key (an empty request, or this client's encrypt nonce, which travels inside TLS and is not secret for OCB2;
WP-R03 §1.6 reached the same conclusion).

```rust
// src/message.rs (re-exported from `voice` for discoverability)
/// A `CryptSetup` message received from the server: the OCB2 key and nonces, or a nonce resync.
///
/// Wiped when dropped (and each clone on its own drop). `Debug` prints which fields are present, never their bytes; no
/// `Display`. `PartialEq` compares in constant time over the bytes (for tests that compare messages).
#[derive(Clone, Default)]
pub struct SecretCryptSetup(mumble_proto::tcp::CryptSetup);   // private field

impl SecretCryptSetup {
    pub fn key(&self) -> Option<&[u8]>;
    pub fn client_nonce(&self) -> Option<&[u8]>;
    pub fn server_nonce(&self) -> Option<&[u8]>;
    /// The three shapes of upstream's handler (`Messages.cpp:1082-1098`), as `classify_crypt_setup` today.
    pub fn classify(&self) -> Result<CryptSetupUpdate, CryptSetupFieldLengthError>;
}
impl From<mumble_proto::tcp::CryptSetup> for SecretCryptSetup { /* takes ownership; for fakes and tests */ }
impl Zeroize for SecretCryptSetup { /* wipes the three buffers */ }
impl Drop for SecretCryptSetup { fn drop(&mut self) { self.zeroize() } }
impl ZeroizeOnDrop for SecretCryptSetup {}
impl PartialEq for SecretCryptSetup { /* length-then-xor-fold over present fields */ }
impl Eq for SecretCryptSetup {}
impl fmt::Debug for SecretCryptSetup { /* "SecretCryptSetup { key: present, client_nonce: absent, .. }" */ }
```

- **`Drop` sits on the payload, not on the containers.** `Message`, `Event` and `HandshakeOutcome` get no `Drop`, so
  `match` arms that move a payload out and `outcome.channel_states` moves keep compiling; the secret wipes itself
  wherever it goes. This is what wave 1 could not do without breaking the prost type's struct-update syntax
  (ADR-0058 D-9): the prost `CryptSetup` stays `Zeroize`-only (D-9 (A)), and the server-side and test code that builds
  it with `..Default::default()` (`src/voice.rs:342`, `bot/src/io/writer.rs:408`, `bot/src/voice/task.rs:1439`) is
  unaffected.
- `Zeroize` is implemented so that a consumer's existing `Zeroizing<Option<SecretCryptSetup>>` or `.zeroize()` keeps
  compiling (rumble `net/bridge.rs:1192`); it becomes redundant, which the migration notes say.
- **Changed signatures:** `Message::CryptSetup(SecretCryptSetup)`; `HandshakeOutcome::crypt_setup:
  Option<SecretCryptSetup>`; `VoiceSession::new(crypt_setup: &SecretCryptSetup, server_version, encoder)`;
  `VoiceSession::apply_crypt_setup_update(&mut self, msg: &SecretCryptSetup)`. `classify_crypt_setup` is removed
  (folded into `SecretCryptSetup::classify`; no consumer calls it, §8).
- **F-R1-4c** is closed by construction: overwriting `outcome.crypt_setup` drops the old `SecretCryptSetup`, which
  wipes. A test pins it (§6, row L4-3).
- **Decode path.** `message::decode_frame` decodes type 15 into `Zeroizing<CryptSetup>` with `merge`, so a payload that
  fails to decode half-way is wiped too, then moves the buffers into `SecretCryptSetup` with `std::mem::take` (no copy).
  The lenient repair path copies too: a type-15 payload that fails the strict decode is rebuilt by
  `lenient::repair` into a fresh `Vec<u8>` (`src/message.rs:186-191`, `src/lenient.rs:58` lists
  `MumbleProto.CryptSetup`) and that copy is dropped unwiped. `decode_repaired` holds the repaired buffer in a
  `Zeroizing<Vec<u8>>` for every type (it is short-lived; the cost is one wipe of a buffer that exists only on the rare
  repair path), so no type-specific branch is needed.
- **F-R1-4b, the frame reader.** In `FrameReader::try_decode` (`src/tcp.rs:345-372`), for `type_id == CryptSetup`:
  the payload is copied into a `Zeroizing<Vec<u8>>` and handed out as `Bytes::from_owner(zeroizing)` (bytes 1.12,
  `Bytes::from_owner<T: AsRef<[u8]> + Send + 'static>`; `Zeroizing<Vec<u8>>: AsRef<[u8]>` holds in zeroize 1.9.2), so
  the last `Bytes` clone to drop wipes it; and the consumed region of `buf` is overwritten with zeros before `advance`.
  The large-payload branch (> 64 KiB) cannot apply to a well-formed `CryptSetup` (three 16-byte fields); a frame of
  type 15 above 64 KiB is taken through the copy branch as well, so the wiping is unconditional. `tcp::read_frame`
  (exact reads) does the same for type 15. **Residual, documented:** rustls's plaintext buffers; stack copies of `Copy`
  arrays (zeroize's documented limit). `Bytes::from_owner` costs one extra allocation for the shared owner per
  `CryptSetup` frame (a handful per connection); voice and state frames are untouched.

### 3.4 L6 — bounded handshake state

```rust
// src/handshake.rs
/// Bounds on what the handshake collects before `ServerSync`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HandshakeLimits {
    /// `ChannelState` messages kept (default 65 536).
    pub max_channel_states: usize,
    /// `UserState` messages kept (default 65 536).
    pub max_user_states: usize,
    /// Sum of the frame payload sizes of the kept states (default 32 MiB).
    pub max_state_bytes: usize,
}
impl Default for HandshakeLimits { /* the defaults above, D-4 */ }
impl HandshakeLimits {
    #[must_use] pub fn with_max_channel_states(self, n: usize) -> Self;
    #[must_use] pub fn with_max_user_states(self, n: usize) -> Self;
    #[must_use] pub fn with_max_state_bytes(self, bytes: usize) -> Self;
}

/// Which bound of [`HandshakeLimits`] was passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HandshakeLimit {
    ChannelStates { limit: usize },
    UserStates { limit: usize },
    StateBytes { limit: usize },
}

// src/connection.rs
impl ConnectionOptions {
    /// Sets the bounds on the state the handshake collects (default [`HandshakeLimits::default`]).
    pub fn with_handshake_limits(self, limits: HandshakeLimits) -> Self;
}
pub struct ConnectionOptions { pub frame_limit, pub client_type, pub handshake_limits: HandshakeLimits }  // non_exhaustive already
```

- `collect_outcome` checks before each push; the byte count is the frame's payload length (the `BufferedSource` knows
  it: `next_message` returns `(Message, usize)` internally). Exceeding a bound returns
  `HandshakeError::LimitExceeded(HandshakeLimit)`; the connection is dropped by the caller (as for any handshake error).
- Counting messages, not distinct ids: a repeated `ChannelState` for the same id costs memory too, and Murmur sends one
  per entity (§2.2), so the count equals the entity count against a conforming server.
- Only `ChannelState` and `UserState` accumulate; `Version`, `CryptSetup`, `ServerConfig` overwrite one slot; other
  messages are dropped. So memory before `ServerSync` is bounded by `max_state_bytes` plus per-message overhead
  (`max_*_states × size_of::<ChannelState/UserState>()`), stated in the rustdoc.
- Murmur's default user limit is 1000 (§2.2); the bot's `ResourceLimits::max_users`/`max_channels` default to 65 536
  (`bot/src/config.rs:297-300`). The library defaults match the bot so the bot can pass its own values (WP-B06).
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

`ResyncRule` gains the classification, so consumers stop re-deriving it:

```rust
// src/voice.rs
impl ResyncRule {
    /// Applies the outcome of one UDP datagram's decode to the rule and returns whether to send
    /// `build_resync_request()` now. `Ok(_)` and errors after successful authentication count as decrypted;
    /// `Decrypt(Rejected)` is a failure; `Decrypt(TooShort | TooLong)` count as neither (dropped before decryption,
    /// as the official client does). Tunnelled packets are never passed here.
    pub fn observe<T>(&mut self, result: &Result<T, VoiceSessionError>, now: Instant) -> bool;
}
```

`on_decrypted`/`on_decrypt_failure` stay (for consumers with their own match). The migration note warns that a
wildcard arm counting "any other error" as decrypted (`bot/src/voice/task.rs:574`) would count `TooLong` as good; the
bot moves to `observe` (WP-B06). rumble's match already treats every `Decrypt(_)` as not decrypted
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
- **L15f.** `set_preset` rebuilds the encoder and reapplies the bitrate, the VBR and the phase-inversion settings from
  the cached values (today only the bitrate, `src/codec.rs:243-246`). Not reached by the consumers today (the bot sets
  CBR and never changes the preset, `bot/src/voice/mod.rs:296-303`; rumble changes the preset but never VBR), but it is
  wrong for any caller that does both. `fix(codec)`.
- **`on_udp_ping_sent(&mut self)`**: the unused `_now` is dropped (`src/transport.rs:377`).
- **`ServerSync` without `session`** (D-7 (A)): `HandshakeError::MissingSession`. Upstream disconnects with "protocol
  violation" when no user matches the session (§2.2), so an absent session (read as 0, which Murmur never assigns) ends
  the handshake there too, through the user lookup. (B), upstream's full check (no `UserState` with that session before
  `ServerSync`), is the established rule but breaks dozens of consumer fakes that send `ServerSync` alone
  (`rumble/net/bridge.rs:2212-2217` and its siblings); offered, not recommended for this wave.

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
impl RejectKind {
    /// Whether retrying cannot succeed before the configuration or the server changes.
    pub fn is_configuration(self) -> bool;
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

- Lifted from the bot (`bot/src/connect.rs:63-143`, `RejectKind`, its `Display`, `from_raw` and `is_configuration`), which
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
| `Message::CryptSetup(CryptSetup)` | `Message::CryptSetup(SecretCryptSetup)`; read `key()`, `client_nonce()`, `server_nonce()` |
| `VoiceSession::new(&CryptSetup, ..)` | `VoiceSession::new(&SecretCryptSetup, ..)`; from a prost value: `&SecretCryptSetup::from(setup)` |
| `VoiceSession::apply_crypt_setup_update(&CryptSetup)` | `(&SecretCryptSetup)` |
| `voice::classify_crypt_setup(&CryptSetup)` | `SecretCryptSetup::classify(&self)` |
| `HandshakeError::Rejected(mumble_proto::tcp::Reject)` | `Rejected(Reject { kind: RejectKind, reason })`; plus `LimitExceeded(HandshakeLimit)`, `MissingSession`; `#[non_exhaustive]` |
| `ConnectionOptions` | additive: `handshake_limits` field, `with_handshake_limits` |
| error enums listed in §3.5 | `#[non_exhaustive]`: add a wildcard arm |
| `DecryptError::{TooShort, Rejected}` | `+ TooLong` (`#[non_exhaustive]`); additive `ResyncRule::observe` |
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
limits fails; datagrams above `MAX_DATAGRAM_LEN` are `Decrypt(TooLong)`; `set_preset` keeps VBR and phase inversion.

---

## 5. Cryptographic primitives touched (RFC 7696)

| Primitive | Where | Change in this WP | Named in one place / carried by data / replacement |
| --- | --- | --- | --- |
| OCB2-AES-128 (voice) | `voice_crypto`, `mumble-crypto` | none to the primitive; the key's container (`SecretCryptSetup`) and a size check before decryption | Fixed by the Mumble protocol and chosen by the server (`CryptSetup`); `CryptOcb2` is the one place; a replacement is an upstream protocol change |
| SHA-256 certificate pins | `tls` | none | ADR-0058 (`PinAlgorithm`, `sha256:` prefix) |
| TLS (rustls, aws-lc-rs) | `tls` | none | ADR-0012, ADR-0058 |

`zeroize` is memory hygiene, not a primitive. No new dependency: `zeroize` (ADR-0058 D-10) and `bytes` are already direct
dependencies of `mumble-client`; `Bytes::from_owner` needs `bytes` ≥ 1.9, the lock has 1.12.2 and the manifest asks
for `1.12.2`.

---

## 6. Tests

All in-process, no real server. A test that proves a fix is first run against the unfixed code in a scratch copy with its
own `CARGO_TARGET_DIR` (LESSONS L9, L10, L16, L18), and the fail-before result goes in the commit body. Tests of new
API have no fail-before run; their mutants are listed instead (L22 practice of WP-L06).

| Row | Task | Test (module) | Proves | Fail-before / mutant |
| --- | --- | --- | --- | --- |
| L3-1 | T2 | `credentials_debug_prints_no_secret` (`handshake`) | `Debug` shows username and counts only | mutant: derive `Debug` |
| L3-2 | T2 | `credentials_wipe_on_drop` (`handshake`): `needs_drop::<Credentials>()`, and `Zeroizing` field types asserted through a `fn assert_zeroizing<T: ZeroizeOnDrop>()` helper on the field types | the secrets are in wiping buffers | mutant: `password: Option<String>` (does not compile the helper; recorded) |
| L3-3 | T2 | `authenticate_carries_password_and_tokens` (existing tests adapted) | the wire bytes are unchanged | — |
| L4-1 | T3 | `secret_crypt_setup_debug_is_redacted`, `..._classify_matches_upstream_shapes` (the three shapes and the length error, moved from `classify_crypt_setup`'s tests) | redaction, classification | mutant: classify by tuple pattern (second branch requiring `client_nonce` absent) |
| L4-2 | T3 | `secret_crypt_setup_zeroize_wipes_every_field` (in-place `zeroize()`, then accessors return empty) and `needs_drop` | wiping | mutant: no `Drop` impl |
| L4-3 | T3 | `a_second_crypt_setup_before_server_sync_replaces_the_first` (`handshake`, fake stream): the outcome holds the second; with a `#[cfg(test)]` drop counter on `SecretCryptSetup::drop`, the first was dropped (wiped) | F-R1-4c | fail-before: the counter test cannot exist on old code; mutant: `outcome.crypt_setup.get_or_insert(..)` (keeps the first) |
| L4-4 | T4 | `crypt_setup_frames_leave_no_plain_copy_in_the_reader` (`tcp`): feed `[ChannelState][CryptSetup][ChannelState]` into a `FrameReader`, decode all three, then search the reader's backing allocation for the key bytes through a `#[cfg(test)]` accessor (`FrameReader::backing_bytes_for_test`, reading `buf`'s allocation from its start, which `advance` does not free) | F-R1-4b in the reader | fail-before on old code: the key bytes are found; mutant: wipe skipped |
| L4-5 | T4 | `a_crypt_setup_payload_is_owned_by_a_wiping_buffer` (`tcp`): `Bytes` of a type-15 frame is not `is_unique`-convertible to `BytesMut` without copy (owner-backed) and other types keep the `copy_from_slice` path | the owner path is taken only for type 15 | mutant: owner path for every type (allocation test in `alloc_free_voice.rs` for tunnels catches it) |
| L4-6 | T3 | `decode_failure_of_a_crypt_setup_wipes_the_partial_message`: inspectable only through a `#[cfg(test)]` hook on the `Zeroizing` wrapper; if the hook is judged too intrusive, reviewed by reading (stated in the log) | the `merge` into `Zeroizing` | — |
| L6-1 | T5 | `handshake_stops_at_the_channel_state_limit`, `..._user_state_limit`, `..._byte_limit` (`connection`, duplex fake): `limit` states pass, `limit + 1` is `LimitExceeded(..)` | the bounds | fail-before: on old code the handshake completes with `limit + 1` states (written against the old API in the scratch copy with a counting assertion) |
| L6-2 | T5 | `a_limit_ends_the_handshake_without_buffering_the_rest`: the reader is not drained past the offending frame | no extra memory | mutant: check after push |
| L6-3 | T5 | `default_limits_admit_murmurs_largest_default_burst` (1000 users, a few hundred channels) | defaults do not refuse a normal server | mutant: default 0 |
| L7-1 | T6 | compile-only: a `#[cfg(test)]` module in each file asserting nothing at run time; the real check is the doc test `error_enums_are_non_exhaustive` (`lib.rs` rustdoc, `compile_fail` with an exhaustive `match` on each listed error from outside the crate) | `#[non_exhaustive]` present | mutant: attribute removed from one enum makes its `compile_fail` doc test compile, so it fails |
| L1b-1 | T7 | `a_ninth_negation_marker_is_too_many_markers`, `a_short_buffer_is_unexpected_eof` (`udp::legacy`) | distinct errors | fail-before: old code returns `UnexpectedEof` for both (the first asserts the distinct variant; adapted to the old type in the scratch copy it shows the conflation) |
| L1c-1 | T8 | `a_datagram_above_the_limit_is_too_long_and_changes_nothing` (`voice_crypto`): counters, nonce, history unchanged; `MAX_DATAGRAM_LEN` passes (if it authenticates), `+1` is `TooLong` | pre-decryption refusal | fail-before: old code decrypts (and fails authentication as `Rejected`, moving the resync clock) |
| L1c-2 | T8 | `resync_rule_observe_follows_the_contract` (`voice`, paused clock): `Ok`, `UnrecognizedPacket` → decrypted; `Rejected` → failure; `TooShort`, `TooLong` → neither | `observe` | mutants: `TooLong` as decrypted; `TooLong` as failure |
| L1c-3 | T8 | `alloc_free_voice.rs`: an oversize datagram allocates nothing | the check is before any buffer growth | mutant: check after `grow_by_replacement` |
| L15-1 | T9 | codec: `channels_round_trip`, `getters_read_the_configured_values`, `set_vbr_and_phase_inversion_are_read_back` | new codec API | mutants: getter returns default |
| L15-2 | T9 | `set_preset_keeps_vbr_and_phase_inversion` | L15f | fail-before: old `set_preset` resets VBR to on (query `get_vbr` after a CBR encoder's preset change) |
| L15-3 | T10 | `server_sync_without_session_is_missing_session` (`handshake`) | D-7 | fail-before: old code yields `session == 0` |
| L15-4 | T10 | `reject_is_typed_and_displayed_in_words`: every `RejectType` value and an unknown value; `Display` has no `{`/`}` | typed `Reject` | fail-before: old `Display` contains `Reject {` |
| L16-1 | T11 | `cargo check -p mumble-client --features server` fails (manual, in the log); `cargo tree -e features` shows no `mumble-server` edge | removal | — |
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
| T1 | L7: `#[non_exhaustive]` on the error enums of §3.5; rustdoc lines on the exhaustive ones; crate-doc rule; the `compile_fail` doc tests | all `src/*.rs` listed | L7-1 | `refactor!: mark the public error enums as non-exhaustive` | | T0 |
| T2 | L3 `Credentials`; test fixture, examples | `src/handshake.rs`, `src/lib.rs`, `examples/*.rs` | L3-1..3 | `feat(handshake)!: keep the credentials in wiping buffers behind a builder` | yes | T1 |
| T3 | L4 `SecretCryptSetup`; `Message`, `HandshakeOutcome`, `VoiceSession`; `classify_crypt_setup` folded; decode and repair paths wiped | `src/message.rs`, `src/handshake.rs`, `src/voice.rs`, `tests/alloc_free_voice.rs`, `tests/transport_timeline.rs` | L4-1..3, L4-6 | `feat(voice)!: carry received CryptSetup messages in a self-wiping type` | yes | T2 |
| T4 | L4b frame-reader wiping (`try_decode`, `read_frame`) | `src/tcp.rs` | L4-4, L4-5 | `fix(tcp): wipe the read-path copies of CryptSetup frames` | yes | T3 |
| T5 | L6 `HandshakeLimits`, `HandshakeLimit`, `with_handshake_limits`, the counting | `src/handshake.rs`, `src/connection.rs` | L6-1..3 | `feat(handshake)!: bound the state collected before ServerSync` | yes | T1 |
| T6 | HO `HandshakeOutcome` non-exhaustive; test literals rewritten | `src/handshake.rs`, tests | build | `refactor(handshake)!: make HandshakeOutcome non-exhaustive` | | T3, T5 |
| T7 | L1b `VarintError` | `src/udp/legacy.rs`, `src/voice.rs` (mapping) | L1b-1 | `feat(legacy-udp)!: report over-nested negation markers distinctly` | yes | T1 |
| T8 | L1c `DecryptError::TooLong`, `MAX_DATAGRAM_LEN`, `ResyncRule::observe` (additive, separate commit) | `src/voice_crypto.rs`, `src/voice.rs`, `tests/alloc_free_voice.rs` | L1c-1..3 | `feat(voice-crypto)!: refuse oversize datagrams before decryption`; `feat(voice): classify decode results for the resync rule` | yes | T1 |
| T9 | L15 codec: `Channels`, `Vbr`, `PhaseInversion`, cached getters, `DecodeChannels` removed; L15f in its own commit first | `src/codec.rs`, `src/voice.rs`, tests | L15-1, L15-2 | `fix(codec): keep VBR and phase inversion across a preset change`; `feat(codec)!: type the channel layout and the encoder switches` | yes | T1 |
| T10 | L15 `ServerSync` session, typed `Reject`, `on_udp_ping_sent()` | `src/handshake.rs`, `src/transport.rs`, `tests/transport_timeline.rs` | L15-3, L15-4 | `feat(handshake)!: type the server's Reject and refuse a ServerSync without session`; `refactor(transport)!: drop the unused instant of on_udp_ping_sent` | yes | T5 |
| T11 | L16 removals; features; `porting/MIGRATION-L07.md` (the §4 table plus §8's per-consumer notes) | `Cargo.toml` (crate), `Cargo.lock`, `src/udp.rs`, `src/handshake.rs`, `src/ping.rs`, `src/tcp.rs` and `src/message.rs` (rustdoc), `porting/MIGRATION-L07.md` | L16-1 | `refactor!: remove the reserved features and the parallel free functions`; `docs(porting): add the migration notes of WP-L07` | | T2-T10 |
| T12 | Consumer verification §6.2 (bot through WP-B06's branch, rumble scratch) | `porting/WP-L07.md` | consumer suites | — | | T11, WP-B06 T7 |
| T13 | Work log `porting/WP-L07.md`; README "Status"; register rows moved/closed (§11) | `porting/WP-L07.md`, `README.md`, `porting/FOLLOW-UPS.md` | — | `docs(porting): add the WP-L07 work log` | | T12 |

**Parallel lanes (optional, D-13).** After T1, two lanes touch disjoint files: lane A T2, T3, T4, T5, T6, T10
(`handshake.rs`, `message.rs`, `tcp.rs`, `connection.rs`, `voice.rs` for T3) and lane B T7, T8, T9 (`udp/legacy.rs`,
`voice_crypto.rs`, `codec.rs`). They meet in `src/voice.rs` (T3 key input; T7 mapping; T8 `observe`; T9
`DecodeChannels`), so lane B's `voice.rs` edits wait for T3. The plan recommends one implementer in order: the
breaking release is small enough, and two lanes take both compile slots while WP-B06 also builds.

**Commit types (LESSONS L5).** `feat!` for new public API that also breaks (T2, T3, T5, T7, T8 first, T9 second, T10
first), `refactor!` where only shape changes (T1, T6, T10 second, T11 first), `fix` for T4 and T9 first, `feat` for T8
second (additive).

---

## 8. Consumer impact and migration

Ordering (owner's split): **WP-L07 merges first; WP-B06 moves the bot's pin to WP-L07's merge commit; then near moves
its bot pin to WP-B06's merge, and rumble moves its librumble pin to WP-L07's merge.** In practice WP-B06's adaptation is
written against WP-L07's head commit before the merge (T12 needs it); since a merge commit has the same tree as the
tested head, WP-B06's last commit moves the `rev` to the merge commit without code changes.

### 8.1 librumble-bot (WP-B06 does it; listed here so the plan is checked against real uses)

| Change | Sites at `9591402` | Migration |
| --- | --- | --- |
| `Credentials` | `bot/src/connect.rs:481-521` (`CredentialsGuard`, literal at `:493`), `bot/src/io/mod.rs:23`, `examples/conformance_setup.rs:68`, `tests/conformance.rs:141`, `tests/scenarios/mod.rs:285, 304`, `fake/selftest_users.rs:147, 328`, `fake/selftest.rs:29, 154, 192` | `Credentials::new(name).with_password(Zeroizing::new(secret.expose().to_owned()))`; `CredentialsGuard` removed (its test `probed_guard` becomes a `needs_drop`/redaction test or is dropped) |
| `HandshakeError` | `bot/src/connect.rs:421-428` (nested exhaustive match) | `Rejected(reject)` → bot `RejectKind::from(reject.kind)`; `LimitExceeded` → bot's typed protocol error (WP-B06 B4); `MissingSession` likewise; wildcard arm |
| `SendError` | `bot/src/io/writer.rs:117-120, 179-182` | wildcard arm (treat as `Failed`) |
| `CryptSetup` received | `bot/src/voice/mod.rs:39, 131, 181, 291-304`, `bot/src/voice/task.rs:377, 426-450`, `bot/src/actor/mod.rs:403, 521-523`, `bot/src/actor/live.rs:434, 585`, `bot/src/io/writer.rs:420` (test) | `SecretCryptSetup` everywhere a received one travels; the manual `zeroize()` calls go away (kept harmless if left); outgoing (`SendCryptSetup`, `build_resync_request`, `build_decrypt_iv_reply`, `bot/src/io/writer.rs:402-408`) stay prost |
| `DecryptError::TooLong` | `bot/src/voice/task.rs:555-574` | **must not** fall into `Err(_) => on_decrypted`: use `udp.resync.observe(&result, now)` |
| Codec | `bot/src/voice/mod.rs:295-303` (`Encoder::new(count u8)`, `toggle_vbr(false)`), tests `task.rs:974`, `tests/voice.rs:81` | `Channels` from `AudioChannels`; `set_vbr(Vbr::Off)` |
| `on_udp_ping_sent(now)` | `bot/src/voice/task.rs:482` | `on_udp_ping_sent()` |
| `HandshakeOutcome` literals | `bot/src/command.rs:1280, 1447`, `actor/commands.rs:564, 839`, `actor/mod.rs:573`, `state/apply.rs:798, 1756, 1798`, `correlate.rs:412` (all tests) | `default()` then assign |
| Handshake limits | none today | the bot passes `HandshakeLimits` from `ResourceLimits::{max_users, max_channels}` (closes "the bot's cap applies after the outcome is in memory", review 6) |
| Fakes | `fake/` writes prost `CryptSetup` with `write_message` (server side) and reads client frames with `read_message`/`read_frame` | unchanged (D-11 (A)); where the fake reads a client-sent `CryptSetup` it uses the accessors |

### 8.2 rumble (its coordinator adapts it, WP-R03 Part 2)

| Change | Sites at `c882f78` | Migration |
| --- | --- | --- |
| `Credentials` | `net/bridge.rs:1064-1065`, test `:1991-1992` | `Credentials::new(params.username).with_password(..)` when `params.password` is `Some`; `ConnectParams::password` can become `Option<Zeroizing<String>>` (rumble's own `CLAUDE.md` asks for zeroizing secrets) |
| `HandshakeError::Rejected` | `net/bridge.rs:1128-1146`, test `:1996` | match `reject.kind` (`RejectKind::InvalidUsername` …) instead of `RejectType::try_from(reject.r#type)`; fallback `reject.reason`; test builds `Reject::new(RejectKind::WrongServerPassword, ..)`; add a wildcard (non-exhaustive) |
| `crypt_setup` | `net/bridge.rs:1192` (`Zeroizing::new(outcome.crypt_setup.take())`), `:1520-1525`, fake `:2331` (`Message::CryptSetup(reply)` then field reads), `net/voice.rs:636, 1127-1130` | compiles as is for the `Zeroizing` wrapper (the type implements `Zeroize`), which can be dropped; field reads become `reply.client_nonce()`; `VoicePath::apply_crypt_setup_update(&SecretCryptSetup)` |
| `VoiceSession::new` in tests | `net/voice.rs:1215, 1375, 1441, 1464, 2191, 2581` | `&SecretCryptSetup::from(prost_setup)` |
| `Encoder::new(u8, ..)` | 17 sites; production `net/voice.rs:633` (`channels as u8`) | `Channels::Mono`/`Stereo` |
| `on_udp_ping_sent(now)` | `net/voice.rs:1023` | `on_udp_ping_sent()` |
| `HandshakeOutcome` literals | `net/voice.rs:1259, 1353, 1420, 2133` (tests) | `default()` then assign |
| `VoiceSessionError`/`DecryptError` | `net/voice.rs:1093-1116` | compiles (wildcards present); `TooLong` falls into `Decrypt(_)` → not decrypted, as wanted; `ResyncRule::observe` may replace the first match |
| Handshake limits, session check | none | defaults apply; rumble's fakes always send `session` (`net/bridge.rs:2215`), so D-7 (A) breaks none of them |
| Exact-read functions | ≈100 sites in fakes | unchanged (D-11 (A)) |
| `DecodeChannels` | comment only (`net/voice.rs:56`) | update the comment |
| Feature flags | default features | unchanged (`rustls`, `legacy-udp`) |

The pin move also brings WP-L07 behaviour: oversize datagrams refused (rumble already reads into 2048-byte buffers,
`net/bridge.rs` per WP-L06 §2.3), a server that sends > 65 536 states before `ServerSync` refused.

### 8.3 near

near does not depend on librumble directly. The bot's WP-B06 removes the librumble re-exports from its API (bot M4), so
near's migration is the bot's (WP-B06 §8). After WP-B06, near's `Cargo.lock` still contains `mumble-client` through the
bot; `cargo deny` there sees no new package (none is added here).

---

## 9. Release and version

- The workspace has **no release tag** (`git tag` is empty). With commit-versioning's rules the version counts from
  `0.0.0`: the script counts five breaking commits in the history (among them `build(deps)!`, `feat(connection)!`,
  `refactor(limits)!`, `fix(mumble-crypto)!`), so today's computed release is `1.1.79` (`next_version.py --json` on `8784018`:
  `MAJOR 5, MINOR 37, PATCH 79`). Without a tag, WP-L07's `!` commits do **not** move the major: it stays 1.
- To make "wave 2 is a major release" visible, the owner tags wave 1 first (D-10 (A)): `v1.1.79` on `8784018` (or on
  the WP-L06 merge `27e057e`), through a release workflow or by hand on `main` (commit-versioning: tag, never a version
  edit). WP-L07's merge then computes to `v2.0.<patches>`; tag it after T13 and after WP-B06 is green against it.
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

Closed by this WP: F-R1-3, F-R1-4, F-R1-4b, F-R1-4c, F-R1-6, F-R1-7, F-R1-15, F-R1-16, F-R1-17 (with the rule of
§3.3), F-R1-1b, F-R1-1c; F-R1-A4 amended (the `Reject` half closed, `PermissionDenied` open). New rows if the owner
declines an option: D-7 (B) upstream's own-user check; D-12 (B) the `mumble-server` crate. In librumble-bot's register,
F-R1-W1 is closed by WP-B06 when it drops `CredentialsGuard`.

---

## 12. Decisions for the owner

Each item: options, recommendation. No new dependency is proposed by this WP.

### D-1 — One breaking release, scope as in §1
- (A) **Recommended:** everything in §1 "In scope", nothing from §10.2.
- (B) (A) plus selected items of §10.2 (named by the owner).
- (C) Split again (e.g. L3/L4 first): two pin moves for each consumer, against the owner's "one release".

### D-2 — Generated protocol types in the public API (review 17)
- (A) **Recommended:** own types only where a value carries a secret or needs interpretation (`SecretCryptSetup`,
  `Reject`); the rest stays prost by a written rule.
- (B) Own types for the whole `Message` catalog (≈27 types): every consumer match changes; it duplicates what A1 would
  design; months of churn for no secret or bug fixed.
- (C) Prost everywhere, `Drop` on the prost `CryptSetup`: breaks struct-update syntax in librumble, the bot and every
  server-side fake (E0509); outgoing messages would wipe too, harmlessly.

### D-3 — The username in `Credentials`
- (A) **Recommended:** plain `String` (not a secret; Murmur shows it to everyone).
- (B) `Zeroizing<String>` as well (the bot wipes it today; costs nothing; but a getter returning `&str` of a "secret"
  sends a mixed message).

### D-4 — Default handshake limits
- (A) **Recommended:** 65 536 channel states, 65 536 user states, 32 MiB of state payload (the bot's cache defaults;
  Murmur's default is 1000 users).
- (B) Lower defaults (e.g. 16 384 / 16 384 / 8 MiB): safer for an unconfigured rumble, risk of refusing a very large
  server.
- (C) No default limit (opt-in): keeps today's exposure for callers who do not configure it.

### D-5 — Exhaustiveness rule (§3.5)
- (A) **Recommended:** errors and kinds `#[non_exhaustive]`; protocol catalogs, voice events and transport changes
  exhaustive with a rustdoc line.
- (B) Everything public `#[non_exhaustive]`: consumers lose the compiler's help when a message or event is added.

### D-6 — The datagram limit before decryption (F-R1-1c)
- (A) 1024, as the official client (`ServerHandler.cpp:236-247`): also drops Murmur's own 1025-1028-byte datagrams.
- (B) **Recommended:** 1028, the largest datagram a conforming Murmur sends (`Server.cpp:1096-1133`); deviation from the
  official client, written in the rustdoc.

### D-7 — `ServerSync` without a session
- (A) **Recommended:** `HandshakeError::MissingSession` when the field is absent.
- (B) Upstream's full rule: refuse when no `UserState` for that session arrived before `ServerSync`. Breaks dozens of
  consumer test fakes that send `ServerSync` alone; a later, separate change if wanted.
- (C) Keep `0` (today).

### D-8 — `HandshakeOutcome` non-exhaustive
- (A) **Recommended:** yes; 13 test sites in the consumers change from a literal to `default()` + assignments.
- (B) No: every future field (W5, A1) is another breaking release.

### D-9 — The prost `CryptSetup`
- (A) **Recommended:** stays `Zeroize`-only (no `Drop`); it is only built by senders and fakes after this WP.
- (B) Also `Drop`: breaks struct-update syntax in librumble (`src/voice.rs:342`), the bot (`bot/src/io/writer.rs:408`,
  `bot/src/voice/task.rs:1439`) and fakes, for buffers that hold no key.

### D-10 — Version tag
- (A) **Recommended:** tag wave 1 (`v1.1.79` on `8784018`) before WP-L07 merges, then tag WP-L07's merge (`v2.0.x`)
  once WP-B06 is green against it. Same pattern in librumble-bot (WP-B06 §9).
- (B) No tag now: WP-L07's release is still `1.x`; the "major" is visible only in the commit types.
- Separately: the manifests' `0.1.0` stays (consumers name it); aligning it to `0.0.0` would be its own coordinated
  change, not recommended now.

### D-11 — Exact-read frame functions (review 16)
- (A) **Recommended:** keep `tcp::read_frame`/`write_frame`, `message::read_message`/`write_message`, documented for
  peers, servers and fakes; ≈120 consumer test sites depend on them.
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
