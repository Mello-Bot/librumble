# WP-L06 — librumble: review fixes, wave 1 (additive only)

> Amended 2026-12-12: the text form of a pin (D-4) is withdrawn; see the amendment in ADR-0058.

**Status:** Accepted, rev. 3 (2026-12-11). Rev. 2 answered the adversarial review `WP-L06-review-fixes-wave-1.review.md`
(0 blocking, 4 major, 9 minor; every finding answered in §12); rev. 3 records the owner's decisions of 2026-12-11 in §13
and in ADR-0058 (`porting/decisions/ADR-0058-review-fixes-wave-1.md`). Tasks T8-T10 wait for the merge of
Mello-Bot/librumble#9 (D-12 (A)); T0-T7 and the consumer checks of T11 that do not depend on them are implemented first.
**Target repository:** `librumble`, worktree `/home/user/librumble-wp-l06`, branch `claude/vibrant-planck-m2scxi-wp-l06`,
base `origin/main` at `ac75709` (WP-L05 merged). Crates `mumble-client` (most items), `mumble-crypto` (one `Debug`),
`mumble-proto` (one trait impl, only under D-9 (A)).
**Consumers that align afterwards, each in its own work package:** `rumble` (pinned at `c156822`, default features
`rustls` + `legacy-udp`), `librumble-bot` (pinned at `ac75709`, `default-features = false, features = ["rustls"]`),
and through the bot `near`. None of them changes in this WP.
**Compatibility bar (owner, 2026-12-11):** every commit of this WP is additive. After a pin move to the WP head,
`librumble-bot` compiles and passes its **whole** suite (unit, integration and doc tests, the `#[ignore]`d Murmur
conformance aside) without code changes, and `rumble` compiles (`--all-targets`) and passes its `net` unit tests,
each compared with a baseline run at its own pin first (task T11, R6-02). Where an item of the brief cannot be made
additive, the plan says so and moves that part to wave 2 instead of bending the bar (§3.6, D-9).
**Version note (R6-08):** "additive" applies to WP-L06's own commits. Under D-12 (A) the WP is rebased onto
Mello-Bot/librumble#9, whose `b7f1a32` is `fix(mumble-crypto)!` (`CryptOcb2::decrypt` becomes generic over a
fixed-size tag). The release that carries wave 1 therefore has a **major** version bump from PR9, not a minor one.
Neither consumer calls `mumble_crypto` directly, so both still compile.
**Origin:** the Rust review of 2026-12-11 (`porting/reviews/2026-12-11-rust-review.md` on branch
`claude/vibrant-planck-m2scxi`, below "the review"), findings 1, 4, 5, 9, 10, 11, 12, 14 and section "Divisione delle
responsabilità" b4; the register `porting/FOLLOW-UPS.md` on the same branch (rows F-R1-1, -4, -5, -9, -10, -11, -12,
-14, -P). Out of scope by the owner's brief: findings 3, 6, 7, 15, 16, 17 (wave 2, breaking), A1 (shared state model,
separate plan), finding 2 (Mello-Bot/librumble#9, branch `claude/vibrant-planck-m2scxi-ocb2-tag`; this WP does not
touch `CryptOcb2::decrypt`), findings 8 and 13 (owner).

## Citation conventions

| Prefix | Revision |
| --- | --- |
| `src/…` | librumble `ac75709`, `crates/mumble-client/src/` |
| `crypto/…`, `proto/…` | librumble `ac75709`, `crates/mumble-crypto/src/`, `crates/mumble-proto/` |
| `bot/…` | `librumble-bot` `271e712` (code as pinned to librumble `ac75709`); `bot/src/` = `crates/mumble-bot/src/`, `bot/tests/` = `crates/mumble-bot/tests/` |
| `rumble/…` | `rumble` `5893ccd`; `net/` = `crates/rumble/src/net/` |
| `near/…` | `near`, `crates/near-mumble/src/` |
| `mumble@ca092bfa:…` | upstream `mumble-voip/mumble` at `ca092bfa` (the revision WP-L03 and WP-L05 used), files read from `raw.githubusercontent.com` |
| `rustls/…` | rustls 0.23.48 as locked, `~/.cargo/registry` |
| `PR9` | branch `claude/vibrant-planck-m2scxi-ocb2-tag` (Mello-Bot/librumble#9), commits `b7f1a32`..`3fe7ea5` |

---

## 1. Goal, scope and non-goals

### Goal

Fix the wave-1 findings of the review without changing any existing public signature: a stack overflow a server can
trigger, an unbounded per-sender allocation, a missing hook for the connection budget, a missing way to verify the
server certificate, key material left in freed memory, counters that wrap below zero, missing `Debug` impls,
unjustified `unwrap`s; and one helper both consumers write by hand.

### In scope

| Id | Finding | Change | Kind |
| --- | --- | --- | --- |
| L1a | 1 | `udp::legacy::VarintReader::read_u64` decodes the `0xF8` negation marker iteratively, with upstream's nesting limit (D-7) | fix, behaviour change for > 8 nested markers |
| L1b | 1 | `UDPTunnel` payloads above `MAX_UDP_PACKET_SIZE` are refused as `UnrecognizedPacket` (UDP datagrams are not limited in wave 1, D-8 (B)) | fix, behaviour change for oversize tunnels |
| L5 | 5 | Per-sender Opus decoders capped (default `DEFAULT_MAX_DECODERS`), least recently heard sender evicted, map capacity reserved when the cap is set; `VoiceSession::{max_decoders, set_max_decoders, decoder_count}` | additive API + behaviour |
| L9 | 9 | `connect::connect_host_with`: the caller reserves its budget for each resolved address before the attempt and learns when the TCP connect completed; `ConnectStage::Budget`; `connect_host` unchanged | additive |
| L10 | 10 | `tls`: certificate pins (`PinAlgorithm`, `CertificatePin`, `PinParseError`), a pinning verifier installed by `pin_server_certificate`, under D-1 (d) also `pin_or_pkix_server_certificate` with roots from the application; the typed refusal (`CertificatePinMismatch`, `tls::pin_mismatch`, `ConnectError::pin_mismatch`) | additive |
| L4 | 4 | `voice::CryptSetupUpdate` zeroizes its key and nonces on drop (`Zeroize`, `Drop`, `ZeroizeOnDrop`), `Clone` kept; `mumble_proto::tcp::CryptSetup` implements `Zeroize` so a caller can wipe the copies it owns (D-9 (A)) | additive (see §3.6 for the part that is not) |
| L11 | 11 | `late`/`lost` never wrap below zero, with upstream's exact rule (D-11 (B)); `good`/`resync` increments made explicit (`wrapping_add`, as upstream's unsigned `++`) | fix |
| P | b4 | `impl From<&VoiceCryptState> for ping::PingStats` | additive |
| L12 | 12 | Hand-written, redacting `Debug` for `VoiceSession`, `VoiceCryptState`, `codec::{Encoder, Decoder}`, `mumble_crypto::CryptOcb2` | additive |
| L14 | 14 | `parse_legacy_ping` and `read_f32` without `unwrap`/`expect`; the two internal length `assert_eq!`s of `voice_crypto` name their invariant | refactor, docs |
| Docs | — | Work log `porting/WP-L06.md`, README "Status" bullet, the ADR, register rows | docs |

### Non-goals

- No breaking change in this WP's commits: no field, signature, trait bound or variant of an exhaustive enum changes.
  `VoiceSessionError`, `DecryptError`, `HandshakeError` and `Message` stay as they are (finding 7 is wave 2).
- No size limit on UDP datagrams before decryption (D-8, R6-01): it needs a distinct `DecryptError` variant, which is
  breaking until finding 7; registered for wave 2.
- No `Drop` on `mumble_proto::tcp::CryptSetup`, `HandshakeOutcome`, `Message` or `Event`: it would be breaking
  (§3.6). Wave 2 (with findings 3 and 17) owns it.
- No certificate **store** in the library and no root-certificate **dependency** in the library. Under D-1 (d) the
  library verifies a chain against roots the application supplies; which roots (webpki-roots, the system's) is the
  application's dependency and decision.
- No change to `CryptOcb2::decrypt` or to the lines PR9 rewrites (`src/voice_crypto.rs:298-372`), see D-12.
- No timeless-comment sweep (finding 13) and no lint table (finding 8): owner items. Only the one false doc sentence
  on the type this WP extends (`PingStats`, `src/ping.rs:188-189`) is corrected.
- No change in `rumble`, `librumble-bot` or `near`; their alignment is listed in §8 for their own work packages.

---

## 2. Evidence

### 2.1 Upstream (`mumble@ca092bfa`)

| Topic | Upstream behaviour | Source |
| --- | --- | --- |
| Varint `0xF8` marker | Recursive, but `decode_next_int(recursionLevel)` refuses a ninth nested marker: at `recursionLevel >= 8` it sets `ok = false` and returns 0. `ok` is the stream's only validity flag: running out of bytes sets it too (`next()`) | `src/PacketDataStream.h:202, 242-256, 73-79` |
| Voice plaintext size, what the server builds | The server's encoder refuses to build a voice packet above `MAX_UDP_PACKET_SIZE` (1024) | `src/MumbleProtocol.cpp:95-102, 316-321` |
| Tunnel sent to a client | The same plaintext (`data, len`) the UDP path would encrypt, framed as `UDPTunnel` with no header added: at most 1024 bytes | `src/murmur/Server.cpp:1186-1190` (`tcpTransmit(cache, ..)` with `cache = data[..len]`), `:1935-1950` (`tcpTransmitData`) |
| Datagram sent to a client | The plaintext plus the 4-byte OCB2 header: **up to 1028 bytes** | `src/murmur/Server.cpp:1096-1133` (`len + 4`) |
| Tunnel size, server receive | `UDPTunnel` shorter than 2 or longer than 1024 is dropped | `src/murmur/Server.cpp:1786-1791` |
| Tunnel size, client receive | No size check | `src/mumble/ServerHandler.cpp:678-688` |
| Datagram size, client receive | A datagram above 1024 is discarded before decryption (so the official client also drops Murmur's 1025-1028-byte datagrams) | `src/mumble/ServerHandler.cpp:236-247` |
| Unknown sender | Audio from a session the client does not know is dropped, no decoder is made | `src/mumble/ServerHandler.cpp:309-321` |
| `late`/`lost` | `good++`; a negative delta is applied only when the counter is **strictly greater** than its magnitude, otherwise the counter is left unchanged; a positive one is added | `src/crypto/CryptStateOCB2.cpp:209-221` |
| Server certificate | **PKIX first:** a certificate that Qt's validation accepts is used silently. Only when validation reports errors is the SHA-1 digest of the whole leaf compared with the one stored for `host:port`; a match proceeds, otherwise the user is asked, and an accepted certificate's digest is stored | `src/mumble/ServerHandler.cpp:560-607` (`setSslErrors`, digest at `:600-602`), `src/mumble/MainWindow.cpp:3713-3755`, `src/mumble/Database.cpp:742-760` |
| "UDP broken" key | SHA-1 of the leaf's **public key** DER | `src/mumble/ServerHandler.cpp:833-834` |
| Max users | Murmur's default `users` is 1000 | `src/murmur/Meta.cpp:101, 332` |

**Margin of the tunnel limit (rev. 2, asked by the coordinator after R6-01).** The 4 bytes that make a Murmur datagram
1028 bytes are the OCB2 header, which exists only on UDP. A tunnel carries the bare plaintext, built by the same
encoder that refuses more than 1024 bytes, so 1024 is exactly Murmur's maximum and refuses nothing it sends. The
adversary checked uMurmur the same way (relay buffer `UDP_PACKET_SIZE`, `Client_voiceMsg`); Grumble is not checked
(register row).

### 2.2 librumble (`ac75709`)

- `read_u64` recurses once per `0xF8` byte (`src/udp/legacy.rs:120-147`, recursion at `:142`); `VarintReader` is
  public. `tunnel_event` checks only `payload.len() <= 1` (`src/voice.rs:1100-1112`); the frame limit lets a tunnel
  reach about 8 MiB. The UDP path decrypts a datagram of any length (`src/voice.rs:970-986`); `PLAIN_CAPACITY` is 2048
  and both consumers read into 2048-byte buffers, so the plaintext buffer does not grow in practice. The review
  reproduced the abort with 100 000 markers on a 2 MiB stack (review, "Esiti").
- The contract between the decoders and the resync rule: `ResyncRule`'s rustdoc maps `Ok(_)` **or any error other than
  `Decrypt`** to `on_decrypted` (`src/voice.rs:270-275`); `UnrecognizedPacket` means "after successful OCB2
  authentication" (`:327-330, 349-350`). Both consumers follow it (`bot/src/voice/task.rs:551`,
  `rumble/net/voice.rs:1047-1050`). `DecryptError` is exhaustive (`src/voice_crypto.rs:59-69`).
- `decode_event` creates a decoder per new `sender_session` (`src/voice.rs:1147-1161`) in `decoders: HashMap<u32,
  Decoder>` (`:593`), removed only by `forget_sender`, `forget_all_senders`, `set_decode_channels`
  (`:1054-1075`). `tests/alloc_free_voice.rs:632-660` proves that a new sender costs at most one Rust allocation (the
  libopus state is allocated in C, outside the count).
- `connect_host` resolves and calls `connect_address` per address with a no-op hook (`src/connect/dial.rs:78-91`);
  `connect_address` already takes the hook `on_tcp_connected: F` with `F: FnOnce() + Send` (`:38-51`); the address
  loop is the generic `try_addresses` (`:142-161`). `ConnectStage` and `ConnectError` are `#[non_exhaustive]`
  (`src/connect.rs:160-202`).
- `tls`: one private verifier, `AcceptAnyServerCert`, verifies the handshake signature with the provider and accepts
  any certificate (`src/tls.rs:30-69`); the provider is always aws-lc-rs (`:72-79`); `peer_certificates` exposes the
  chain (`:134-138`). No fingerprint helper. rustls ships a PKIX verifier,
  `rustls::client::WebPkiServerVerifier::builder_with_provider(roots, provider)` (`rustls/src/webpki/server_verifier.rs:168`),
  with `RootCertStore` (`rustls/src/webpki/anchors.rs:14`): webpki is already in the build through rustls.
- Key material: `CryptSetupUpdate` holds `[u8; 16]` key and nonces, derives `Clone, PartialEq, Eq`, redacts `Debug`,
  no zeroing (`src/voice.rs:181-208`). `VoiceCryptState` is `ZeroizeOnDrop` (`src/voice_crypto.rs:120-141`);
  `CryptOcb2`'s round keys are zeroized by `aes`'s `zeroize` feature (`crypto/Cargo.toml`). The prost `CryptSetup`
  (`Option<Vec<u8>>` fields) travels in `HandshakeOutcome::crypt_setup` (`src/handshake.rs:175-192`, `Clone,
  Default`, public fields) and `Message::CryptSetup` (`src/message.rs:53`); their `Debug` is redacted.
- `zeroize` (1.9, feature `derive`) is a direct dependency of `mumble-client` since the import commit `d3769ce`
  (`crates/mumble-client/Cargo.toml:18-20`); no ADR in `porting/decisions/` records it (searched: none mentions it).
- Counters: `self.good += 1` (panics on overflow in debug builds), `late`/`lost` with `wrapping_add(delta as u32)`
  (`src/voice_crypto.rs:382-384`); `resync += 1` (`:191`). The test oracle repeats the update (`:524`).
- `PingStats` is a plain struct of four `u32` (`src/ping.rs:188-196`); its doc says "All-zero until STEP 6 wires up",
  which is false since `VoiceCryptState` provides the values.
- No `Debug`: `VoiceSession` (`src/voice.rs:590`), `VoiceCryptState` (`src/voice_crypto.rs:121`), `Encoder`, `Decoder`
  (`src/codec.rs:174, 278`), `CryptOcb2` (`crypto/src/lib.rs:106`). A scan of every `pub struct`/`pub enum` of the four
  crates found no other public type without `Debug`.
- Unjustified `unwrap`/`expect` outside tests: `parse_legacy_ping` (`src/udp/legacy.rs:367-379`, five
  `try_into().unwrap()` after a length check), `read_f32` (`:196`, an `expect` whose message states the reason). The
  `expect`s of `src/udp.rs:140, 149`, `src/message.rs:245` and `src/tls.rs:76` already state why they cannot fail and
  are left alone. The `assert_eq!`s of `crypto/src/lib.rs:151, 228` are documented under `# Panics` (the review agrees);
  `:228` is inside `decrypt` (PR9). The `assert_eq!`s of `src/voice_crypto.rs:233, 368` guard `pub(crate)` invariants
  without saying which; `:368` lies inside PR9's hunk.

### 2.3 Consumers

| Topic | rumble (`5893ccd`) | librumble-bot (`271e712`) |
| --- | --- | --- |
| Legacy UDP (L1) | feature on; decodes tunnels with `decode_tunnel_packet_into` | feature off; uses `decode_tunnel_packet_raw_ref` (the tunnel size check applies) |
| Datagram buffer | 2048 bytes (`net/bridge.rs:946`) | 2048 bytes (`bot/src/voice/task.rs:72`) |
| Decoders (L5) | uses `decode_packet_into`/`decode_tunnel_packet_into`; calls `forget_sender` on `UserRemove` | uses the `_raw_ref` paths: no decoder |
| Connect (L9) | `connect::connect_host`, no budget (`net/bridge.rs:778`) | own resolve + address loop with `ConnectionBudget::reserve_address` and a `ConnectMark` set in `connect_address`'s hook (`bot/src/connect.rs:207-262, 300-334`; `bot/src/budget.rs:100-240`); moves to the next address after **any** error, TLS included |
| Certificate (L10) | own TOFU, no PKIX: SHA-256 of the whole leaf DER, hex, keyed by `host:port`, checked after TLS and before the Mumble handshake, user prompt (`net/trust_store.rs:1-200`, `net/bridge.rs:778-818`) | none: the password goes to any TLS server (review finding 10) |
| Key material (L4) | `outcome.crypt_setup.as_ref()` (`net/voice.rs:593`); moves `outcome.channel_states` (`net/bridge.rs:995`) | `outcome.crypt_setup.as_ref()` (`bot/src/actor/mod.rs:373`); moves `outcome.welcome_text` (`:399`); `CryptSetup { client_nonce, ..CryptSetup::default() }` (`bot/src/io/writer.rs:402-405`) |
| `PingStats` (P) | by hand (`net/voice.rs:1087-1089`) | by hand (`bot/src/voice/task.rs:423`, `io/writer.rs:464`, `stats.rs:173`, per the review) |
| Tests over librumble | `net` unit tests (4 modules with `mod tests`) | `bot/tests/{voice, voice_udp, connect_loopback, identity_tls, lifecycle, transcripts, channel_commands, user_commands, text_and_blobs}.rs`, README doc tests |
| near (L10) | — | `near/config.rs:46-80` builds one `BotConfig` per client from stored settings (host, port, name, password, …); no certificate setting exists; the bots run unattended |

---

## 3. Design

### 3.1 Files touched

| File | Items |
| --- | --- |
| `crates/mumble-client/src/udp/legacy.rs` | L1a, L14 |
| `crates/mumble-client/src/voice.rs` | L1b, L5, L4, L12 (`VoiceSession`) |
| `crates/mumble-client/tests/alloc_free_voice.rs` | L5 (two tests) |
| `crates/mumble-client/src/connect.rs` | L9 (`ConnectStage::Budget`), L10 (`ConnectError::pin_mismatch`) |
| `crates/mumble-client/src/connect/dial.rs` | L9 |
| `crates/mumble-client/src/tls.rs` | L10 |
| `crates/mumble-client/Cargo.toml` | L10 (D-3 (A): `aws-lc-rs` edge under feature `rustls`) |
| `crates/mumble-client/src/voice_crypto.rs` | L11, L12, L14 (after PR9, D-12) |
| `crates/mumble-client/src/ping.rs` | P |
| `crates/mumble-client/src/codec.rs` | L12 |
| `crates/mumble-crypto/src/lib.rs` | L12 (`CryptOcb2` `Debug`, struct region only, not `decrypt`) |
| `crates/mumble-proto/build.rs`, `crates/mumble-proto/Cargo.toml` | L4 under D-9 (A) |
| `Cargo.lock` | L10, L4 (edges only; no new package, checked by `cargo deny` and `cargo tree`) |
| `README.md`, `porting/WP-L06.md`, `porting/decisions/ADR-<n>-*.md`, `porting/FOLLOW-UPS.md` | docs |

### 3.2 L1 — the legacy varint and the size of tunnelled voice

**L1a, iterative decode (D-7 (A)).** `read_u64` keeps its signature `pub fn read_u64(&mut self) -> Result<u64,
UnexpectedEof>`. It reads leading `0xF8` markers in a loop, counting them; a ninth marker fails as upstream does
(`PacketDataStream.h:247-253`); the first non-marker byte is decoded by the existing non-recursive branches (moved into
a private `read_plain(first: u64)`), and the result is negated once per marker (even count: unchanged; odd: `!v`),
which is exactly upstream's `~(decode_next_int(level + 1))` unrolled.

```rust
/// Upstream refuses a ninth nested negation marker (`PacketDataStream.h:247`, `recursionLevel >= 8`).
const MAX_NEGATION_MARKERS: u32 = 8;

pub fn read_u64(&mut self) -> Result<u64, UnexpectedEof> {
    let mut markers = 0u32;
    loop {
        let first = self.next_byte()?;
        if first & 0xFC != 0xF8 {
            let value = self.read_plain(first)?;
            return Ok(if markers % 2 == 1 { !value } else { value });
        }
        if markers == MAX_NEGATION_MARKERS {
            return Err(UnexpectedEof);
        }
        markers += 1;
    }
}
```

The error stays `UnexpectedEof`: changing the error type of a public function would be breaking, and upstream itself
reports both cases through the one `ok` flag (`PacketDataStream.h:28, 73-79, 251`). The rustdoc of `read_u64` and
`UnexpectedEof` says so ("the buffer ended, or a field nests the negation marker more than 8 times"); a distinct
error is a wave-2 item (register row). Stack use is constant whatever the input.

**L1b, tunnel size.** `tunnel_event` (`src/voice.rs:1100`) refuses `payload.len() > MAX_UDP_PACKET_SIZE` with
`VoiceSessionError::UnrecognizedPacket`, the variant it already returns for a payload of one byte or less. This keeps
the resync contract: a tunnel never touches the crypt state and never feeds `ResyncRule`. The rustdoc of the four
tunnel decoders cites `Server.cpp:1786-1791`, `:1186-1190` and `MumbleProtocol.cpp:95-102` (a Murmur server never
sends more, §2.1 "margin").

**No datagram limit in wave 1 (D-8 (B), rev. 2, R6-01).** Rev. 1 also refused UDP datagrams above 1024 bytes before
decryption. That was wrong twice: Murmur sends datagrams of up to 1028 bytes (plaintext plus the OCB2 header,
`Server.cpp:1096-1133`), which librumble decodes today; and the only existing variant for the refusal,
`UnrecognizedPacket`, means "decrypted, then did not decode", which both consumers map to `ResyncRule::on_decrypted`.
Spoofed oversize datagrams would then keep postponing the resync request while real datagrams fail to decrypt. The
iterative varint already removes the abort on the UDP path; the plaintext buffer stays bounded by the consumers'
2048-byte receive buffers. A pre-decryption refusal with its own `DecryptError::TooLong` ("neither a failure nor good"
for `ResyncRule`, like `TooShort`) is registered for wave 2, after finding 7 makes `DecryptError` `#[non_exhaustive]`.
Whether that limit should be 1024 like the official client (which drops Murmur's 1025-1028-byte datagrams) or 1028
is left to that plan.

### 3.3 L5 — a cap on per-sender decoders (D-6)

```rust
/// The default number of per-sender Opus decoders a [`VoiceSession`] keeps (D-6).
pub const DEFAULT_MAX_DECODERS: NonZeroUsize = /* 256, see D-6 */;

impl VoiceSession {
    /// The most per-sender decoders the session keeps; [`DEFAULT_MAX_DECODERS`] unless changed.
    pub fn max_decoders(&self) -> NonZeroUsize;
    /// Changes the cap; when it is lower than [`Self::decoder_count`], the least recently heard senders are
    /// dropped at once, as by [`Self::forget_sender`]. Reserves the map's room for the new cap (may allocate).
    pub fn set_max_decoders(&mut self, max: NonZeroUsize);
    /// The number of senders that have a decoder.
    pub fn decoder_count(&self) -> usize;
}
```

Internals: `decoders: HashMap<u32, SenderDecoder>` with `struct SenderDecoder { decoder: Decoder, last_heard: u64 }`
and a session counter `heard: u64` incremented (wrapping, unreachable in practice) on every decoded audio event. A
packet from a known sender updates `last_heard` (no allocation). A packet from a new sender while `decoders.len() ==
max` first removes the entry with the smallest `last_heard` (linear scan over at most `max` entries, only on this path),
then inserts the new decoder. An evicted sender's next packet gets a fresh decoder, which is what `forget_sender`
documents for a reused session id: the cost is a lost concealment state, not lost audio.

**Capacity reservation (rev. 2, R6-04).** Removing then inserting at the same length does **not** by itself keep the
table from growing: hashbrown (std's `HashMap`) leaves a tombstone on `remove` when the probe group around the slot has
no empty byte, so under churn at a fixed length its growth budget drifts to zero, and the next insert calls
`reserve_rehash`, which rehashes in place only while `items + 1 <= full_capacity / 2` and otherwise **allocates** a
larger table (hashbrown 0.15.5 `raw/mod.rs:2644-2651, 3095-3130`, read by the adversary). The session therefore
reserves, in `new` and in `set_max_decoders` (both off the hot path), enough room that `max + 1 <= full_capacity / 2`
always holds: `decoders.reserve((2 * max + 2).saturating_sub(decoders.len()))`. Every later `reserve_rehash` is then
an in-place rehash, which allocates nothing; the new-sender path keeps its "at most one Rust allocation" bound (the
libopus state is a C `malloc`, outside the count) and at the cap it is zero. The default reservation is a table of a
few hundred `(u32, SenderDecoder)` entries, a few kilobytes. Alternative considered and not chosen: a fixed `Vec` slab
of `max` entries searched linearly (simpler allocation story, but a linear search on every packet instead of a hash
lookup); it stays the fallback if the implementer's churn test (§6.2) shows a Rust allocation despite the reservation.

Under a server that changes sender ids on every packet, each packet creates a libopus state (C allocation, outside the
Rust count) and evicts one: bounded in memory, costly in CPU, stated in the rustdoc.

The rustdoc of `VoiceSession` states the bound: at most `max_decoders()` decoders, whatever the server sends; a
consumer that knows the server's user limit (`ServerConfig.max_users`) may set it. `decode_event` stays a free
function over the session's fields (the event may borrow `plain`); it takes the cap and the counter as parameters.

### 3.4 L9 — a budget hook per resolved address (D-5)

```rust
/// Like [`connect_host`], with the caller's connection budget: before each address is tried, `acquire(address)` is
/// awaited; it resolves to the attempt's `on_tcp_connected` hook (see [`connect_address`]), which runs once when the
/// TCP connect completes and is dropped without running when it does not (timeout, cancellation).
///
/// The wait for `acquire` is not part of the per-address connect window; it ends at `timeouts.deadline` when one is
/// set, with `ConnectError::TimedOut { stage: ConnectStage::Budget, overall: true, .. }`. No further address is
/// acquired once the deadline has passed. Dropping the returned future drops a pending `acquire` future, so the
/// caller's reservation must be cancel-safe. The returned future is `Send` when `acquire` and the futures it returns
/// are.
pub async fn connect_host_with<Acquire, Reserved, Hook>(
    host: &str,
    port: u16,
    config: Arc<ClientConfig>,
    timeouts: &Timeouts,
    acquire: Acquire,
) -> Result<(TlsStream<TcpStream>, SocketAddr), ConnectError>
where
    Acquire: FnMut(SocketAddr) -> Reserved,
    Reserved: Future<Output = Hook>,
    Hook: FnOnce() + Send;
```

- **Bounds (rev. 2, R6-06).** Only `Hook: Send` is required, because `connect_address` requires it. `Acquire` and
  `Reserved` carry no `Send` bound: the future is `Send` exactly when they are (auto traits), and a caller on a
  current-thread runtime with `Rc` state can still use the function.
- `connect_host(host, port, config, timeouts)` becomes `connect_host_with(host, port, config, timeouts, |_|
  std::future::ready(|| {}))`: same calls, same order, same errors; its existing tests stay unchanged.
- `ConnectStage` gains `Budget` (`Display`: "waiting for the connection budget"); the enum is `#[non_exhaustive]`
  (`src/connect.rs:160-162`), so this is additive, and only `connect_host_with` can produce it. `ConnectError::stage`
  returns it for that timeout.
- **Implementation (rev. 2, R6-06).** The attempt closure given to `try_addresses` calls `acquire(address)`
  **synchronously** and moves the owned `Reserved` future into an `async move` block; it must not be written as
  `|a| async { acquire(a).await }`, which does not compile (an `FnMut` closure cannot return a future borrowing its own
  `&mut acquire`), and must not be "solved" with a `Mutex` or a `Box<dyn ..>`:

  ```rust
  try_addresses(addresses, timeouts, |address| {
      let reserved = acquire(address); // the call happens here, synchronously
      let (name, config) = (server_name.clone(), Arc::clone(&config));
      async move {
          let hook = wait_for_budget(timeouts, reserved).await?; // deadline-bounded, ConnectStage::Budget
          connect_address(address, name, config, timeouts, hook).await
      }
  })
  ```
  `try_addresses`' rules are unchanged (next address after a TCP error or a stage timeout; stop after a TLS error, a pin
  mismatch included, and after the overall deadline). Because `try_addresses` checks the deadline before calling the
  attempt closure, `acquire` is never called after the deadline.
- Why the hook is the reservation's output: it is exactly the parameter `connect_address` already has
  (`src/connect/dial.rs:25-30`), and it carries the caller's reservation into the attempt by ownership. For
  librumble-bot the hook owns the `Slot` (`bot/src/budget.rs:201-222`): `|address| { let budget = &budget; async move {
  let slot = budget.reserve_address(address).await; move || { slot.mark().connected(); drop(slot) } } }` dates the
  slot at the TCP completion, and a hook dropped unrun dates it when it drops, which is the bot's documented rule
  (`bot/src/connect.rs:315-318`).

No task, no shared state: everything runs on the caller's task, as `connect_host` does.

### 3.5 L10 — server certificate verification (D-1..D-4)

**Standards and established implementations followed.**
- *Certificate pinning:* the client accepts the server only if a digest of its certificate matches one configured in
  advance (OWASP "Pinning Cheat Sheet"; RFC 7469 §2.4 for a pin as a named hash; RFC 6698 DANE-EE "3 0 1", a SHA-256
  over the full end-entity certificate with PKIX validation skipped, which is the self-signed Murmur case).
- *Trust on first use:* the model of SSH host keys (RFC 4251 §4.1): the application remembers the first certificate
  the user accepted for `host:port` and later compares.
- *PKIX:* certificate path validation (RFC 5280) against trust anchors, with the server name checked (RFC 6125), as
  rustls's `WebPkiServerVerifier` does.
- *The official client* (§2.1) combines them **PKIX first**: a certificate that validates is accepted silently; only
  one that does not validate goes through the stored digest (TOFU) and the prompt. rev. 1 described it as a store-only
  model; that was inaccurate (R6-03). rumble implements only the TOFU half, without PKIX.
- *Algorithm in the value:* as W3C Subresource Integrity (`sha256-…`), OpenSSH (`SHA256:…`) and RFC 7469
  (`pin-sha256`).

Nothing here is a mechanism of librumble's own: the library offers the parts of these mechanisms (digest, pinning
verifier, optionally the PKIX-or-pin verifier, typed refusal); the store, the roots and the first-use decision stay with
the application.

**What is hashed (D-2 (A)).** The DER of the whole leaf certificate, as rumble's store and upstream's digest. Pinning
the public key (RFC 7469, DANE selector 1) needs an X.509 parser to extract the SPKI; it is a later, additive
`CertificatePin` constructor (D-2 (B)). Neither survives a Let's Encrypt renewal with certbot's default new key; the
PKIX path of D-1 (d) is what does.

```rust
// mumble_client::tls (feature `rustls`)

/// The hash a [`CertificatePin`] is computed with: the one place that names it (RFC 7696). A closed set chosen by
/// the application; the server has no say in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PinAlgorithm {
    /// SHA-256 (FIPS 180-4).
    Sha256,
}
impl PinAlgorithm {
    /// The name used in the text form of a pin: `sha256`.
    pub const fn name(self) -> &'static str;
    /// The digest length in bytes: 32.
    pub const fn digest_len(self) -> usize;
}

/// A pin of a server certificate: the digest of its DER encoding, with the algorithm that made it. Text form
/// (`Display`/`FromStr`): `sha256:` and the lower-case hex digest (D-4). Not secret: `Debug` prints the text form.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CertificatePin { /* algorithm, digest: private */ }
impl CertificatePin {
    /// The pin of `certificate` (the leaf of `peer_certificates`, for a first use).
    pub fn of(certificate: &CertificateDer<'_>, algorithm: PinAlgorithm) -> Self;
    /// A pin from a stored digest; fails when `digest` is not `algorithm.digest_len()` bytes long.
    pub fn from_digest(algorithm: PinAlgorithm, digest: &[u8]) -> Result<Self, PinParseError>;
    pub fn algorithm(&self) -> PinAlgorithm;
    pub fn digest(&self) -> &[u8];
    /// Whether `certificate` has this pin.
    pub fn matches(&self, certificate: &CertificateDer<'_>) -> bool;
}
impl fmt::Display for CertificatePin {}  impl fmt::Debug for CertificatePin {}  impl FromStr for CertificatePin {}

/// Why a pin could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PinParseError {
    /// No `<algorithm>:` prefix, including a bare digest such as `AB:CD:…` or 64 hex digits.
    MissingAlgorithm,
    /// A prefix that names no [`PinAlgorithm`].
    UnknownAlgorithm(String),
    /// The digest is not hexadecimal.
    InvalidHex,
    /// The digest has the wrong length for its algorithm.
    WrongLength { algorithm: PinAlgorithm, expected: usize, found: usize },
}

/// `pin_server_certificate` was given no pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoPins;

/// Makes `config` accept a server only when its leaf certificate matches one of `pins` (several pins allow a planned
/// change of certificate). The TLS handshake signature is still verified with `config`'s provider, as without pins.
/// Works on a config with or without a client certificate ([`client_config`], [`client_config_with_client_auth`]).
///
/// Replaces whatever server verifier `config` had, including one the caller installed; a second call replaces the
/// first. A session ticket stored by a connection made with another verifier is not resumed (rustls ties resumption
/// to the verifier instance), so a pinned config never skips the pin check.
pub fn pin_server_certificate(config: &mut ClientConfig, pins: Vec<CertificatePin>) -> Result<(), NoPins>;

/// Under D-1 (d): like [`pin_server_certificate`], but a certificate that does not match a pin is still accepted when
/// its chain validates against `roots` for the server name (RFC 5280, RFC 6125), as the official client accepts a
/// certificate that passes validation. `pins` may be empty (PKIX only). The roots are the application's (for example
/// `webpki-roots` or the system's): this crate adds no root store.
pub fn pin_or_pkix_server_certificate(
    config: &mut ClientConfig,
    pins: Vec<CertificatePin>,
    roots: Arc<RootCertStore>,
) -> Result<(), rustls::client::VerifierBuilderError>;

/// The refusal of a pinned config: the leaf certificate the server presented matched no pin (and, for a PKIX-or-pin
/// config, did not validate). Carried inside the TLS error, so the application can show the presented certificate and
/// its pin (rumble's prompt) before deciding.
#[derive(Debug, Clone)]
pub struct CertificatePinMismatch { /* presented, expected, pkix: Option<rustls::Error> */ }
impl CertificatePinMismatch {
    pub fn presented_certificate(&self) -> &CertificateDer<'static>;
    pub fn presented_pin(&self, algorithm: PinAlgorithm) -> CertificatePin;
    pub fn expected(&self) -> &[CertificatePin];
    /// Why PKIX validation failed, for a PKIX-or-pin config; `None` for a pin-only config.
    pub fn pkix_error(&self) -> Option<&rustls::Error>;
}
impl fmt::Display for CertificatePinMismatch {}  impl std::error::Error for CertificatePinMismatch {}

/// The pin mismatch inside an error of [`connect`]/[`connect_with_config`], if that is why the TLS handshake failed.
pub fn pin_mismatch(error: &std::io::Error) -> Option<&CertificatePinMismatch>;

// mumble_client::connect (feature `rustls`)
impl ConnectError {
    /// The pin mismatch, when a pinned config refused the server ([`ConnectError::Tls`]).
    pub fn pin_mismatch(&self) -> Option<&tls::CertificatePinMismatch>;
}
```

**Parsing (rev. 2, R6-10).** `FromStr` first tests whether the whole input is a bare digest (hex digits, optionally
`:`-separated bytes) and answers `MissingAlgorithm`; only otherwise does it split at the first `:` and look the name
up (`UnknownAlgorithm` for an unknown one). After a known prefix it accepts lower- or upper-case hex, with or without
`:` between bytes (the form rumble's prompt and the official client's certificate view show), so an administrator can
paste a fingerprint after typing `sha256:`.

**Verifiers.** A private `PinnedServerCert { provider: Arc<CryptoProvider>, pins: Arc<[CertificatePin]>, pkix:
Option<Arc<WebPkiServerVerifier>> }` implements `rustls::client::danger::ServerCertVerifier`. `verify_server_cert`
compares the end-entity certificate with every pin (one digest per distinct algorithm) and returns `Ok` on a match;
otherwise, if `pkix` is set, it delegates to the PKIX verifier (end entity, intermediates, server name, OCSP, time)
and returns `Ok` on success; otherwise it returns
`rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(CertificatePinMismatch { .. }))))`,
carrying the PKIX error when there is one. rustls then aborts the handshake with an alert; nothing of the Mumble
protocol (no `Version`, no `Authenticate`, no password) is ever written, and the client certificate is not sent. The
signature methods and `supported_verify_schemes` are shared with `AcceptAnyServerCert` through one private helper over
the same provider, so neither verifier is weaker than the other. `pin_server_certificate` and
`pin_or_pkix_server_certificate` install it with `config.dangerous().set_certificate_verifier(..)` using
`config.crypto_provider()` (rustls 0.23 public API, `rustls/src/client/client_conn.rs:412-420, 586`); the PKIX
verifier is built with `WebPkiServerVerifier::builder_with_provider(roots, provider)`, whose `build()` error is the
returned error. tokio-rustls returns the rustls error inside `io::Error::new(InvalidData, err)`
(`tokio-rustls-0.26.6/src/common/mod.rs:115`); `pin_mismatch` walks `get_ref()` → `rustls::Error` → `OtherError` →
`downcast_ref`. Digests are of public certificates, so the comparison need not be constant-time.

A Mumble server reached by IP address, or with a self-signed certificate, fails PKIX (no matching name, no anchor) and
falls back to the pins, exactly as upstream falls back to the stored digest.

**Hash (D-3 (A)).** One private function maps `PinAlgorithm` to the implementation:
`PinAlgorithm::Sha256 => aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der)`. It is the only place that
names the implementation (`aws-lc-rs-1.19.0/src/digest.rs:53-54, 202`).

**TOFU in the application.** Documented with a `no_run` example in the `tls` module docs:
1. look the server up in the application's store;
2. known → `pin_server_certificate(&mut config, pins)` (or `pin_or_pkix_server_certificate` with the application's
   roots); unknown → the accept-any config, or a PKIX-only config if the application wants PKIX-valid servers to need
   no first-use decision;
3. connect; on `ConnectError::pin_mismatch()` show `presented_pin()`/`presented_certificate()` (changed certificate)
   and stop;
4. unknown server: after TLS, before `Connection::establish` (so before the password is sent), compute
   `CertificatePin::of(leaf, PinAlgorithm::Sha256)`; ask the user (rumble) or apply the application's policy (D-14);
   store `pin.to_string()`.

Fail-closed points: an empty pin list is refused by `pin_server_certificate` (`NoPins`); an unknown algorithm in stored
text is a `PinParseError`, never "no pin".

### 3.6 L4 — key material in freed memory (D-9, D-10)

**What can be done additively.**
- `voice::CryptSetupUpdate` (librumble's own type; fields `[u8; 16]`, all `Copy`, no lifetime): `impl
  zeroize::Zeroize` (wipes the arrays of the current variant in place), `impl Drop` calling it, `impl
  zeroize::ZeroizeOnDrop` (marker). `Clone`, `PartialEq`, `Eq` and the redacted `Debug` stay; each clone wipes itself.
  Adding `Drop` to a type forbids moving **non-`Copy`** fields out of it; every field here is `Copy`, so by-value
  patterns still compile. Checked in both consumers: they only match `Ok(CryptSetupUpdate::UnexpectedShape)`
  (`rumble/net/bridge.rs:1219`, `bot/src/voice/task.rs:404`); T11 compiles both. Inside librumble,
  `VoiceSession::new` and `apply_crypt_setup_update` bind the arrays by reference (`ref key`) so no extra named copy
  is made.
- `mumble_proto::tcp::CryptSetup` (prost) gets `Zeroize` only, not `Drop` (D-9 (A)): `prost_build::Config::
  type_attribute("MumbleProto.CryptSetup", "#[derive(::zeroize::Zeroize)]")` in `proto/build.rs`, `zeroize` added to
  `mumble-proto`'s dependencies (D-10). A consumer then wipes the copies it owns:
  `outcome.crypt_setup.zeroize()` once the `VoiceSession` exists, `message.zeroize()` after
  `apply_crypt_setup_update`, or holds a copy as `Zeroizing<CryptSetup>` (possible once `Zeroize` exists). The rustdoc
  of `HandshakeOutcome::crypt_setup`, `Message::CryptSetup` and `VoiceSession::{new, apply_crypt_setup_update}` says
  so. The call sites the alignment WPs change are listed in §8 (R6-07).
- **Wiping constructors (R6-07), D-9 (A+), not recommended:** `VoiceSession::from_crypt_setup(&mut CryptSetup, ..)`
  and `VoiceSession::apply_crypt_setup_update_wiping(&mut CryptSetup)`, which read the fields and then `zeroize()` the
  source, would make wiping the default for whoever adopts them. They are a second pair of entry points next to the
  existing ones (finding 16 asks to remove such parallel surface), and wave 2 replaces the prost type in this API
  anyway (findings 3 and 17, an own `SecretCryptSetup` with `ZeroizeOnDrop`), so both pairs would be deprecated a few
  weeks later. The same protection is reached by the two `zeroize()` calls of the alignment WPs.

**What cannot be additive, and is left to wave 2.** `Drop` on `mumble_proto::tcp::CryptSetup` breaks the struct-update
syntax `CryptSetup { client_nonce, ..Default::default() }` (error E0509: cannot move out of a type that implements
`Drop`), used by librumble itself (`src/voice.rs:310-312`) and by the bot (`bot/src/io/writer.rs:402-405`). `Drop` on
`HandshakeOutcome` breaks moving its fields out: rumble moves `outcome.channel_states` (`net/bridge.rs:995`), the bot
`outcome.welcome_text` (`bot/src/actor/mod.rs:399`). `Drop` on `Message`/`Event` breaks every `match` that moves a
payload out. The register row F-R1-4 says wave 1 "zeroes them on Drop and keeps Clone"; for these four types that is
not possible without a breaking change, so the plan corrects the row (D-9) and leaves their own-type replacement to
wave 2.

**Residuals, documented, not fixed here.** The TLS plaintext buffers of rustls hold the received `CryptSetup` bytes and
are not zeroized by rustls; librumble's `FrameReader` buffer and the payload copy of the frame
(`src/tcp.rs:345-372`) hold them until overwritten or freed; moves of `Copy` arrays can leave stack copies (zeroize's
own documented limit). Wiping librumble's own read-path copies is D-9 (C); it cannot reach rustls' copies.

### 3.7 L11 and P — counters and `PingStats`

`decrypt_with` (`src/voice_crypto.rs:382-384`), after PR9, under D-11 (B) (rev. 2, R6-09):

```rust
self.good = self.good.wrapping_add(1);                 // upstream `good++` on an unsigned (`CryptStateOCB2.cpp:209`)
self.late = apply_delta(self.late, late_delta);
self.lost = apply_delta(self.lost, lost_delta);

/// Upstream's update of `late`/`lost` (`CryptStateOCB2.cpp:210-221`): a positive delta is added (wrapping at
/// `u32::MAX` as upstream's unsigned `+=`); a negative one is subtracted only when the counter is strictly greater
/// than its magnitude, otherwise the counter is left as it is. Never below zero.
fn apply_delta(counter: u32, delta: i32) -> u32 {
    let magnitude = delta.unsigned_abs();
    if delta >= 0 { counter.wrapping_add(magnitude) } else if counter > magnitude { counter - magnitude } else { counter }
}
```

Under D-11 (A) the last branch would be `counter.saturating_sub(magnitude)` instead; §6.5 gives the expected values of
both. `good` must keep wrapping, not saturate: `transport::TransportPolicy` reads it as a monotonic counter and treats a
smaller value as a restart (ADR-0052 D-1); a saturated counter would look frozen and cause a fallback. `resync` uses
`wrapping_add(1)` the same way (`:191`). The test oracle (`:524`) gets the same rule so the differential tests keep
comparing like with like.

```rust
// ping.rs
impl From<&VoiceCryptState> for PingStats {
    /// The four counters a TCP `Ping` reports, as the official client fills them (`ServerHandler.cpp:650-656`).
    fn from(crypt: &VoiceCryptState) -> Self;
}
```

The doc sentence "All-zero until STEP 6 wires up …" (`src/ping.rs:188-189`) is replaced by one that points to this
conversion.

### 3.8 L12 — `Debug`

All hand-written, none prints key, nonce, replay history or audio:

| Type | Output |
| --- | --- |
| `VoiceCryptState` | `VoiceCryptState { good, late, lost, resync, .. }` (`finish_non_exhaustive`) |
| `VoiceSession` | `VoiceSession { format, decode_channels, senders: <decoder_count>, max_decoders, crypt: <VoiceCryptState as above>, .. }` |
| `codec::Encoder`, `codec::Decoder` | `Encoder { channels, .. }`, `Decoder { channels, .. }` |
| `mumble_crypto::CryptOcb2` | `CryptOcb2 { .. }` |

The new types of this WP derive or implement `Debug` too (§3.5).

### 3.9 L14 — `unwrap` and `assert`

- `parse_legacy_ping`: `let Some((head, rest)) = data.split_first_chunk::<12>() else { return None };` then
  `split_first_chunk::<4>()` on the head and the rest (stable since Rust 1.77; MSRV 1.85), no `unwrap`; same results
  for every input (test over lengths 0..=40).
- `read_f32`: a private `read_raw_array::<4>()` returning `[u8; 4]` replaces `try_into().expect(..)`.
- `src/voice_crypto.rs:233` and `:368`: a comment naming the invariant above each `assert_eq!` ("every caller sizes
  `out` from the plaintext length: `encrypt`, `encrypt_into`"; "`decrypt_to_plain` and `decrypt` size the slice from
  the `n` they are given"). They stay asserts: a violation is a bug in this crate, not input. `:368` waits for PR9.

### 3.10 Ownership, concurrency, cancellation

- No task, thread, lock or channel is added. `VoiceSession` stays single-owner (`&mut self`); the eviction counter is a
  plain field.
- The verifiers are immutable after construction (`Arc<[CertificatePin]>`, `Arc<CryptoProvider>`,
  `Arc<WebPkiServerVerifier>`), `Send + Sync` as rustls requires; they are shared by every connection made with the
  config.
- `connect_host_with` runs `acquire` and the hook on the caller's task; dropping its future drops the pending
  reservation future, the unrun hook and the half-built connection, as `connect_host` does.
- Zeroization happens in `Drop`, synchronously, in whichever task drops the value.

---

## 4. Public API changes and the additivity check

| Item | Change | Why it is additive |
| --- | --- | --- |
| `udp::legacy::VarintReader::read_u64` | > 8 nested `0xF8` markers → `Err(UnexpectedEof)` | Same signature; input that upstream rejects |
| tunnel decoders (`decode_tunnel_packet*`) | payload > 1024 bytes → `Err(UnrecognizedPacket)` | Same signature and variant, same meaning (a tunnel is never decrypted); Murmur never sends such a payload (§2.1) |
| UDP decoders (`decode_packet*`) | unchanged (D-8 (B)) | — |
| `voice::DEFAULT_MAX_DECODERS`, `VoiceSession::{max_decoders, set_max_decoders, decoder_count}` | new | New items; eviction is a new behaviour bounded by a public cap |
| `connect::connect_host_with`, `ConnectStage::Budget` | new | `ConnectStage` is `#[non_exhaustive]`; only the new function produces the variant |
| `tls::{PinAlgorithm, CertificatePin, PinParseError, NoPins, CertificatePinMismatch, pin_server_certificate, pin_mismatch}`, `ConnectError::pin_mismatch`; under D-1 (d) `tls::pin_or_pkix_server_certificate` | new | New items; configs built without them behave as before |
| `voice::CryptSetupUpdate` | `+ Zeroize, Drop, ZeroizeOnDrop` | Fields are `Copy`, no lifetime, so no pattern stops compiling and no borrow is extended; consumers checked (§3.6) |
| `mumble_proto::tcp::CryptSetup` (D-9 (A)) | `+ Zeroize` | A trait impl; no `Drop` |
| `ping::PingStats` | `+ From<&VoiceCryptState>` | A trait impl |
| `VoiceSession`, `VoiceCryptState`, `Encoder`, `Decoder`, `CryptOcb2` | `+ Debug` | A trait impl |
| `VoiceCryptState` counters | `late`/`lost` never below zero (upstream's rule); `good`/`resync` wrap explicitly | Values that were wrong (`u32::MAX` after a late packet) |
| Cargo | `mumble-client` → `aws-lc-rs` (feature `rustls`, D-3 (A)); `mumble-proto` → `zeroize` (D-9 (A)) | No new package in `Cargo.lock`; same feature set of `aws-lc-rs` as rustls activates (checked with `cargo tree -e features`) |

Breaking-change check: no existing signature, field, bound or exhaustive enum changes in this WP's commits (PR9's
signature change is its own, R6-08). A trait method named `zeroize` or `pin_mismatch` in a consumer's scope could in
theory make a call ambiguous; neither consumer has one (T11 compiles both). MSRV 1.85: `split_first_chunk` 1.77,
`unsigned_abs` 1.51; `clippy::incompatible_msrv` in the gate.

---

## 5. Cryptographic primitives touched, and how each is replaced (RFC 7696)

| Primitive | Where | Named in one place | Carried by the data | Replacement |
| --- | --- | --- | --- | --- |
| SHA-256 certificate pin (new) | `tls` | `PinAlgorithm` (closed, `#[non_exhaustive]`), mapped to the implementation in one private function | Yes: `sha256:` prefix of the text form, `algorithm()` of the value | Add a variant (SHA-384/SHA-512/SHA3 are in aws-lc-rs) and its arm; old stored pins keep their prefix and keep working; the application's configuration chooses, the server cannot (no downgrade). Post-quantum: a hash pin is not broken by Shor; Grover leaves SHA-256 128-bit preimage security, SHA-384 is the path if more is wanted |
| SHA-1 (upstream's digest) | — | not offered | — | Deliberately absent from the closed set (collision attacks; NIST SP 800-131A) even though the official client stores SHA-1 digests; an importer of upstream's database would re-pin |
| PKIX chain signatures (D-1 (d)) | `tls`, through rustls's `WebPkiServerVerifier` | the rustls `CryptoProvider` (aws-lc-rs), `config_builder` | the certificates' own algorithm identifiers (RFC 5280) | Follows the provider's supported algorithms; ML-DSA (FIPS 204) certificates are verifiable when the provider offers them; the roots are the application's |
| TLS handshake signatures | `tls` verifiers | the same provider | negotiated by TLS | Unchanged by this WP; every verifier uses the same provider helper, so a provider with ML-DSA applies to all at once |
| OCB2-AES-128 (voice) | `voice_crypto`, `mumble-crypto` | `CryptOcb2` | protocol-defined (`CryptSetup`) | Fixed by the Mumble protocol and chosen by the server; this WP only wipes and counts around it. A replacement is an upstream protocol change |

`zeroize` is memory hygiene, not a primitive.

---

## 6. Tests

All in-process; no real server. Every test that proves a fix is first run against the unfixed code in a scratch copy
with its own `CARGO_TARGET_DIR` (LESSONS L9, L10, L16, L18), and the fail-before result goes in the commit body.
Tasks with timers or orderings (T3, T5, T7) also run mutants (LESSONS L22, R6-05) and report the survivors.

### 6.1 L1 (regression of finding 1)

| Test | Module | Proves |
| --- | --- | --- |
| `a_long_chain_of_negation_markers_is_an_error_not_a_stack_overflow` | `udp::legacy` | `read_u64` on `[0xF8; 1_000_000]` + `[0x00]` returns `Err(UnexpectedEof)` in a thread built with a 64 KiB stack (`std::thread::Builder::stack_size`); before the fix the process aborts (fail-before recorded) |
| `negation_markers_follow_upstream` | `udp::legacy` | `[0xF8, 0x05]` → `!5`; `[0xF8, 0xF8, 0x05]` → `5`; 8 markers + `0x05` → `5`; 9 markers → `Err` (D-7 (A)); the `0xFC` short case unchanged |
| existing `varint_*` round trips | `udp::legacy` | unchanged results for every value `write_varint` produces |
| `the_tunnel_size_boundary` | `voice` | **raw decoders** (`decode_tunnel_packet_raw`, `_raw_ref`), both wire formats: a valid `Audio` payload padded to exactly 1024 bytes (Opus bytes are not decoded on this path) → `Ok`; 1025 bytes → `UnrecognizedPacket` (R6-13) |
| `the_tunnel_size_boundary_with_opus` | `voice` | **decoding paths** (`decode_tunnel_packet`, `_into`), protobuf format: a real encoder frame placed in an `Audio` message padded to 1024 bytes with positional data (a field the decoder ignores) → `Ok` with PCM; the same padded to 1025 → `UnrecognizedPacket`, `pcm` unchanged (R6-13) |
| `the_reported_tunnel_does_not_abort` | `voice` (`legacy-udp`) | the review's reproduction: a legacy session, payload `0x80` + 100 000 × `0xF8`, called on a 256 KiB-stack thread → `Err(UnrecognizedPacket)`; and `0x80` + 1 000 × `0xF8` (under the size limit, through the varint path) → `Err` |
| `a_1028_byte_datagram_still_decodes` | `voice` | a datagram whose plaintext is 1024 bytes (1028 on the wire, Murmur's maximum) decrypts and decodes as before (pins D-8 (B), R6-01) |

### 6.2 L5

| Test | Module | Proves |
| --- | --- | --- |
| `decoders_never_exceed_the_cap` | `voice` | cap 4, 10 senders → `decoder_count() == 4`; all packets decode |
| `the_least_recently_heard_sender_is_evicted` | `voice` | senders 1-4, then 1 again, then 5 → 2 evicted, 1 kept |
| `an_evicted_sender_decodes_again` | `voice` | the evicted sender's next packet decodes with a fresh decoder |
| `lowering_the_cap_evicts_at_once` | `voice` | 6 decoders, `set_max_decoders(2)` → the two most recent remain |
| `the_tunnel_path_is_capped_too` | `voice` | as the first, through `decode_tunnel_packet_into` |
| `the_default_cap` | `voice` | `max_decoders() == DEFAULT_MAX_DECODERS` on a new session |
| `a_new_sender_beyond_the_cap_costs_at_most_one` | `tests/alloc_free_voice.rs` | cap 3, senders 1-3 warm, then senders 4-8: the first packet of each costs ≤ 1 allocation, steady state 0 |
| `churn_at_a_large_cap_allocates_nothing` | `tests/alloc_free_voice.rs` | cap 256 (above hashbrown's group width, where `remove` can leave tombstones), filled, then 100 000 packets from new senders, each evicting one: **0 Rust allocations** per packet after warm-up (R6-04). If it fails with the reservation, the implementer stops and reports; the slab of §3.3 is the fallback |

Mutant (T3): eviction by `max(last_heard)` instead of `min` must fail `the_least_recently_heard_sender_is_evicted`;
removing the reservation must fail `churn_at_a_large_cap_allocates_nothing` (if it survives, the test does not reach
the tombstone case, and the implementer raises the sender count until it does or reports it).

### 6.3 L9 (paused clock, fakes, in `connect/dial.rs`)

| Test | Proves |
| --- | --- |
| `budget_is_acquired_before_each_address_in_order` | `acquire` sees addresses 1, 2, 3 in order, each before its TCP connect starts, never twice |
| `the_hook_runs_at_tcp_completion` | success and TCP error: the hook runs once, at the completion instant |
| `the_hook_is_dropped_unrun_on_a_tcp_timeout` | a hook with a `Drop` probe: not called, dropped at the 30 s window |
| `the_wait_for_budget_ends_at_the_deadline` | `acquire` pending forever, deadline 5 s → `TimedOut { stage: Budget, overall: true, after: 5 s }` |
| `the_wait_for_budget_is_not_in_the_connect_window` | `acquire` resolves after 40 s, no deadline → the attempt still gets its full 30 s window |
| `no_address_is_acquired_after_the_deadline` | first address fails at the deadline → no second `acquire` |
| `a_tls_error_stops_before_the_next_acquire` | TLS error on address 1 → `acquire` called once |
| `connect_host_with_reaches_a_tls_server` | real listener + test TLS server: one `acquire`, the hook ran |
| `connect_futures_are_send` (extended) | `connect_host_with` with `Send` closure and future is `Send` |
| `a_local_acquire_compiles` | `connect_host_with` with an `acquire` capturing `Rc` state, awaited on a current-thread runtime (no `Send` bound, R6-06) |
| `budget_stage_display` | `ConnectStage::Budget` text and `ConnectError::stage()` |

Mutants (T5, R6-05), each must make at least one row fail: removing the deadline check before `acquire`; waiting for
`acquire` inside the per-address `stage_end` window; running the hook before the TCP result; calling `acquire` after a
TLS error.

### 6.4 L10

| Test | Proves |
| --- | --- |
| `sha256_matches_the_fips_vector` | the private digest of `"abc"` is the FIPS 180-4 example value |
| `pin_text_round_trip` | `Display` gives `sha256:` + 64 lower-case hex; `FromStr` reads it back, also upper-case and colon-separated |
| `pin_parse_errors` | `sha1:…`, `md5:…` → `UnknownAlgorithm`; odd or non-hex digits → `InvalidHex`; 31/33 bytes → `WrongLength`; **a bare 64-hex digest and a bare `AB:CD:…` digest → `MissingAlgorithm`** (R6-10) |
| `from_digest_checks_the_length` | 32 bytes ok; 20 → `WrongLength` |
| `pinned_config_connects_to_the_pinned_server` | in-process TLS (`test_support::test_server_config`): `pin_server_certificate` with the test certificate's pin → handshake succeeds |
| `a_wrong_pin_fails_the_tls_handshake_before_any_message` | wrong pin → `connect_with_config` errs; `pin_mismatch(&err)` returns the presented certificate (`== TEST_CERT_DER`) and pin; the server side receives no Mumble frame |
| `any_of_several_pins_is_enough` | `[wrong, right]` → succeeds |
| `pins_work_with_a_client_certificate` | `client_config_with_client_auth` + pins: the server sees the client certificate and the handshake succeeds; with a wrong pin it fails |
| `no_pins_is_refused` | `pin_server_certificate(.., vec![])` → `Err(NoPins)`, config unchanged |
| `connect_address_reports_the_mismatch` | real listener, wrong pin → `ConnectError::Tls`, `err.pin_mismatch().is_some()`, `stage() == TlsHandshake` |
| `a_stored_ticket_does_not_skip_the_pin` | an accept-any connection stores a session ticket; a clone of that config pinned with a wrong pin, to the same server, fails (rustls ties resumption to the verifier; R6-11) |
| `pinning_replaces_the_verifier` | a second `pin_server_certificate` call replaces the first set (old pin now refused) |
| `pkix_or_pin_accepts_a_valid_chain` (D-1 (d)) | a test CA and a leaf for `librumble-test.invalid`, as fixed DER fixtures (long validity) committed under `crates/mumble-client/tests/fixtures/` with the command that made them in the work log, so no certificate generator becomes a dev-dependency; roots = that CA; no pin → connects |
| `pkix_or_pin_falls_back_to_the_pin` (D-1 (d)) | the self-signed test certificate (no anchor): wrong pin → mismatch with `pkix_error().is_some()`; right pin → connects |
| `pkix_or_pin_checks_the_name` (D-1 (d)) | valid chain, wrong server name, no pin → mismatch |
| `an_unpinned_config_is_unchanged` | the existing `tls` tests pass untouched |

Mutants (T7): accept when the pin list is empty; skip the PKIX name check; skip the signature helper in the pinned
verifier (the existing signature tests must catch it).

### 6.5 L4, L11, P, L12, L14

| Test | Module | Proves |
| --- | --- | --- |
| `crypt_setup_update_zeroizes` | `voice` | `zeroize()` turns key and nonces to zero in each variant; a compile-time check `fn assert_zod<T: ZeroizeOnDrop>()` for `CryptSetupUpdate`; `Drop` calls `zeroize` (by construction, one line, reviewed) |
| `crypt_setup_zeroizes` (D-9 (A)) | `mumble-proto` | `CryptSetup::zeroize()` leaves `key`, `client_nonce`, `server_nonce` `None` |
| `a_late_packet_never_takes_lost_below_zero` | `voice_crypto` | sender encrypts p1, p2, p3; receiver decrypts p1, resyncs its decrypt IV to the sender's (`apply_decrypt_iv_resync`), then decrypts p2 late → `late == 1`, `lost == 0` (before the fix `u32::MAX`); same under (A) and (B) |
| `lost_follows_upstream_for_late_packets` | `voice_crypto` | p3 then p1, p2: `lost` 2 → 1 → **1** under D-11 (B) (upstream: `1 > 1` is false, the counter stays); under (A) the last value is 0. The test is written for the chosen option (R6-09) |
| `good_and_resync_wrap_like_upstream` | `voice_crypto` | with `good`/`resync` at `u32::MAX` (test sets the private field) → 0 after one more, no panic in debug |
| `ping_stats_from_crypt_state` | `ping` | equals the four getters after some traffic |
| `debug_redacts_key_material` | `voice_crypto`, `voice`, `codec`, `mumble-crypto` | outputs as §3.8; for a state built with key `[0xAB; 16]` and nonces `[0xCD; 16]` the text has no `171`, `205`, `ab`, `cd` byte runs and no field named `key`/`nonce`/`history` |
| `legacy_ping_parse_is_total` | `udp::legacy` | lengths 0..=40, all-zero and random bytes: never panics; 12/24-byte cases equal the old results |

### 6.6 Gate (every task)

`cargo fmt --check` && `cargo clippy -p <crate> --all-targets -- -D warnings` && the whole suite of every crate the task
touches (LESSONS L6, L14): `mumble-client` with default features, `--no-default-features --features legacy-udp` and
`--no-default-features`; `mumble-crypto`, `mumble-proto` when touched; `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps
-p <crate>` for tasks that change docs; `cargo deny check` for tasks that change `Cargo.lock`. Steps chained with `&&`
(L12). `CARGO_BUILD_JOBS=2`, one compile at a time, never the whole workspace repeatedly.

---

## 7. Tasks

One implementer, one worktree (`/home/user/librumble-wp-l06`), tasks in order; Conventional Commits; files staged by
explicit path; push after every commit (L8). The column **C** marks tasks that touch the connection, keep-alive, voice
or budget paths: the reviewer runs librumble-bot's Murmur conformance once, at the end of the WP, with the bot patched
to the WP's last commit (`librumble-bot/CLAUDE.md`, "Conformance tests against Murmur"). It is needed for L1b, L9, L10,
L11 and L4 even though the bot's code does not change, because the bot runs over the changed decoders and counters.

| # | Task | Files | Tests (§6) | Commit | C | Depends |
| --- | --- | --- | --- | --- | --- | --- |
| T0 | Owner decisions recorded in an ADR (next free number of the shared sequence, checked in `near/docs/decisions`); plan status "Accepted"; plan revised where the answers differ | `porting/decisions/ADR-<n>-review-fixes-wave-1.md`, this plan | — | `docs(porting): accept the WP-L06 plan and record ADR-<n>` | | owner |
| T1 | L1a: iterative `read_u64` with the nesting limit; rustdoc of `read_u64` and `UnexpectedEof` | `src/udp/legacy.rs` | §6.1 rows 1-3 | `fix(legacy-udp): decode the 0xF8 varint marker without recursion` | yes | T0 |
| T2 | L1b: tunnel size check; rustdoc of the tunnel decoders; the 1028-byte datagram regression test | `src/voice.rs` | §6.1 rows 4-7 | `fix(voice): refuse tunnelled voice larger than MAX_UDP_PACKET_SIZE` | yes | T1 |
| T3 | L5: decoder cap, eviction, capacity reservation; mutants of §6.2 | `src/voice.rs`, `tests/alloc_free_voice.rs` | §6.2 | `feat(voice): cap the per-sender Opus decoders` | yes | T2 |
| T4 | L4: `CryptSetupUpdate` `Zeroize`/`Drop`/`ZeroizeOnDrop`, by-reference bindings, rustdoc of the residuals; under D-9 (A) `Zeroize` for the prost `CryptSetup` (separate commit) | `src/voice.rs`, `src/handshake.rs`, `src/message.rs` (rustdoc only); `proto/build.rs`, `proto/Cargo.toml`, `proto/src/lib.rs` (test), `Cargo.lock` | §6.5 rows 1-2 | `feat(voice): zeroize CryptSetupUpdate on drop`; `feat(proto): implement Zeroize for CryptSetup` | yes | T3 |
| T5 | L9: `connect_host_with`, `ConnectStage::Budget`, `connect_host` over it; mutants of §6.3 | `src/connect.rs`, `src/connect/dial.rs` | §6.3 | `feat(connect): reserve a connection budget per address in connect_host_with` | yes | T0 |
| T6 | L10 part 1: `PinAlgorithm`, `CertificatePin`, `PinParseError`, the digest function, `aws-lc-rs` edge | `src/tls.rs`, `Cargo.toml`, `Cargo.lock` | §6.4 rows 1-4 | `feat(tls): add certificate pins with a named hash algorithm` | | T0 |
| T7 | L10 part 2: pinning verifier, `pin_server_certificate`, `NoPins`, `CertificatePinMismatch`, `pin_mismatch`, `ConnectError::pin_mismatch`; under D-1 (d) `pin_or_pkix_server_certificate` (separate commit); module docs with the TOFU `no_run` example; mutants of §6.4 | `src/tls.rs`, `src/connect.rs`, test fixtures if needed | §6.4 rows 5-16 | `feat(tls): pin the server certificate in the TLS handshake`; `feat(tls): accept a PKIX-valid chain or a pinned certificate` | yes | T5, T6 |
| T8 | L11 + P: counters; `From<&VoiceCryptState> for PingStats`; `PingStats` doc | `src/voice_crypto.rs`, `src/ping.rs` | §6.5 rows 3-6 | `fix(voice-crypto): keep the late and lost counters from wrapping below zero`; `feat(ping): build PingStats from a VoiceCryptState` | yes | T0, PR9 merged (D-12) |
| T9 | L12: `Debug` impls | `src/voice.rs`, `src/voice_crypto.rs`, `src/codec.rs`; `crypto/src/lib.rs` | §6.5 row 7 | `feat(voice): implement redacting Debug for the voice and codec types`; `feat(mumble-crypto): implement Debug for CryptOcb2` | | T3, T8 |
| T10 | L14: `parse_legacy_ping`, `read_f32`; invariant comments at `voice_crypto.rs` asserts | `src/udp/legacy.rs`, `src/voice_crypto.rs` | §6.5 row 8 | `refactor(legacy-udp): parse legacy pings without unwrap`; `docs(voice-crypto): name the invariants of the length asserts` | | T1, T8 |
| T11 | **Consumer checks** (rev. 2, R6-02), see below | `porting/WP-L06.md` | the consumers' suites | — | | T1-T10 |
| T12 | Work log `porting/WP-L06.md` (what changed, tests, fail-before evidence, mutant survivors, consumer results, the F-R1-4 correction, the register rows of §11); README "Status" bullet; the rows move into `porting/FOLLOW-UPS.md` only after branch `claude/vibrant-planck-m2scxi` (which adds that file, `87ec13e`) has merged and this branch is rebased on it (R6-12) | `porting/WP-L06.md`, `README.md`, then `porting/FOLLOW-UPS.md` | — | `docs(porting): add the WP-L06 work log` | | T11 |

**T11 in detail.** Scratch worktrees of both consumers, each with its own `CARGO_TARGET_DIR` (or the consumer's shared
one), an uncommitted `[patch."https://github.com/Mello-Bot/librumble"]` added only for the second run, nothing committed
in either consumer. The WP head includes PR9 (D-12 (A)). Free disk is checked with `df -h /` before each heavy build
(about 56 GB free on `/` on 2026-12-11; a rumble build needs 10-20 GB, the bot 2-3 GB); scratch targets are removed
afterwards (L16).
- (a) librumble-bot `271e712`: **baseline** at its own pin (`ac75709`), then with the patch:
  `cargo check --all-targets` && `timeout 1800 cargo test -p mumble-bot` (all test binaries and the README doc tests;
  the Murmur conformance is `#[ignore]`d and does not run) && `timeout 600 cargo test -p mumble-bot-fake`. Any test that
  passes in the baseline and fails with the patch is a WP-L06 regression and goes back to its task.
- (b) rumble `5893ccd`: **baseline** at its own pin `c156822`, then at `ac75709` (separates the effects of WP-L05,
  which rumble has not adopted yet), then with the patch at the WP head: `cargo check -p rumble --all-targets` &&
  `timeout 1800 cargo test -p rumble --lib net::` each time. The system libraries gpui/cpal need are installed first if
  the container lacks them (`rumble/CLAUDE.md`), which is a machine change the orchestrator approves; if it is not
  approved or the disk is short, (b) is limited to `cargo check` and the work log says so. A difference that appears
  between `c156822` and `ac75709` belongs to WP-L05 and is reported to the rumble WP, not here.
- (c) a prototype, in the bot's scratch copy and not committed, of `connect_host_with` with a hook owning the bot's
  `Slot<'_>` and of `pin_server_certificate` on a clone of the identity config, compiled and run against
  `bot/tests/connect_loopback.rs`, to prove the signatures fit (§3.4). A failure that needs an API change goes back to
  T5-T7.

**Parallel lanes (optional).** T5-T7 (`connect.rs`, `connect/dial.rs`, `tls.rs`, `Cargo.toml`) and T1-T4, T8-T10
(`udp/legacy.rs`, `voice.rs`, `voice_crypto.rs`, `ping.rs`, `codec.rs`, `mumble-crypto`, `mumble-proto`) touch
disjoint source files; they meet only in `Cargo.lock` (T4 and T6, different package entries). Two implementers would
need two worktrees and two `target/` directories and take both compile slots; the plan recommends one implementer in
order, and the lanes only if the owner wants speed.

**Commit type note (LESSONS L5).** T3, T4, T5, T6, T7, T8 (P), T9 add public API, so they are `feat` even where they
fix a finding; T1, T2, T8 (L11) change behaviour of existing API only, so `fix`; T10 is `refactor`/`docs`.

---

## 8. Impact on the consumers (their own work packages, after this WP)

### 8.1 rumble

- **Unchanged without code changes**, except behaviour: oversize tunnels from a non-conforming server are refused; a
  legacy server can no longer abort the process; at most `DEFAULT_MAX_DECODERS` decoders; the `Ping` it sends never
  reports `u32::MAX` lost. The pin move also brings WP-L05 (rumble is at `c156822`) and PR9.
- **May adopt:** `PingStats::from(session.crypt_state())` instead of `net/voice.rs:1087-1089`; `Debug` derives instead
  of hand-written ones; `set_max_decoders` from `ServerConfig.max_users`; under D-9 (A) `zeroize()` on the copies it
  owns: `outcome.crypt_setup` after `VoiceSession::new` (`net/voice.rs:593-606`) and each `CryptSetup` message after
  `apply_crypt_setup_update` (`net/voice.rs:1075`, `net/bridge.rs` where it routes the message).
- **Certificates:** rumble keeps its `TrustStore` and its prompt. It can replace `trust_store::digest_of` (and the
  `sha2` dependency) with `CertificatePin::of`, and move the check into the TLS handshake: a stored digest becomes
  `CertificatePin::from_digest(PinAlgorithm::Sha256, &digest)` and `pin_server_certificate`; a mismatch arrives as
  `ConnectError::pin_mismatch()` with the presented certificate for `NetEvent::CertificateUntrusted`. Its file stores
  bare hex without an algorithm; reading old entries as SHA-256 and writing the `sha256:` form is a migration in
  rumble (crypto-agility rule 2). Under D-1 (d) rumble may also become PKIX-first like the official client (a root
  store is then rumble's dependency decision); a user would no longer be prompted for a server with a valid public
  certificate.
- **Budget:** rumble has none; `connect_host_with` lets it add one without rewriting the address loop.

### 8.2 librumble-bot

- **Unchanged without code changes**; tunnels above 1024 bytes are refused by `decode_tunnel_packet_raw_ref`.
- **Certificates (the reason for L10):** a bot WP adds pins and, under D-1 (d), roots to `BotConfig`, and
  `TcpTlsConnector` clones the identity's `ClientConfig` and installs the verifier. Without either, behaviour is
  unchanged (accept-any); that WP must decide the default (D-14).
- **Budget:** the bot may replace its own resolve and address loop (`bot/src/connect.rs:207-334`) with
  `connect_host_with` and a hook owning its `Slot`; T11 (c) proves it fits. It gains the library's resolution timeout
  and overall deadline; its error mapping gets `ConnectStage::Budget`. **Behaviour change if it adopts it (R6-06):** the
  library's loop stops after a TLS error, while the bot's own loop moves on to the next address after any error
  (`bot/src/connect.rs:300-334`); with a pin mismatch, stopping is the right outcome, but it is a change the bot WP
  states.
- **Key material:** under D-9 (A) `outcome.crypt_setup.zeroize()` after the voice task has built its session
  (`bot/src/actor/mod.rs:373`, `bot/src/voice/mod.rs` where the session is created) and on each forwarded
  `CryptSetup` after `apply_crypt_setup_update` (`bot/src/voice/task.rs:357`).
- `PingStats::from` replaces the three hand-built sites. `CredentialsGuard` stays until wave 2 (finding 3).

### 8.3 near

near changes nothing in this WP. Its bots run unattended, so the question of D-14 is near's in practice: with the bot's
support, a near WP would store per Mumble client a pin (a database column, a field of the client API and of the
frontend form, validated with `CertificatePin::from_str`) and/or rely on PKIX with a root store, or record the first
certificate seen per client (TOFU in the database) and stop the client with a clear status on a change. That is an API
change of near and its own owner decision; it is listed here so the owner sees the whole chain.

---

## 9. Risks

| Risk | Mitigation |
| --- | --- |
| A legitimate server sends a tunnel above 1024 bytes | Murmur cannot (§2.1 margin); uMurmur cannot (adversary's check); Grumble not checked (register row) |
| A server sends datagrams above 1024 bytes | Not limited in wave 1 (D-8 (B)); Murmur's 1025-1028-byte datagrams keep decoding (test) |
| Eviction degrades audio on a server with more simultaneous speakers than the cap | Only the concealment state is lost; the cap is public and settable; D-6 gives the memory against the default |
| The map reallocates at the cap despite the reservation | `churn_at_a_large_cap_allocates_nothing` with a mutant that removes the reservation; the slab is the fallback |
| `Drop` on `CryptSetupUpdate` breaks a pattern somewhere | Fields are `Copy`, no lifetime; both consumers compiled in T11 |
| Zeroization is partial (rustls buffers, frame buffer, stack moves, prost copies the consumer forgets) | Documented on the types and in the work log; call sites listed in §8; wave 2 replaces the prost type in the API |
| A pin covers the whole certificate: a renewed certificate fails | D-1 (d): a PKIX-valid renewal is accepted without a re-pin; several pins for a planned change |
| A bot without pins or roots still sends its password to any server | Unchanged until the bot WP; D-14 asks the owner for its default |
| `aws-lc-rs` direct edge drifts from the version rustls uses | Same major (1.x), resolved to one package; `cargo deny` and `cargo tree -d` in T6's gate |
| PR9 conflicts with T8/T9/T10 in `voice_crypto.rs` and `mumble-crypto` | D-12: those tasks start after PR9 merges and rebase on it; T1-T7 do not touch PR9's files |
| The wave is read as a minor release | §header version note: PR9 makes it major |
| A consumer regression is found only by the conformance run | T11 runs both consumers' suites against a baseline first |
| MSRV 1.85 | §4; `clippy::incompatible_msrv` |
| The conformance run is skipped | T12 refuses to close the WP without the reviewer's conformance result or the owner's waiver |

---

## 10. Decisions for the owner

Each decision is numbered, lists its options and ends with a recommendation. The recommended option is marked.

### D-1 — L10: how the server certificate is verified (the brief's open decision; option (d) new in rev. 2)
- (a) **TOFU with a store supplied by the caller:** the library defines a `ServerTrustStore` trait that the verifier
  calls during the TLS handshake. Cons: rustls's verifier is synchronous, so the store's I/O (rumble's file, near's
  PostgreSQL) runs inside the handshake, or must be loaded beforehand, which is (b); the first-use policy would be frozen
  in the library.
- (b) **SHA-256 fingerprint from configuration only:** `pin_server_certificate`, the pin type and the typed mismatch.
  Simplest; no help for a first connection; every certificate renewal needs a new pin.
- (c) **Pins plus the parts of TOFU** (rev. 1's recommendation): (b) plus `CertificatePin::of` after TLS and the
  presented certificate in the mismatch; store and first-use policy in the application. This is rumble's model, a
  pin-only subset of the official client's.
- (d) **Recommended: the official client's model, "PKIX valid, or pinned", plus (c)'s parts.** An additional function
  `pin_or_pkix_server_certificate(config, pins, roots)` accepts a certificate whose chain validates for the server name
  against **roots supplied by the application**, or that matches a pin (§3.5). No dependency in the library (rustls's
  `WebPkiServerVerifier`, webpki already built); the root store (webpki-roots, the system's certificates) is the
  application's dependency and its own decision. Why: a public Murmur with a Let's Encrypt certificate renews every
  60-90 days, by default with a new key; with pins only, every unattended bot on that server stops at the next
  reconnect until someone re-pins it (neither a certificate nor an SPKI pin survives), while the official client
  connects without a prompt. Self-signed servers keep working through pins or TOFU. Cost: one more public function and
  its tests (T7), and a decision per application about roots.

### D-2 — L10: what a pin covers
- (A) **Recommended:** the DER of the whole leaf certificate (rumble's stored digests, upstream's digest; no parser).
  An SPKI pin is a later additive constructor.
- (B) Also the public key (SPKI; RFC 7469, DANE selector 1, OWASP's preference), through a direct `rustls-webpki` edge.
  It survives a renewal with the same key only, which certbot does not do by default; D-1 (d) covers renewals better.
- (C) SPKI only: incompatible with rumble's stored digests.

### D-3 — L10: where SHA-256 comes from (a dependency decision)
- (A) **Recommended:** `aws-lc-rs` as a direct, optional dependency of `mumble-client` under feature `rustls`
  (`aws_lc_rs::digest`). Licence ISC AND (Apache-2.0 OR ISC) (`aws-lc-sys` adds OpenSSL-style terms), maintained by
  AWS, already compiled and linked as rustls's provider (verified on musl, ADR-0012 D6): no new package, no new C
  code. Infallible API; SHA-384/SHA-512/SHA3 available for agility.
- (B) No new edge: the provider's hash through a TLS 1.3 cipher suite (`SupportedCipherSuite::tls13()`, rustls public
  API). Indirect, fallible, only SHA-256/384.
- (C) `sha2` (RustCrypto, MIT OR Apache-2.0, pure Rust): a new package in librumble's graph for what the linked
  provider already does.

### D-4 — L10: the text form of a pin
- (A) **Recommended:** `sha256:` + 64 lower-case hex digits; after the prefix the parser also accepts upper case and
  `:` between bytes (what Mumble users see); a bare digest is refused as "missing algorithm".
- (B) W3C Subresource Integrity form `sha256-<base64>`.
- (C) OpenSSH form `SHA256:<base64 without padding>`.

### D-5 — L9: shape of the budget hook
- (A) **Recommended:** `connect_host_with(.., acquire)`: `acquire(address)` is awaited before each address and yields
  that attempt's `on_tcp_connected` hook; the wait is bounded by the overall deadline and reported as the new
  `ConnectStage::Budget`. Fits the bot's async `Slot` without a new trait; no `Send` bound beyond the hook's.
- (B) A trait with a GAT permit (`AttemptBudget`, `AttemptPermit`). Same power, more to implement.
- (C) The review's sketch: a synchronous `FnMut(SocketAddr)` notification. Cannot wait for a slot, so the bot's budget
  cannot use it.
- Sub-choice: the budget wait reported as (i) **recommended** `ConnectStage::Budget`, or (ii) `TcpConnect` with
  `overall: true` (no new variant, but names a stage that had not started).

### D-6 — L5: bounding the decoders
- (A) **Recommended:** a public cap with least-recently-heard eviction and the map's capacity reserved when the cap is
  set (so the voice path stays allocation-free at the cap); default 256.
- (B) Refuse a packet beyond the cap with an error: a new `VoiceSessionError` variant is breaking (finding 7); wave 2
  at the earliest.
- (C) Decode only senders the caller declares (upstream drops unknown sessions, `ServerHandler.cpp:315-321`): needs
  the user list in the library (A1) or a callback on the hot path.
- **Memory the default bounds:** one libopus decoder state is roughly 18 KB mono and 26 KB stereo (an estimate from
  libopus's state layout; T3 measures `opus_decoder_get_size` and records the figure in the work log). So 256 decoders
  are at most about 5-7 MB per session, against a malicious server; a normal session holds one decoder per person who
  has spoken. Default **256** (recommended); **1000** (Murmur's default `users`, `Meta.cpp:101`, about 18-26 MB worst
  case); or the consumer sets it from `ServerConfig.max_users`.

### D-7 — L1: nested negation markers
- (A) **Recommended:** upstream's rule: up to 8 nested markers, each negating once; a ninth is an error
  (`PacketDataStream.h:247-256`). Same results as upstream for every input.
- (B) One marker only, a nested one is malformed. Refuses what the official client accepts.

### D-8 — L1: a size limit on UDP datagrams too (recommendation changed in rev. 2, R6-01)
- (A) Refuse UDP datagrams above 1024 bytes before decryption, as the official client does. In wave 1 the only
  additive way is an existing variant: `UnrecognizedPacket` breaks the resync contract (both consumers treat it as
  "decrypted"; spoofed oversize datagrams would postpone the resync request), and `Decrypt(TooShort)` gives the wrong
  name. It would also drop Murmur's legitimate 1025-1028-byte datagrams (`Server.cpp:1096-1133`).
- (B) **Recommended:** no datagram limit in wave 1; the varint fix already removes the abort on UDP, and the consumers'
  receive buffers bound the size. Register for wave 2 a pre-decryption refusal with its own `DecryptError::TooLong`
  (once finding 7 makes `DecryptError` `#[non_exhaustive]`), treated by `ResyncRule` as "neither a failure nor good",
  with the 1024-or-1028 question decided in that plan.

### D-9 — L4: scope of the key-material wiping (and a correction of F-R1-4)
- (A) **Recommended:** `CryptSetupUpdate` zeroizes on drop (keeps `Clone`); the prost `CryptSetup` implements
  `Zeroize` (no `Drop`), so consumers wipe the copies they own (call sites in §8) or hold them in `Zeroizing<_>`;
  residuals documented; `Drop` on `CryptSetup`/`HandshakeOutcome`/`Message`/`Event` moves to wave 2 (E0509 at
  `src/voice.rs:310-312`, `bot/src/io/writer.rs:402-405`, `rumble/net/bridge.rs:995`, `bot/src/actor/mod.rs:399`).
  Needs D-10 for `mumble-proto`.
- (A+) (A) plus wiping constructors (`VoiceSession::from_crypt_setup(&mut CryptSetup, ..)`,
  `apply_crypt_setup_update_wiping(&mut CryptSetup)`) that wipe the source by default (R6-07). Safer for whoever adopts
  them, but a parallel pair of entry points that wave 2 deprecates soon after; not recommended.
- (B) As (A) without touching `mumble-proto`: a free function `voice::wipe_crypt_setup(&mut CryptSetup)` (the orphan
  rule forbids `impl Zeroize` for the prost type in `mumble-client`). No new edge; a function instead of the trait.
- (C) (A) plus wiping librumble's own read-path copies of a `CryptSetup` frame (`src/tcp.rs:345-372`): internal; it
  cannot reach rustls's copies of the same bytes and is verifiable only by inspection.
- (D) `Drop` on all four types now: breaking; contradicts wave 1.

### D-10 — `zeroize` as a recorded dependency
`zeroize` (RustCrypto, Apache-2.0 OR MIT, pure Rust, `no_std`, musl without effort, maintained, 1.9.2 in the lock) is a
direct dependency of `mumble-client` since the import commit, without an ADR.
- (A) **Recommended:** record it in this WP's ADR as accepted for `mumble-client` and, under D-9 (A), for
  `mumble-proto` (feature `derive`, same version).
- (B) Record it for `mumble-client` only (with D-9 (B)).

### D-11 — L11: a negative delta not smaller than the counter (recommendation changed in rev. 2, R6-09)
- (A) Floor at zero (`saturating_sub`): what upstream's comment says it wants ("make sure we don't cause
  wrap-arounds", `CryptStateOCB2.cpp:210, 216`). It **deviates** from upstream's code when the counter equals the
  delta's magnitude (with `lost == 1` and a late packet, upstream keeps 1, (A) gives 0), a common case.
- (B) **Recommended:** upstream's code exactly: subtract only when the counter is strictly greater, otherwise leave it.
  These counters are sent to the server in every `Ping` and shown next to those of official clients; the established
  implementation is the code. Both options remove the wrap to `u32::MAX`, which is the finding.

### D-12 — Order with PR9 (Mello-Bot/librumble#9)
- (A) **Recommended:** T1-T7 start after the owner's answers; T8-T10, which touch `voice_crypto.rs` next to PR9's hunk
  and `mumble-crypto/src/lib.rs`, start after PR9 merges, on a branch rebased onto it. Note: PR9's `b7f1a32` is
  `fix(mumble-crypto)!`, so the release that carries wave 1 gets a **major** version bump from PR9 even though every
  WP-L06 commit is additive; neither consumer calls `mumble_crypto` directly.
- (B) Everything now; PR9 or this WP resolves the conflicts later (same version consequence once both are merged).

### D-13 — Alignment of the consumers
- (A) **Recommended:** this WP lands alone with T11's checks; rumble, librumble-bot (certificates and their default,
  optional `connect_host_with`, `PingStats::from`, the `zeroize()` calls) and near follow in their own WPs, when the
  owner says so.
- (B) The bot's certificate support together with this WP (the security gain reaches the bot sooner; two repositories
  in one session).

### D-14 — Policy of an unattended bot (new in rev. 2, R6-03; to decide now or to hand to the bot and near WPs)
The library offers the mechanisms; a bot has no user to ask. Options for the bot's behaviour when it connects:
- (A) Accept any certificate unless configured otherwise (today's behaviour): the password still goes to any TLS server.
- (B) **Recommended:** "PKIX valid, or pinned" (D-1 (d)) with a root store chosen in the bot WP; a server that passes
  neither is refused **unless** the instance has no pin yet, in which case the first certificate is recorded (TOFU in
  near's database) and a later change stops the client with a clear status for the administrator. Valid public
  certificates renew without intervention; self-signed servers are pinned on first use.
- (C) Strict: refuse unless PKIX-valid or pinned in advance; the administrator enters a pin for every self-signed
  server (API and frontend field in near).
The root store (webpki-roots or the system's) and the near database/API change are decisions of those WPs.

---

## 11. Register rows (T12)

Written into `porting/WP-L06.md`; moved into `porting/FOLLOW-UPS.md` once branch `claude/vibrant-planck-m2scxi` (which
adds that file) has merged and this branch is rebased on it (R6-12).

- Close: F-R1-1 (T1, T2), F-R1-5 (T3), F-R1-9 (T5), F-R1-10 (T6, T7: library part; the bot's use stays a
  librumble-bot row), F-R1-11 (T8), F-R1-12 (T9), F-R1-14 (T10), F-R1-P (T8).
- Amend F-R1-4: wave 1 covers `CryptSetupUpdate` (and `Zeroize` for `CryptSetup` under D-9 (A)); `Drop` on the prost
  type, `HandshakeOutcome`, `Message`, `Event` is wave 2.
- Open, wave 2: a distinct error for over-nested varint markers (with finding 7); `DecryptError::TooLong`, a
  pre-decryption datagram limit treated by `ResyncRule` as neither failure nor good, 1024 or 1028 bytes (R6-01).
- Open: SPKI pins (D-2 (B) if not taken); PKIX (D-1 (d)) if not taken; check Grumble against the 1024-byte tunnel
  limit; the bot's certificate support and default (librumble-bot, D-14); near's pin per instance or TOFU (near); D-9
  (C) if not taken; the measured libopus decoder size (T3).

---

## 12. Changes in rev. 2 (response to the review)

| Point | Severity | Response | Where |
| --- | --- | --- | --- |
| R6-01 datagram limit breaks the resync contract | major | **Accepted.** D-8 now recommends (B): no datagram limit in wave 1; `DecryptError::TooLong` registered for wave 2. The false "unaffected" sentence is removed; the 1028-byte Murmur datagram is stated and pinned by a test. The tunnel limit was re-checked for the same margin: the 4 extra bytes are the OCB2 header, absent from a tunnel, so 1024 refuses nothing Murmur sends (`Server.cpp:1186-1190`, `MumbleProtocol.cpp:95-102`) | §1, §2.1, §2.2, §3.2, §4, §6.1, §9, D-8, §11 |
| R6-02 T11 below the bar | major | **Accepted.** Whole bot suite (integration and doc tests) and `mumble-bot-fake`; rumble baseline at `c156822` and at `ac75709` before the patch, then check plus `net` unit tests; disk noted (about 56 GB free); header bar rewritten to match | header, §2.3, §7 (T11), §9 |
| R6-03 upstream is PKIX-first | major | **Accepted.** Upstream described correctly; D-1 gains option (d) "PKIX valid, or pinned" with roots from the application and no library dependency, now recommended; renewals and unattended bots discussed; new D-14 for the bot's policy | §2.1, §3.5, §5, §6.4, §8, D-1, D-2, D-14 |
| R6-04 hashbrown tombstones | major | **Accepted.** Capacity reserved in `new`/`set_max_decoders` so every rehash is in place; churn test at cap 256 against the counting allocator, with a mutant; slab as fallback; memory figure in D-6 | §3.3, §6.2, §9, D-6 |
| R6-05 no mutants | minor | **Accepted.** Mutants listed for T3, T5, T7; survivors reported in the work log | §6, §7 |
| R6-06 bounds and the closure trap | minor | **Accepted.** `Send` bounds dropped except the hook's; the synchronous call of `acquire` spelled out; the bot's behaviour change on TLS errors stated | §3.4, §6.3, §8.2, D-5 |
| R6-07 wiping depends on consumers | minor | **Partly accepted.** Call sites listed for the alignment WPs and `Zeroizing<CryptSetup>` documented; the wiping constructors are offered as D-9 (A+) but not recommended (parallel surface that wave 2 deprecates) | §3.6, §8, D-9 |
| R6-08 PR9 is breaking | minor | **Accepted.** Version note in the header and in D-12 | header, §4, §9, D-12 |
| R6-09 D-11 deviates from upstream's code | minor | **Accepted.** D-11 now recommends (B), upstream's code; the deviation of (A) is stated; test expectations given for both | §3.7, §6.5, D-11 |
| R6-10 bare digest misparsed | minor | **Accepted.** Bare digests are recognised first and answered `MissingAlgorithm`; tests added | §3.5, §6.4, D-4 |
| R6-11 resumption across verifiers | minor | **Accepted.** Regression test; `pin_server_certificate` documents that it replaces the verifier and that tickets of another verifier are not resumed | §3.5, §6.4 |
| R6-12 `FOLLOW-UPS.md` on two branches | minor | **Accepted.** Rows go to the work log first and move into the register after that branch merges | §7 (T12), §11 |
| R6-13 decodable payload at the boundary | minor | **Accepted.** Raw decoders for the size boundary; a real Opus frame padded with positional data for the decoding paths | §6.1 |

---

## 13. Owner decisions (2026-12-11), rev. 3

The owner answered §10 on 2026-12-11. Every decision is as recommended by rev. 2; the one addition is the owner's
requirement for unattended bots under D-1. The ADR is `porting/decisions/ADR-0058-review-fixes-wave-1.md`.

| Decision | Outcome |
| --- | --- |
| D-1 | (d): "PKIX valid, or pinned", as the official client, plus the TOFU tools of (c). **Addition (owner):** bots have no interface, so the library must let the application accept and record the first certificate of a server without interaction, and must give the fingerprint of the presented certificate in a refusal. See "Rev. 3 addition" below |
| D-2 | (A): the DER of the whole leaf certificate |
| D-3 | (A): `aws-lc-rs` as a direct optional dependency of `mumble-client` under feature `rustls` |
| D-4 | (A): `sha256:<hex>` |
| D-5 | (A): `connect_host_with` with `ConnectStage::Budget` |
| D-6 | (A): cap 256, least-recently-heard eviction, capacity reserved |
| D-7 | (A): up to 8 nested markers |
| D-8 | (B): no limit on UDP datagrams in wave 1 |
| D-9 | (A): `CryptSetupUpdate` zeroizes; `Zeroize` for the prost `CryptSetup`; no `Drop` on the prost types |
| D-10 | (A): `zeroize` recorded for `mumble-client` and `mumble-proto` |
| D-11 | (B): upstream's code to the letter |
| D-12 | (A): T8-T10 only after Mello-Bot/librumble#9 has merged; they are not part of the first implementation run |
| D-13 | (A): consumers align in their own work packages |
| D-14 | (B): handed to the work packages of the bot and of near; the library decides no policy |

**Rev. 3 addition (D-1, unattended bots).** The mechanisms of §3.5 already cover the two needs; rev. 3 makes them
explicit and tested, and adds one small helper:

- *Accepting and recording the first certificate without interaction.* The application connects with the accept-any
  config ([`client_config`]) or a PKIX-only one, and after the TLS handshake and before `Connection::establish` (so
  before the password is sent) reads the leaf with `tls::peer_pin(&stream, PinAlgorithm::Sha256)` (new, additive:
  `Option<CertificatePin>` of the leaf of `peer_certificates`, one line over `CertificatePin::of`), applies its policy
  (a bot: record it) and stores `pin.to_string()`. Later connections use `pin_server_certificate` or
  `pin_or_pkix_server_certificate`. The module documentation carries this flow as a `no_run` example for a bot, next
  to the interactive one, and a test runs it end to end (first use accepted and recorded, second connection pinned
  and accepted, changed certificate refused).
- *The fingerprint in a refusal.* `CertificatePinMismatch::presented_pin(algorithm)` and `presented_certificate()`,
  reachable through `ConnectError::pin_mismatch()` and `tls::pin_mismatch(&io::Error)` (§3.5), give the pin of the
  certificate that was refused, with no second connection.
- The library still decides no policy (D-14 (B)): whether a bot records the first certificate, and what it does on a
  change, belongs to the work packages of the bot and of near.

Effects on the tasks: T6 also adds `peer_pin`; T7 adds the TOFU example and the end-to-end test; T8-T10 are deferred
as above. §7 and §9 are otherwise unchanged.
