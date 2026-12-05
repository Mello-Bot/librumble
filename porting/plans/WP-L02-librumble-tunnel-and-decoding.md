> Moved from the `near` repository (`docs/plans/WP-L02-librumble-tunnel-and-decoding.md` at `b6a213c`) on 2026-12-05: plans and decisions live in the repository they are about. Paths inside the text are the original ones in `near`; ADR numbers are kept as stable names.

# WP-L02 — librumble: plaintext TCP-tunnel voice, bot client type, lenient decoding

**Status:** Revision 2, **decided** (ADR-0015, §0). It answers the adversary review
`WP-L02-librumble-tunnel-and-decoding.review.md` (§9). Changed and new decisions are marked; ids are stable.
**Target repository:** `librumble` (branch `claude/tender-turing-yan0p4`, base `67c1594`), crates `mumble-client` and
`mumble-proto`.
**Compatibility reference:** `rumble` at `96284a6` (pins librumble `67c1594`, `crates/rumble/Cargo.toml:15`). The bar
is the ADR-0006/ADR-0012 contract: rumble's library **and** test targets compile unchanged against this WP.
**Origin:** requirements L02-1..3 of `WP-B01-librumble-bot.md` §2.3 (rev. 3), ADR-0014 D3/D16/D24; WP-B01 review B-2;
the owner's verification of `ServerHandler.cpp:333-345, 674-684`.
**Consumer:** librumble-bot (WP-B01 task B13 moves its pin to this WP's last commit).

## 0. Owner decisions (recorded in ADR-0015)

| Id | Answer |
| --- | --- |
| D-L1 … D-L10 | all as recommended |
| D-L3 | **B**: lenient decoding as the C++ runtime (invalid UTF-8 → U+FFFD, wrong-wire-type known fields dropped, unknown groups kept), only after a strict failure |
| D-L7 | `client_type` omitted for `Regular` |
| §8.1 | applied: ADR-0014 D3, D13 (384 kb/s ceiling), D24 (precise premise, `Server.cpp:1864, 1878`) amended; WP-B01 rev. 4 updated (§2.3, §3.8.3, §3.11, counter `repaired_decodes()`) |
| Related (ADR-0014 D11, rev. 4) | the bot's UDP/tunnel choice behaves like the official client; rumble's confirm-first policy and encrypted tunnel are wrong and are addressed in WP-R02 after this WP |

## Citation conventions

| Prefix | Revision |
| --- | --- |
| `librumble/…` | `67c1594`; `src/` = `crates/mumble-client/src/`, `proto-crate/` = `crates/mumble-proto/` |
| `rumble/…` | `96284a6`; `net/` = `crates/rumble/src/net/` |
| `mumble@08ac9b7:…` | upstream `mumble-voip/mumble` at `08ac9b7ee87ad996eb7b4238bc57f160d0b01fce` |
| `mumble@v1.5.939:…` etc. | upstream release tags, fetched for §2.3 |
| `protox-0.9.1/…`, `prost-reflect-0.16.5/…`, `prost-0.14.4/…` | crates.io sources as unpacked by Cargo |

---

## 1. Scope and non-goals

### In scope

| Id | Change | Kind |
| --- | --- | --- |
| L02-1 | TCP-tunnel voice in plaintext: `VoiceSession::encode_tunnel_audio_frame_into`, `decode_tunnel_packet_raw`, `decode_tunnel_packet`; `udp::encode_into`; Opus payload capped at 960 bytes and `MAX_UDP_PACKET_SIZE` exported (**rev. 2**, M-2); documentation of the tunnel | bug fix, additive |
| L02-2 | `ClientType { Regular, Bot }` and `ConnectionOptions::with_client_type`; `Authenticate.client_type` sent for `Bot` | parity with pymumble, additive |
| L02-3 | Lenient fallback in frame decoding, used only when strict decoding fails, driven by a generated field table: invalid UTF-8 → U+FFFD; optionally (D-L3 B, recommended) also what the C++ runtime tolerates (known fields with an unexpected wire type ignored, unknown groups skipped); a `repaired_decodes()` counter | robustness, additive (only `Err` → `Ok`) |

### Non-goals

- No change to existing signatures. The encrypted UDP path keeps its behaviour, except the 960-byte Opus cap (D-L9),
  which upstream clients have and which rumble's bitrates never reach.
- No allocation-free UDP encode (`voice_crypto::encrypt_into`): an accepted residual in ADR-0014 D13.
- No legacy (pre-1.5) voice sending (ADR-0014 D22, a later WP).
- No bot logic (librumble's fire-and-forget rule, `librumble/porting/COMPAT_TESTING.md:35-48`).
- No rumble change; rumble's tunnel bug is a separate rumble item (ADR-0014 D16).
- No toolchain or dependency version change.

---

## 2. Evidence

### 2.1 Tunnelled voice is plaintext (L02-1)

- Upstream client: plain copy into `UDPTunnel` (`mumble@08ac9b7:src/mumble/ServerHandler.cpp:333-353`); decode
  without decryption (`:674-684`); tunnelled pings ignored (`:680-683`).
- Server:
  - decodes `UDPTunnel` payloads without decryption, with the sender's version (`src/murmur/Server.cpp:1780-1800`);
  - drops a tunnel payload larger than `MAX_UDP_PACKET_SIZE` or of one byte or less without any reply
    (`Server.cpp:1781-1785`; `src/MumbleProtocol.h:68`: 1024; `MumbleProtocol.cpp:608-611`);
  - rejects `Audio` with empty `opus_data` (`MumbleProtocol.cpp:909-911`);
  - sends voice to TCP-only users unencrypted (`Server.cpp:1180-1183, 1929-1945`).
- When the server uses which path (review m-9):
  - it sends to a client over UDP only if `aiUdpFlag == 1` and a UDP address is known (`Server.cpp:1093`);
  - the UDP address is unknown until the client's first UDP packet (`ServerUser.cpp:25`);
  - one tunnelled audio packet from the client sets `aiUdpFlag = 0` (`Server.cpp:1789`);
  - only UDP *audio* sets it back to 1 (`Server.cpp:1032`); UDP pings do not.
- librumble:
  - `encode_audio_frame` always encrypts (`librumble/src/voice.rs:470-494`) and `decode_packet[_raw]` always decrypts
    (`:505-530`);
  - `send_udp_tunnel` documents the payload as identical to a UDP datagram (`librumble/src/connection.rs:448-468`);
  - Opus is encoded into a 4000-byte scratch (`voice.rs:58,399,483`), while upstream encodes into 960 bytes
    (`src/mumble/AudioInput.h:197`, `AudioInput.cpp:849-858`).
- The plaintext format is the UDP format: one type byte plus protobuf. `udp::encode` produces it
  (`librumble/src/udp.rs:92-108`), and `parse_plaintext` parses it (`voice.rs:560-577`).

### 2.2 `client_type` (L02-2)

- librumble's `Authenticate` never sets it (`librumble/src/handshake.rs:150-162`); the field exists in the pinned proto
  (`librumble/proto/MumbleTCP.proto:44-45`).
- pymumble sends it (`pymumble-typed@efc27cd:src/pymumble_typed/network/control.py:104-111`).
- Murmur counts bots separately and excludes them from the user count of the UDP ping reply (`Messages.cpp:673-680`,
  `Server.cpp:702-703`). That count is the only observable effect.
- `ConnectionOptions` is `#[non_exhaustive]` (`librumble/src/connection.rs:94-109`). rumble builds `Credentials` by
  struct literal (`rumble/net/bridge.rs:671`).

### 2.3 What can reach a client through Murmur (L02-3; answers review B-1, M-1, m-2)

- **Murmur discards unknown fields before any handler sees a message.** The dispatch macro parses, then calls
  `msg.DiscardUnknownFields()`, then the handler, in both build variants
  (`mumble@08ac9b7:src/murmur/Server.cpp:1859-1880`). The same call is present at the tags v1.5.939, v1.5.857,
  v1.5.735, v1.5.634 and v1.4.230 (each `src/murmur/Server.cpp` fetched for this revision: two occurrences in each).
  - The C++ runtime stores a known field number that arrives with an unexpected wire type as an unknown field, and
    stores unknown groups the same way. `Message::DiscardUnknownFields` clears unknown fields of the message and of all
    embedded messages (protobuf C++ API documentation).
  - Therefore the review's payloads — `28 07` (field 5 as a varint), `0a 01 41`, `4b … 4c` (a group) — are dropped by
    Murmur before forwarding.
  - The review's upb experiment re-serialised the parsed object **without** `DiscardUnknownFields`, so it did not
    model Murmur.
  - A structurally malformed payload (truncation, bad varint, unbalanced group) fails `ParseFromArray` and is not
    handled at all (`Server.cpp:1863`).
- **What remains is invalid UTF-8 in `string` fields.** It survives, because proto2 C++ does not validate UTF-8, and
  Murmur writes a converted text back into `msg` only `if (changed)` (`Messages.cpp:1664-1676`) before forwarding it
  (`:1781-1786`). The live forwards that carry client bytes:
  - `TextMessage.message`;
  - `UserState.comment` (short comments, `sendAll(msg)` in `msgUserState`);
  - `ChannelState.name`/`description` (`sendAll(msg)` in `msgChannelState`);
  - `PluginDataTransmission.dataID`.
- **The handshake exposure is narrower than rev. 1 said** (review m-2). Murmur builds the connect burst from its stored
  `QString`s re-encoded as valid UTF-8 (`u8(c->qsName)` etc. in `msgAuthenticate`), and the stored names were read
  through `u8()` = `QString::fromUtf8` (`src/QtUtils.h:107-109`), which yields U+FFFD. The handshake case remains
  covered for non-upstream servers only.
- **prost** rejects invalid UTF-8 (WP-B01 review: `Decode(InvalidString)` for `68 ff fe`), and also rejects a known
  field with an unexpected wire type (`check_wire_type`, `prost-0.14.4/src/encoding.rs:726-732`,
  `encoding/wire_type.rs:37-42`). It skips unknown groups (`skip_field`, `encoding.rs:166-199`).
- **Conclusion.** Against supported servers (upstream ≥ 1.5, ADR-0006), UTF-8 repair alone closes the one-user
  disconnection (WP-B01 review B-2). Tolerating wrong wire types and unknown groups as the C++ runtime does only
  protects against non-upstream servers and proxies. It is cheap with the generated table, so it is offered as D-L3 B.
  The real-server check (§5.3) confirms both facts empirically.

---

## 3. Design

### 3.1 Files touched

```
crates/mumble-proto/build.rs        protox::Compiler → DescriptorPool → $OUT_DIR/tcp_fields.rs (no new dependency, D-L5)
crates/mumble-proto/src/lib.rs      + #[doc(hidden)] pub mod tcp_fields { include!(…) }
crates/mumble-client/src/lenient.rs new: repair (crate-private) + tests
crates/mumble-client/src/lib.rs     + mod lenient
crates/mumble-client/src/message.rs decode_frame: strict, then repair; decode_frame_reporting (crate)
crates/mumble-client/src/connection.rs  ClientType, ConnectionOptions::client_type, repaired_decodes(), doc fixes
crates/mumble-client/src/handshake.rs   client_type in Authenticate; counts repairs during the handshake
crates/mumble-client/src/udp.rs     + encode_into
crates/mumble-client/src/voice.rs   + tunnel encode/decode, 960-byte Opus cap, MAX_UDP_PACKET_SIZE; doc fixes
crates/mumble-client/examples/l02_check.rs   manual real-Murmur check (§5.3)
porting/WP-L02.md                   work log
```

### 3.2 L02-1 — tunnel voice and packet size

```rust
// voice.rs
/// Largest UDP-format voice packet a Murmur server accepts, tunnelled or (before encryption) over UDP
/// (`MumbleProtocol.h:68`); larger tunnel payloads are dropped silently by the server.
pub const MAX_UDP_PACKET_SIZE: usize = 1024;
/// Largest Opus payload per frame, as the official client (`AudioInput.h:197`).
pub const MAX_OPUS_PAYLOAD: usize = 960;

impl VoiceSession {
    /// Encodes `pcm` as one Opus `Audio` frame **without encryption**, for a TCP `UDPTunnel` message, and appends
    /// it to `out`. One call produces one tunnel payload: the caller sends exactly the bytes appended by one call
    /// (two payloads in one buffer would be merged by protobuf, losing a frame). On error `out` is left exactly as
    /// it was (truncated back to its original length). The crypto state is not touched.
    pub fn encode_tunnel_audio_frame_into(&mut self, pcm: &[i16], target: u32, frame_number: u64,
        is_terminator: bool, out: &mut BytesMut) -> Result<(), VoiceSessionError>;
    /// Parses a `Message::UdpTunnel` payload (plaintext) without decoding Opus. Rejects payloads of one byte or
    /// less and `Audio` without `opus_data`, as upstream (`MumbleProtocol.cpp:608-611, 909-911`). The crypto
    /// state is not touched.
    pub fn decode_tunnel_packet_raw(&self, payload: &[u8]) -> Result<RawVoiceEvent, VoiceSessionError>;
    /// Same, with the per-sender Opus decode of `decode_packet` (for clients that play audio).
    pub fn decode_tunnel_packet(&mut self, payload: &[u8]) -> Result<VoiceEvent, VoiceSessionError>;
}
// udp.rs
pub fn encode_into(message: &UdpMessage, out: &mut BytesMut);
```

- **Opus cap (D-L9, review M-2).** Both `encode_audio_frame` and `encode_tunnel_audio_frame_into` pass
  `&mut scratch[..MAX_OPUS_PAYLOAD]` to the encoder. libopus fits a frame into the space it is given (WP-L01 observed
  that it shrinks rather than fails), like the official client. The resulting packet:
  - type byte 1;
  - `target`/`context` ≤ 6;
  - `frame_number` ≤ 11;
  - `opus_data` key and length 3, plus up to 960;
  - `is_terminator` 3.

  That is at most 984 bytes, below 1024. No error variant is added: `VoiceSessionError` is exhaustive, so a new
  variant would break rumble. The bound is therefore asserted with `debug_assert!` and proven by a unit test.
- The cap means bitrates above 960 × 8 / 0.02 = 384 kb/s at 20 ms are silently capped by libopus. WP-B01's bitrate
  formula should therefore clamp at 384 kb/s instead of letting the encoder degrade (proposed amendment, §8.1).
- **Tunnel decode strictness (D-L10, review m-8).** Only the new tunnel functions reject `len ≤ 1` and empty
  `opus_data`; `decode_packet[_raw]` keep their behaviour (non-breaking). Documented: an encrypted packet and a
  plaintext packet cannot be told apart reliably (an OCB2 packet starts with an IV byte that is `0x00`/`0x01` in
  2 of 256 cases, and prost accepts many byte strings as `Audio`). The transport decides which decoder applies.
- Doc fixes:
  - the module docs of `voice`: "UDP socket only" for the encrypted functions;
  - `send_udp_tunnel` (both): the payload is a plaintext packet from `encode_tunnel_audio_frame_into`, plus the four
    path facts of §2.1;
  - `UdpFallbackPolicy`.

### 3.3 L02-2 — client type

```rust
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientType { #[default] Regular, Bot }
// ConnectionOptions (#[non_exhaustive]) gains `pub client_type: ClientType` and
impl ConnectionOptions { pub fn with_client_type(mut self, client_type: ClientType) -> Self; }
```

`Bot` → `Authenticate.client_type = Some(1)`. `Regular` → field unset, so the handshake is byte-identical to `67c1594`
(D-L7). The public bare-stream `perform_handshake` stays `Regular`.

### 3.4 L02-3 — lenient fallback

**Generated table** (`proto-crate/build.rs`, D-L4/D-L5/D-L8):
- The build script uses `protox::Compiler` (already a build-dependency) to obtain a
  `protox::prost_reflect::DescriptorPool` (`protox-0.9.1/src/lib.rs:79` re-exports `prost_reflect`;
  `Compiler::descriptor_pool`, `compile/mod.rs:244`; `FieldDescriptor::{number, kind, is_list, is_packed, is_group}`,
  `prost-reflect-0.16.5/src/descriptor/api.rs:1035-1101`).
- This replaces the existing `protox::compile` call. The `FileDescriptorSet` given to prost-build comes from the same
  compiler (`Compiler::file_descriptor_set`, `:189`), so the generated message code is unchanged.
- No manifest change.
- Output `$OUT_DIR/tcp_fields.rs`, deterministic (messages and fields in descriptor order, no hash-map iteration):

```rust
#[derive(Debug)]
pub enum FieldKind { String, Bytes, Message(&'static MessageFields), Scalar { wire: u8, packable: bool } }
#[derive(Debug)]
pub struct MessageFields { pub full_name: &'static str, pub fields: &'static [(u32, FieldKind)] }
/// Field table of a message of `MumbleTCP.proto` by its full name (e.g. "MumbleProto.TextMessage").
pub fn message_fields(full_name: &str) -> Option<&'static MessageFields>;
// statics are named M0, M1, … in descriptor order (private naming, no stability guarantee)
```

- `packable` is true for repeated numeric fields: both the scalar wire type and the packed length-delimited form are
  accepted, as prost and C++ accept them.
- A declared group makes the build fail with a clear message; the proto has none.
- `mumble-client` maps `MessageType` → full name in an exhaustive `match` in `lenient.rs`. A test asserts that every
  type except `UdpTunnel` resolves.
- The module is `#[doc(hidden)]` with "generated, no stability guarantee" (D-L8 B), so a later proto pin cannot make a
  semver promise breakable.

**Repair** (`src/lenient.rs`, crate-private):

```rust
/// Re-encodes `payload` so that strict decoding accepts what the C++ protobuf runtime accepts.
/// `None` when nothing needed changing or the payload is structurally malformed.
pub(crate) fn repair(fields: &MessageFields, payload: &[u8], depth: u32) -> Option<Bytes>;
```

Walk rules (D-L3 B; with D-L3 A only rule 1 applies, and an unknown group returns `None`):
1. A known `String` field with wire type 2: valid UTF-8 is copied; invalid UTF-8 becomes
   `String::from_utf8_lossy(…)` with its new length.
2. A known `Message` field with wire type 2: recurse (depth + 1, limit 100 as prost, `prost-0.14.4/src/lib.rs:30`) and
   re-emit with the new length.
3. A known field whose wire type is not an expected one (`String`/`Bytes`/`Message` expect 2; `Scalar` expects
   `wire`, or 2 when `packable`) is **dropped**, including a group arriving on a known number. This is what a C++ peer
   effectively does: it keeps the field as unknown, and no reader looks at it.
4. Unknown field numbers are copied. An unknown group is copied by scanning to its matching end-group tag with the
   same depth limit.
5. Everything else is copied.
6. A truncated length or varint, an unmatched end-group, a field number 0 or the depth limit return `None`.

**Decode path** (`message.rs`):
- `decode_frame` decodes strictly first, so the normal path costs nothing extra.
- On a `DecodeError` for a type with a field table: `repair` → strict decode of the repaired payload. If it succeeds,
  return `Ok`; the crate-private `decode_frame_reporting` returns `repaired = true`.
- Otherwise the **original** error is returned.

**Counter (D-L6, renamed):** `Connection::repaired_decodes()` and `ConnectionReader::repaired_decodes()` (`u64`). It
includes the handshake through the crate-private `perform_buffered_handshake`, and is incremented in the synchronous
part of `next_event_from` (cancel safety unchanged).

### 3.5 Error model and concurrency

No error type changes: `VoiceSessionError` stays exhaustive, and the size check is a `debug_assert!` plus a test, not
a variant. No new shared state, task, timer or lock.

---

## 4. Public API changes (all additive)

| Item | After |
| --- | --- |
| `connection::ClientType` | new enum, `#[non_exhaustive]` |
| `ConnectionOptions` | `+ client_type`, `+ with_client_type` |
| `Connection` / `ConnectionReader` | `+ repaired_decodes()` |
| `udp` | `+ encode_into` |
| `voice` | `+ MAX_UDP_PACKET_SIZE`, `+ MAX_OPUS_PAYLOAD`; `VoiceSession` `+ encode_tunnel_audio_frame_into`, `+ decode_tunnel_packet_raw`, `+ decode_tunnel_packet` |
| `mumble_proto` | `+ #[doc(hidden)] tcp_fields` |
| behaviour | invalid UTF-8 (and, with D-L3 B, wrong-wire-type fields / unknown groups) → `Ok`; Opus payload ≤ 960 bytes in both encoders |

rumble: nothing it uses changes signature. Its bitrates (≤ 128 kb/s) are far below the cap. The only decode-error
test in rumble (`rumble/net/bridge.rs:1539-1573`, a `Ping` frame `ff ff`, a truncated varint) and librumble's
`read_message_surfaces_decode_errors_for_known_types` (`message.rs:381-391`, `08 ff`) stay errors under both D-L3
options (review m-7). T6 runs `cargo test -p rumble net::bridge` once to check it.

---

## 5. Tests

### 5.1 Unit and module tests (fixed vectors; no new dependency)

Every vector is a literal byte string or built with `prost::encoding` helpers. Where variety is needed, a handwritten
xorshift64 generator with a fixed seed lives in the test module (no `rand`/`proptest`, review m-5).

| Test | Module | Proves | Fails on `67c1594` |
| --- | --- | --- | --- |
| `tunnel_frame_is_plain_udp_format` | `voice` | output decodes with `udp::decode` into `Audio` with the frame number, target, terminator and an Opus packet of the encoder's channel count | n/a (new API) |
| `encrypted_frame_is_not_a_plain_tunnel_payload` | `voice` | for a fixed vector, `udp::decode` of `encode_audio_frame`'s output fails: the old documented use was wrong (fail-before evidence for L02-1) | — |
| `tunnel_encode_leaves_crypt_state_untouched` | `voice` | IV and counters unchanged | |
| `tunnel_encode_error_leaves_out_unchanged` | `voice` | legacy session → `LegacySendingNotSupported`, `out.len()` unchanged | |
| `two_calls_append_two_payloads` | `voice` | documented append semantics | |
| `tunnel_frame_never_exceeds_max_udp_packet_size` | `voice` | stereo, 20 ms, 510 kb/s, loud noise input (fixed-seed generator) → `len ≤ 1024`, Opus ≤ 960 | yes (4000-byte scratch) |
| `udp_frame_respects_opus_cap` | `voice` | same for `encode_audio_frame` before encryption | yes |
| `tunnel_decode_parses_plaintext_and_leaves_crypt_state_untouched` | `voice` | | |
| `tunnel_decode_rejects_short_and_empty_audio` | `voice` | `len ≤ 1`, empty `opus_data` → error | |
| `tunnel_decode_of_one_encrypted_vector_fails` | `voice` | one fixed encrypted vector errors (name says what it proves) | |
| `tunnel_round_trip_decodes_pcm` | `voice` | `decode_tunnel_packet` PCM length | |
| `encode_into_matches_encode` | `udp` | byte equality | |
| `bot_client_type_is_sent` | `handshake` | `client_type == Some(1)` | |
| `regular_handshake_is_byte_identical` | `handshake` | written bytes equal a **literal golden vector** captured once from `67c1594` before T1 (fixed inputs) | |
| `field_table_matches_descriptors` | `mumble-proto` | `TextMessage` 5 is `String`; `UserState` 3/13/14/15/20 `String`, 23 `Message`; `ACL` → `ChanGroup` names; **`UserStats.version` (12) → `Version` with strings 2-4** (review m-5); output identical across two builds (determinism: generated twice in the test from the same descriptors) | |
| `every_message_type_has_a_field_table` | `lenient` | exhaustive mapping | |
| `invalid_utf8_text_is_replaced` | `message` | `2a 03 68 ff fe` → `"h\u{FFFD}\u{FFFD}"`, `Ok`, counter 1 | yes |
| `invalid_utf8_in_live_forwarded_fields_is_replaced` | `lenient` | `UserState.comment`, `ChannelState.description`, `ChannelState.name`, `PluginDataTransmission.dataID` (review m-2) | yes |
| `invalid_utf8_in_nested_cross_and_repeated_fields_is_replaced` | `lenient` | `BanList.BanEntry.name`, `UserStats.version.release`, `UserState.temporary_access_tokens` | yes |
| `bytes_fields_are_not_touched` | `lenient` | `UserState.texture` with invalid UTF-8 stays byte-identical | |
| `valid_payloads_are_not_rewritten` | `lenient` | one fixed valid vector per message type plus 1 000 generated valid `UserState`/`TextMessage` (fixed seed) → `repair` returns `None` | |
| `wrong_wire_type_known_field_is_dropped` (D-L3 B) | `lenient` | `2a 02 68 69 28 07`, and `0a 01 41` on `actor`: decode `Ok`, field ignored | yes (review B-1 vectors) |
| `wrong_wire_type_inside_nested_message_is_dropped` (B) | `lenient` | `BanList.BanEntry` with field 3 as varint | yes |
| `unknown_group_is_kept_and_invalid_utf8_is_repaired` (B) | `lenient` | `2a 03 68 ff fe 4b 08 07 4c` → `Ok` | yes (review M-1 vector) |
| `unbalanced_group_keeps_original_error` | `lenient` | `4b 08 07` without the end tag → original error | |
| `group_scan_depth_is_capped` | `lenient` | 101 nested unknown groups → `None` (the reachable depth cap; the message recursion is bounded by the proto, max depth 2) | |
| `truncated_payload_keeps_original_error` | `message` | | |
| `handshake_with_invalid_channel_name_succeeds` | `handshake` (duplex) | a non-upstream server's burst (Murmur cannot produce it, §2.3) | yes |
| `next_event_counts_repairs_and_split_keeps_them` | `message` + duplex | | |

The "fails on `67c1594`" column is recorded in `porting/WP-L02.md`: the tests are written before the fix and run once
against the base (review m-5).

### 5.2 Gate (every task)

`CARGO_BUILD_JOBS=2 cargo fmt --check`; `cargo clippy -p <crate> --all-targets -- -D warnings`; the whole
`mumble-client` (and `mumble-proto`) suite before every commit that adds public API (LESSONS L6).

### 5.3 Real-Murmur check (manual, T6; review M-3)

The check uses the image approved in ADR-0014 D20: `docker.io/mumblevoip/mumble-server:v1.5.939-0` at digest
`sha256:2373aaf071dfcea95b0d45bc2ddf6c10318674a313a7e4816e826e9ba4bca942`. Docker Hub is reachable through the agent
proxy (WP-B01 D20). It is a manual run by an agent with Docker access, recorded in `porting/WP-L02.md`; it is not a
`#[test]`.

- **Disk (LESSONS L7):** run `df -h /` first (about 84 MB compressed for `amd64`). No image is built. Remove the
  container afterwards; keep the image only if WP-B01 CR1 follows within the session, otherwise `docker rmi` it.
- **Harness:** `crates/mumble-client/examples/l02_check.rs`, a sibling of `live_compat`, with environment variables
  `MUMBLE_TEST_HOST`, `MUMBLE_TEST_PORT` and `MUMBLE_L02_SUPERUSER_PASSWORD` (a throw-away value, never committed).
  - Client A connects as `SuperUser` with `ClientType::Bot`; client B connects unregistered as `Regular`.
  - Raw frames are sent through `send_raw` with an example-local `RawPayload` type that implements `prost::Message`
    by writing given bytes (the trait is not sealed).

Steps and expected results:
1. **client_type:** a legacy 12-byte UDP ping (4 zero bytes + 8-byte ident) to the server port returns the user count:
   **1** with A as `Bot`, **2** after A reconnects as `Regular`.
2. **Tunnel A→B:** A sends 50 frames plus a terminator with `encode_tunnel_audio_frame_into`. B, in the same channel
   and with no UDP, receives `UdpTunnel` messages; `decode_tunnel_packet` gives A's session, increasing frame numbers,
   the terminator, and PCM of 20 ms.
3. **Tunnel B→A** the same way.
4. **Size cap:** A encodes at 510 kb/s stereo. Every payload is ≤ 1024 bytes and B receives all 50 frames.
5. **Invalid UTF-8 and leniency through Murmur:**
   - A sends to B a `TextMessage` with `68 ff fe` → B gets `"h\u{FFFD}\u{FFFD}"`, `repaired_decodes() == 1`,
     connection intact.
   - A sends a valid text plus `28 07` and `4b 08 07 4c` → B gets the text with **no** repair (`repaired_decodes()`
     unchanged). The raw payload B receives (hex-dumped) contains neither foreign field. This confirms
     `DiscardUnknownFields` (§2.3).
   - A sets its own comment to `68 ff fe` and renames a temporary channel with invalid UTF-8 → B gets repaired values.
   - B stays connected throughout.
6. Record the image digest, the server version from the `Version` message, and the outputs.

---

## 6. Tasks

Rules as in WP-L01. **One compile slot for librumble: T1-T4 are independent but run sequentially in one worktree**
(review m-6). Conventional Commits; stage by explicit path; scratch only in the brief's subdirectory.

| # | Task | Files | Tests | Depends |
| --- | --- | --- | --- | --- |
| T0 | Capture the golden `Authenticate`/`Version` bytes of `67c1594` and write the fail-before tests (marked `#[ignore]` until their task lands, or added with the fix in the same commit if they cannot compile before it); log the failures | `porting/WP-L02.md` | — | owner |
| T1 | L02-2 client type | `src/connection.rs`, `src/handshake.rs` | `bot_client_type_is_sent`, `regular_handshake_is_byte_identical` | T0 |
| T2 | L02-1 tunnel voice, Opus cap, constants, doc fixes (`send_udp_tunnel` docs in `connection.rs` too) | `src/voice.rs`, `src/udp.rs`, `src/connection.rs` (docs only) | §5.1 L02-1 rows | T1 |
| T3 | L02-3a field-table generation (Compiler/DescriptorPool) | `crates/mumble-proto/{build.rs,src/lib.rs}` | `field_table_matches_descriptors` | T2 |
| T4 | L02-3b repair, decode fallback, counters | `src/lenient.rs`, `src/lib.rs`, `src/message.rs`, `src/handshake.rs`, `src/connection.rs` | §5.1 L02-3 rows | T3 |
| T5 | Integration (see below) | `porting/WP-L02.md` | all | T4 |
| T6 | Real-Murmur check (§5.3) | `examples/l02_check.rs`, `porting/WP-L02.md` | §5.3 | T5, Docker |

T5 runs:
- `cargo test -p mumble-client`, with the default features, `--no-default-features --features legacy-udp`, and
  `--no-default-features`; and `cargo test -p mumble-proto`;
- `cargo clippy --workspace --all-targets -- -D warnings`;
- `RUSTDOCFLAGS='-D warnings' cargo doc -p mumble-client --no-deps`;
- the musl lib tests, only if the target is already installed (L3);
- the rumble compile and behaviour check: in a scratch copy of rumble at `96284a6` with an uncommitted `[patch]`, run
  `cargo check -p rumble --all-targets` and `cargo test -p rumble net::bridge`.

Commit types: T1, T2 and T4 are `feat(…)`; T3 is `build(proto)` + `feat(proto)` (hidden module); T0, T5 and T6 are
`test:`/`docs(porting)`/`feat(examples)` as appropriate.

---

## 7. Risks

| Risk | Mitigation |
| --- | --- |
| Generated table misses a field | derived from the descriptor pool; known fields tested; a missed field keeps only today's strict behaviour for it |
| Repair hides a real protocol bug | runs only after a strict failure, re-validates strictly, counted |
| A future Murmur stops discarding unknown fields | D-L3 B covers it; §5.3 step 5 detects a change on each pinned image |
| Opus cap lowers quality for configured bitrates above 384 kb/s | WP-B01 clamps (§8.1); upstream has the same cap |
| `Regular` handshake changes on the wire | golden-vector test |
| rumble breaks | T5 compile and `net::bridge` tests |

---

## 8. Decisions for the owner

### D-L1 — Tunnel API shape (**clarified in rev. 2**)
(A) **Recommended:** `encode_tunnel_audio_frame_into(&mut BytesMut)` — one call is one payload, append semantics, `out`
unchanged on error — plus `decode_tunnel_packet_raw` and `decode_tunnel_packet`. (B) `-> Bytes`, one allocation per
frame. (C) A flag on `encode_audio_frame` (breaking).

### D-L2 — Where the client type lives
(A) **Recommended:** `ConnectionOptions`. (B) A `ClientInfo` field: rumble uses `..Default::default()`, but the struct
is exhaustive. (C) `Credentials` (breaks rumble).

### D-L3 — Lenient decoding scope (**changed in rev. 2**)
- (A) Strict first, then repair invalid UTF-8 only. This is sufficient against upstream Murmur, which discards unknown
  fields before forwarding (§2.3).
- (B) **Recommended:** strict first, then repair as the C++ runtime parses: invalid UTF-8 → U+FFFD, known fields with
  an unexpected wire type dropped, unknown groups kept. It costs the same generated table plus wire types and about a
  dozen lines; it protects against non-upstream servers or a future Murmur change, and matches the owner's "avoid
  disconnection" stance (ADR-0014 D8).
- (C) Always lenient through `bytes` types (breaking).
- (D) A typed skippable error (breaking).

### D-L4 — Table source
(A) **Recommended:** generated from the protox descriptor pool. (B) Hand-written.

### D-L5 — Build dependency (**changed in rev. 2: no new edge**)
(A) **Recommended:** use `protox::Compiler` and the `prost_reflect` types `protox` re-exports (`protox-0.9.1/src/lib.rs:79`;
`prost-reflect` itself re-exports `prost_types`, `prost-reflect-0.16.5/src/lib.rs:16`). No manifest change, and the
pool resolves message types and field kinds itself. (B) A direct `prost-types` build-dependency (rev. 1; superseded).
(C) Raw descriptor codes.

### D-L6 — Observability (**renamed in rev. 2**)
(A) **Recommended:** `repaired_decodes()` on `Connection`/`ConnectionReader`. (B) Nothing. (C) A per-event flag
(breaking).

### D-L7 — Wire form of `Regular`
(A) **Recommended:** omitted (byte-identical). (B) An explicit `0`.

### D-L8 — Visibility of the generated table (**changed in rev. 2**)
(B) **Recommended:** `#[doc(hidden)] pub mod tcp_fields` with lookup by full name, private static names in descriptor
order, and "generated, no stability guarantee". (A) A documented public module (every proto change would be a semver
event).

### D-L9 — Opus payload cap (**new in rev. 2**, review M-2)
(A) **Recommended:** 960 bytes for both encoders (upstream's buffer), with `MAX_UDP_PACKET_SIZE`/`MAX_OPUS_PAYLOAD`
exported. WP-B01 clamps its bitrate to 384 kb/s at 20 ms (§8.1). (B) The cap in the tunnel encoder only. (C) No cap;
WP-B01's formula alone limits the bitrate (a consumer that forgets loses every frame silently).

### D-L10 — Tunnel decode strictness (**new in rev. 2**, review m-8)
(A) **Recommended:** the new tunnel decoders reject `len ≤ 1` and empty `opus_data`, as upstream does; the existing
UDP decoders are unchanged (non-breaking). (B) Apply the same to `decode_packet[_raw]` (a behaviour change for rumble,
whose resync policy counts decode errors).

### 8.1 Effects on owner-approved decisions (flagged)

- **ADR-0014 D24.** The premise ("only string contents can be invalid through Murmur") is confirmed and made precise,
  not overturned. Proposed amended text, for the orchestrator to apply after the owner's agreement:
  > **D24** After WP-L02, librumble repairs what the C++ protobuf runtime of Murmur and the official client tolerates,
  > and only when strict decoding fails: invalid UTF-8 in string fields becomes U+FFFD (as `QString::fromUtf8` reads
  > it); with WP-L02 D-L3 (B), fields with an unexpected wire type are ignored and unknown groups skipped. Murmur
  > discards unknown fields before forwarding (`Server.cpp:1859-1880`, present since at least 1.4.230), so through an
  > upstream server only invalid UTF-8 can come from another user. A decode error that remains (truncation, bad
  > varint, unbalanced group) cannot be forwarded by Murmur, whose own parser rejects such a message; it ends the
  > connection, and the reconnect is charged to the connection budget.
- **ADR-0014 D3.** "Lossy UTF-8 decoding" becomes "lenient decoding as the C++ runtime" if D-L3 B is chosen.
- **ADR-0014 D13 / WP-B01 §3.8.3.** Add "Opus bitrate clamped to 384 kb/s at 20 ms (librumble's 960-byte Opus cap,
  WP-L02 D-L9)". The test `bitrate_follows_server_max_and_transport` gains the clamp.
- **WP-B01 §2.3 L02-3 / §3.11.** Replace "lossy UTF-8" with the D24 text above. Rename the counter to
  `repaired_decodes`.

---

## 9. Response to review

| Point | Severity | Response | Where |
| --- | --- | --- | --- |
| B-1 wrong wire types forwarded verbatim | blocker | **Rebutted on evidence, hardening offered.** Murmur calls `DiscardUnknownFields()` on every parsed message before its handler (`Server.cpp:1859-1880` at `08ac9b7`, also at v1.5.939, v1.5.857, v1.5.735, v1.5.634, v1.4.230). The C++ runtime stores wrong-wire-type known fields as unknown fields, so they never reach recipients. The upb experiment omitted that call. The premise of ADR-0014 D24 holds for supported servers; its wording is made precise (§8.1). The review's lenient parsing is still adopted as recommended option D-L3 B (cheap, defence in depth, matches "avoid disconnection"), with the review's vectors as tests, and §5.3 step 5 verifies the discard on the real server. | §2.3, §3.4, §5, D-L3, §8.1 |
| M-1 unknown groups | major | **Rebutted for Murmur** (also discarded, same evidence). Under D-L3 B unknown groups are copied by scanning to the matching end tag (depth cap 100); test `unknown_group_is_kept_and_invalid_utf8_is_repaired` replaces `group_wire_type_is_not_walked`. | §3.4, §5.1 |
| M-2 packets over 1024 bytes | major | **Accepted:** 960-byte Opus cap in both encoders, constants exported, size test at 510 kb/s; WP-B01 clamp proposed. | §3.2, D-L9, §8.1 |
| M-3 no real-server check | major | **Accepted:** T6 manual check against the approved image, covering all three changes and the discard behaviour, with low disk use (L7). | §5.3, §6 |
| m-1 D-L5 zero-edge option | minor | **Accepted** and recommended (verified re-exports). | D-L5 |
| m-2 handshake exposure overstated | minor | **Accepted:** evidence corrected; live-path tests added; the handshake test is kept for non-upstream servers. | §2.3, §5.1 |
| m-3 `out` on error / merge | minor | **Accepted:** unchanged on error, one call = one payload, tests. | §3.2 |
| m-4 generated module naming/determinism/semver | minor | **Accepted:** lookup by full name, private static names, descriptor order, `#[doc(hidden)]`, determinism test. | §3.4, D-L8 |
| m-5 test gaps | minor | **Accepted:** `UserStats.version`, fixed vectors plus an inline fixed-seed generator, a literal golden vector, fail-before records, a reachable depth-cap test (group scan). | §5.1, T0 |
| m-6 parallel vs one slot | minor | **Accepted:** sequential. | §6 |
| m-7 rumble behaviour | minor | **Accepted:** analysis recorded; `cargo test -p rumble net::bridge` in T5. | §4, §6 |
| m-8 tunnel decode acceptance | minor | **Accepted** for the new functions (D-L10); the existing decoders are unchanged to stay non-breaking; the test is renamed. | §3.2, D-L10 |
| m-9 path documentation | minor | **Accepted:** the four facts go into the doc fix. | §2.1, §3.2 |
