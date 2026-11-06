# STEP_5: UDP path (protobuf + legacy)

## Status
DONE

## Goal
Port §5's dual-format (protobuf + legacy varint) UDP voice/ping dispatch and the legacy varint
`PacketDataStream` primitive (§5.2), gated by the `legacy-udp` feature, plus the client-side
UDP-vs-TCP-tunnel fallback policy (§5.1, §6.1 point 2) — per the master roadmap's step 5
(`libmumble/porting/PORTING.md` §12). No new crate dependencies were needed for this step.

## Master spec
See STEP_1.md's "Master spec" note — `libmumble/porting/PORTING.md` stays read-only; this repo owns
only its own execution logs. Relevant sections: §5 (UDP voice protocol, in full —§5.1 coexistence of
the two formats and negotiation, §5.2 the legacy varint format), §6.1 point 2 (UDP-vs-TCP-tunnel
choice), §4.2 (`UDPTunnel` TCP message ID 1, whose payload is this step's protobuf-format encoding).

## Prerequisites
STEP_1 (`mumble-proto::udp::{Audio, Ping}`). §12's own roadmap entry also lists STEP_3 as a
prerequisite ("needs `CryptSetup` key material from the handshake") for the *decrypt* half of the UDP
receive path — that half is explicitly out of scope here (see "Excluded" below; OCB2 decrypt is
STEP_6), so this step's actual code has no runtime dependency on STEP_3/STEP_4's output, only on
STEP_1's generated types.

## Scope

### Included
- `udp.rs` (unconditional — this is the *current*, non-legacy format, always available):
  - `UdpMessageType` (`Audio = 0`, `Ping = 1`, §5.1's `udp::NetHeader`) + `TryFrom<u8>`.
  - `UdpMessage` enum wrapping `mumble_proto::udp::{Audio, Ping}`, `decode`/`encode` free functions
    operating on a single already-delimited buffer (a whole UDP datagram, or a `UDPTunnel` TCP
    message's payload — both carry the identical 1-byte-type + protobuf-message encoding, so one
    pair of functions covers both transports).
  - `UdpFallbackPolicy`: mirrors upstream's `NetworkConfig::TcpModeEnabled() || !bUdp` — the
    client-side "try UDP, fall back to TCP-tunneling" decision (§5.1, §6.1 point 2).
- `udp/legacy.rs`, gated behind the (previously empty, now implemented) `legacy-udp` feature:
  - `VarintReader`/`VarintWriter`: a full, faithful port of `PacketDataStream`'s variable-length
    integer codec (§5.2) — `u64`/`i64` (including the negative-number encoding quirk, see
    "Deviations"), the `bool`/`u8`/`u16`/`u32`/`i8`/`i16`/`i32` width-cast wrappers, `f32` (raw
    little-endian bytes, not varint), `f64` (varint-compressed via its raw bit pattern), and
    length-prefixed byte buffers (`read_buf`/`write_buf`).
  - `LegacyType` (the top-3-bits codec tag) + `TryFrom<u8>`, `legacy_type`/`legacy_target_or_context`
    byte-extraction helpers.
  - `LegacyPing` (`Short`/`Full` variants for the 12- and 24-byte forms) + `parse_legacy_ping`/
    `encode_legacy_ping`, mirroring `isPlainPing` + the fork's unconditional `reinterpret_cast`.
  - `LegacyVoiceHeader` + `parse_legacy_voice_header` (type/target-or-context byte, varint
    `senderSession`, varint `frameNumber` — the client-receiving-role layout).
  - `skip_celt_or_speex_frames` (structural TOC-chain walk, discarding frame contents — the
    roadmap's explicit stub-scope decision) and `parse_opus_frame` (full extraction: this port's one
    actually-supported codec, §9).
- Unit tests (39 total in `mumble-client`, up from 17): protobuf `Audio`/`Ping` round trips and
  type-byte rejection; `UdpFallbackPolicy`'s three truth-table cases; varint round trips at every
  length-boundary (`0`, `0x7F`/`0x80`, `0x3FFF`/`0x4000`, `0x1FFFFF`/`0x200000`,
  `0x0FFFFFFF`/`0x10000000`, `0xFFFFFFFF`/`0x100000000`, `u64::MAX`) and negative values (including a
  hand-computed-bytes check for the `-1..=-4` shortcase); truncated-input `UnexpectedEof`; `bool`/
  `f32`/`f64`/buf round trips; legacy type-tag/target-or-context extraction; legacy ping short/full
  parse + reject-wrong-size + reject-nonzero-`versionBlob`; a full CELT-tagged voice packet
  (header + two TOC frames) parse; a full legacy-Opus voice packet parse (including the
  end-of-transmission flag); rejecting a `Ping`-tagged payload as "not voice."

### Excluded (deferred)
- **OCB2 decryption of real UDP-socket traffic** (§5.1's "architectural implication" paragraph,
  §7). §12 step 5's own text explicitly allows this: "Voice payloads remain OCB2-encrypted at this
  point — actual decrypt happens once step 6 lands." Nothing in this step touches ciphertext; `decode`/
  `parse_legacy_voice_header`/etc. all operate on **already-decrypted** buffers (equally valid whether
  that buffer arrived via a `UDPTunnel` TCP message, which is never encrypted, or a future decrypted
  UDP datagram).
- **Wiring a real `tokio::net::UdpSocket`.** No socket I/O exists yet — this step is purely the
  encode/decode/dispatch *primitives*, consistent with STEPs 2-4's "build the primitive, wire it up to
  real transport later" pattern. Actually opening/binding a UDP socket and driving a receive loop is
  final-API-assembly territory (§10, STEP 8) or an explicit later step, not named separately in §12's
  roadmap as its own step — revisit when STEP 8 designs the connection event stream.
  `UdpFallbackPolicy` is deliberately just the policy *decision*, not a transport that acts on it.
  `cargo build -p mumble-client --no-default-features` confirms the crate still compiles with
  *neither* `rustls` nor `legacy-udp` enabled, i.e. `udp.rs`'s core (protobuf-only) surface has no
  hidden dependency on the `legacy-udp` feature being on. Server-side UDP handling is out of this
  port's default-client scope per §10 regardless (`mumble-server`, gated by the `server` feature, has
  no new code from this step).
- **CELT/Speex audio decoding.** Per §5.2's own scope decision (reaffirmed, not re-litigated): dead
  codecs, structurally parsed only far enough to skip/discard frame contents and stay correctly
  positioned in the stream. Revisit only if a real-world legacy-codec interop need appears.
- **Legacy voice *encoding* (client → server).** Only the client-receiving-role packet layout
  (`senderSession`/`frameNumber` present, per `decodeAudio_legacy`'s role split) is implemented — this
  port is client-only in scope (§1), and a modern client always *sends* via the protobuf format in
  practice; encoding legacy-format outgoing voice would only matter for interop with a pre-1.5 server,
  which §5.2 itself flags as low-priority. `VarintWriter` (used for `LegacyPing` encoding and available
  generally) makes adding this later straightforward if a real need appears.
- A `string` (vs. `Buf`) length-prefixed reader (§5.2 mentions both share the same length+bytes shape,
  differing in a read-side length-type footnote — see Deviations). No current caller in the whole port
  needs a UTF-8 string read through this primitive; `read_buf`/`write_buf` cover byte buffers, and a
  caller needing text can `std::str::from_utf8` the result itself.

## Original-source references
- `libmumble/include/mumble/PacketDataStream.hpp` (full file read directly, not just PORTING.md's
  summary — resolved both of §5.2's flagged "⚠️ TO VERIFY" points, see Deviations).
- `libmumble/include/mumble/Message.hpp:26-53` (`legacy::udp::Type`, the fixed `Ping` struct,
  `isPlainPing`, `legacy::udp::type()`).
- `libmumble/src/Peer.cpp:322-393` (`P::UDP::threadFunc` — the exact protobuf-Ping-first /
  legacy-plain-ping / else-opaque-to-`encrypted`-callback dispatch order §5.1 describes, and the
  unconditional `reinterpret_cast<Ping*>` this step's `parse_legacy_ping` replaces with bounds-checked
  parsing).
- `mumble/src/mumble/ServerHandler.cpp:344-346` (`ServerHandler::sendMessage`'s
  `NetworkConfig::TcpModeEnabled() || !bUdp` — the exact condition `UdpFallbackPolicy::
  should_tunnel_over_tcp` mirrors) and `:214` (`database->getUdp(qbaDigest)`, the per-server `bUdp`
  cache `udp_confirmed` stands in for).
- `mumble/src/MumbleProtocol.cpp:648-655,798-865` (`UDPDecoder<role>::decodeAudio_legacy` — the
  confirmed-from-upstream legacy voice framing: target/context bits, varint `senderSession`/
  `frameNumber`, CELT/Speex TOC-chain framing, legacy-Opus size+flag varint).
- `mumble/src/MumbleUDP.proto` (via this repo's own `proto/MumbleUDP.proto` copy, STEP_1) — `Audio`/
  `Ping` message shapes.

## C++ → Rust mapping
| C++ element | Rust counterpart | Crate/module |
|---|---|---|
| `udp::NetHeader` (`Pack.hpp:76`, 1-byte type) | `UdpMessageType` + `decode`/`encode` | `mumble-client::udp` |
| `Message::type(pack)`/protobuf-first dispatch order (`Peer.cpp:349-374`) | `decode`'s type-byte-then-protobuf-decode | `mumble-client::udp` |
| `NetworkConfig::TcpModeEnabled() || !bUdp` (`ServerHandler.cpp:344-346`) | `UdpFallbackPolicy::should_tunnel_over_tcp` | `mumble-client::udp` |
| `PacketDataStream` (`PacketDataStream.hpp`, full class) | `VarintReader`/`VarintWriter` | `mumble-client::udp::legacy` |
| `legacy::udp::Type`/`type()` (`Message.hpp:28,48-51`) | `LegacyType` + `legacy_type` | `mumble-client::udp::legacy` |
| `legacy::udp::Ping` struct + `isPlainPing` (`Message.hpp:30-46`) | `LegacyPing` + `parse_legacy_ping`/`encode_legacy_ping` | `mumble-client::udp::legacy` |
| `decodeAudio_legacy`'s header parse (`MumbleProtocol.cpp:798-825`) | `parse_legacy_voice_header` | `mumble-client::udp::legacy` |
| CELT/Speex TOC-chain loop (`:826-847`) | `skip_celt_or_speex_frames` | `mumble-client::udp::legacy` |
| Legacy-Opus size+flag varint (`:851-861`) | `parse_opus_frame` | `mumble-client::udp::legacy` |

## Tasks
- [x] `udp.rs`: `UdpMessageType`, `UdpMessage`, `decode`/`encode`, `UdpFallbackPolicy`.
- [x] `udp/legacy.rs`: `VarintReader`/`VarintWriter` (full `PacketDataStream` port), `LegacyType`,
      `LegacyPing`, `LegacyVoiceHeader`/`parse_legacy_voice_header`, `skip_celt_or_speex_frames`,
      `parse_opus_frame`.
- [x] Wire `pub mod udp;` (unconditional) and `#[cfg(feature = "legacy-udp")] pub mod legacy;` (inside
      `udp.rs`, since `legacy-udp` gates specifically the legacy sub-surface) into the crate.
- [x] No new dependencies — confirmed no `Cargo.toml` sign-off round was needed for this step (pure
      Rust, built entirely on already-approved `bytes`/`prost`/`mumble-proto`).
- [x] Unit tests (see "Included" above for the full list) — 39 passing in `mumble-client`, up from 17
      after STEP_4.
- [x] `cargo build --workspace`, `cargo test --workspace`, `cargo clippy --workspace --all-targets`
      clean. Also verified `--no-default-features` (neither `rustls` nor `legacy-udp`) builds/lints
      clean, and `--no-default-features --features legacy-udp` (legacy path on, TLS off) builds, lints,
      and passes all 37 applicable tests.

## Deviations from the spec
- **[DEV-16] `VarintReader`/`VarintWriter` return `Result`/fail fast per call, instead of
  `PacketDataStream`'s sticky `m_ok` boolean + best-effort zero-filled reads on overrun.** The C++
  class keeps going after a failed read (returning `0`/truncated data and flipping a flag the caller
  must remember to check afterward, `PacketDataStream.hpp:256-266,280-300`). `UnexpectedEof` is
  returned immediately at the point of failure instead — strictly more informative (identifies exactly
  which field failed) and removes the risk of a caller forgetting to check `operator bool()` and
  silently using zero-filled garbage. `VarintWriter` similarly can never fail (backed by a growable
  `Vec<u8>` instead of a fixed-capacity span), so it has no `Result`-returning methods at all — a
  behavior change from the fork's fixed-buffer writer, but one with no observable effect on the bytes
  actually produced.
- **[DEV-17] Resolved PORTING.md §5.2's "⚠️ TO VERIFY" on `float`'s byte order.** Direct inspection of
  `libmumble/include/mumble/PacketDataStream.hpp:184-211` (raw union-based read/write, no
  `Endian::toHost()`/`toNetwork()` call) and `libmumble/src/Peer.cpp:364` (`legacy::udp::Ping`'s
  fixed struct is read via a bare `reinterpret_cast`, same pattern) confirms both are genuinely
  unconverted host-memory-order reads/writes, not a latent bug masked by only-ever-running on
  little-endian hosts. Since every realistic Mumble deployment (and this entire port) targets
  little-endian hardware, `VarintReader::read_f32`/`VarintWriter::write_f32` and
  `parse_legacy_ping`/`encode_legacy_ping` hardcode little-endian (`to_le_bytes`/`from_le_bytes`) as
  the actual wire-compatible behavior. This resolves the open question rather than carrying it
  forward; `libmumble`'s master doc itself is not editable by this repo, so the resolution lives here
  and should be folded into PORTING.md by whoever has write access to it.
- **[DEV-18] Resolved PORTING.md §5.2's second "⚠️ TO VERIFY": the legacy `Ping` struct is 24 bytes,
  not 20.** PORTING.md's own inline transcription of the struct (`// 20 bytes, packed`) doesn't match
  its own field list one line above (`versionBlob: u32, timestamp: u64, sessions: u32, maxSessions:
  u32, maxBandwidth: u32` = `4+8+4+4+4 = 24`), and direct inspection of
  `libmumble/include/mumble/Message.hpp:30-36` plus `isPlainPing`'s own `data.size() != 24` check
  (`:39`) confirms 24 is correct. `LegacyPing::Full` and `parse_legacy_ping`/`encode_legacy_ping` use
  24 bytes; not acted on in `PORTING.md` itself since that file is read-only for this repo.
- **[DEV-19] `read_buf`'s length prefix is read via the `u32`-truncating path even though
  `write_buf` encodes the length as a full `u64`.** A faithful reproduction of a real (if practically
  unreachable outside multi-gigabyte buffers) asymmetry in the original: `PacketDataStream::
  operator<<(BufViewConst)` casts the length to `uint64_t` before encoding it, but `operator>>(Buf&)`
  declares `uint32_t size` and reads through the `u32`-mapped (truncating) operator
  (`PacketDataStream.hpp:213-232`). Recorded because it's non-obvious from the encode side alone.
- **[DEV-20] Only the client-receiving-role legacy voice header layout is implemented** (see
  "Excluded" above) — `senderSession`/`frameNumber` are always parsed as present, matching what a
  client receives from the server, not what it would send.

## Acceptance criteria
- [x] Protobuf `Audio`/`Ping` round-trip through `udp::encode`/`udp::decode` byte-for-byte; an unknown
      type byte and an empty payload are both rejected with a specific `UdpDecodeError` variant, not a
      panic.
- [x] `UdpFallbackPolicy::should_tunnel_over_tcp` matches `NetworkConfig::TcpModeEnabled() || !bUdp`'s
      truth table exactly (three cases tested: UDP confirmed and not forced → false; UDP unconfirmed →
      true; forced even with UDP confirmed → true).
- [x] `VarintReader`/`VarintWriter` round-trip every encoding-length boundary named in §5.2's table
      (1/2/3/4/5/9-byte forms) for unsigned values, and the `-1..=-4` shortcase plus the general
      negative marker for signed values, with the shortcase's exact output bytes hand-verified against
      `PacketDataStream.hpp`'s algorithm.
- [x] A truncated varint read fails with `UnexpectedEof` rather than panicking or silently returning a
      zero-filled value.
- [x] `parse_legacy_ping` accepts both the 12- and 24-byte forms, rejects any other size, and rejects a
      non-zero `versionBlob` (matching `isPlainPing` exactly); round-trips through `encode_legacy_ping`.
- [x] A full legacy CELT-tagged voice packet (header + TOC-chained frames, one of them
      zero-length/terminating) parses with the correct `target_or_context`/`senderSession`/
      `frameNumber` and the correct frame count, with the frame *contents* discarded per the stub-scope
      decision.
- [x] A full legacy Opus-tagged voice packet parses the size+end-of-transmission-flag varint and
      extracts exactly that many payload bytes, with the flag correctly reported.
- [x] `cargo build --workspace`, `cargo test --workspace`, `cargo clippy --workspace --all-targets` all
      clean, including with `--no-default-features` and `--no-default-features --features legacy-udp`.

## Notes / open questions carried forward
- §5.1's `bUdp`-update-trigger ⚠️ TO VERIFY (exact event that flips "UDP confirmed working" — presumably
  a UDP ping round trip) is still open; `UdpFallbackPolicy.udp_confirmed` is a plain field the caller
  sets, deliberately not wired to any specific trigger yet since no UDP socket exists in this port yet
  to receive that confirmation from.
- The `string` (`std::string`) length-prefixed read isn't implemented (see Excluded) — if a future step
  finds an actual `PacketDataStream`-encoded text field to decode, add `read_string`/`write_str`
  alongside `read_buf`/`write_buf` rather than routing text through `read_buf` plus a separate
  `str::from_utf8` call at every call site.
- DEV-17/DEV-18 resolve two of PORTING.md's own flagged open questions from direct source inspection.
  Since this repo cannot edit that file, whoever next has write access to `libmumble/porting/
  PORTING.md` should fold both resolutions in (removing the ⚠️ markers) — until then, treat this
  STEP_5.md as the authoritative resolution for `librumble`'s own purposes.
- STEP_6 (`CryptOCB2`) is next per §12's roadmap — it's what turns a raw UDP-socket datagram into the
  decrypted buffer everything in this step's `udp.rs`/`udp/legacy.rs` already knows how to dispatch.
