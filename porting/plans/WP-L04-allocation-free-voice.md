# WP-L04 — librumble: allocation-free voice hot path (caller-buffer APIs)

**Status:** Draft rev. 2, awaiting owner decisions. Rev. 2 answers the adversarial review
`WP-L04-allocation-free-voice.review.md` (0 blocking, 3 major, 8 minor, 2 nits; §10). Decisions D-1 … D-12 (§9) are
open; the answers are to be recorded in ADR-0051 (number reserved, file not written until the owner has answered).
**Target repository:** `librumble`, base `main` at `7416705` (WP-L03 merged). Rev. 1 was written against `9408eff`;
between the two, WP-L03 changed only `Cargo.toml`, `connect.rs`, `connect/dial.rs`, `connection.rs`, `handshake.rs`,
`lib.rs`, `ping.rs`, `tls.rs` and `examples/l03_check.rs` (`git diff --stat 9408eff 7416705 -- crates`). The voice
files (`voice.rs`, `voice_crypto.rs`, `udp.rs`, `udp/legacy.rs`, `codec.rs`, `tcp.rs`) and `mumble-crypto` are
byte-identical at `d0e8e59`, `188f1da`, `9408eff` and `7416705`, so every `src/…` line cited below holds at `7416705`
(the one exception, `connection.rs`, is cited at its `7416705` line). Crates `mumble-client` (changed) and
`mumble-crypto` (read only, unchanged).
**Consumers that align afterwards:** `rumble` (`5509386`, on `origin/main` and `claude/festive-fermat-82mikw`; pins librumble `188f1da`) and
`librumble-bot` (base `56d1992`, pins `d0e8e59`), each in its own work package and only when the owner says so (§7).
`near` builds on `librumble-bot` and changes nothing.
**Compatibility bar:** every change is additive. `rumble` and `librumble-bot` compile and behave unchanged after a pin
move to this WP's last commit without any code change; the existing allocating functions keep their signatures and
outputs (byte-identical datagrams, identical decoded events), proven against the base implementation kept as a test
oracle (§5).
**After WP-L03.** WP-L03 is merged (`7416705`); WP-L04 touches none of its source files (§3.1). The only file both
edit is `README.md` (one "Status" bullet each), so WP-L04 adds its bullet on top of WP-L03's. WP-L03's APIs
(`connect::Timeouts`, `ping::KeepAlive`, `Connection::establish`, `connect_host`) are not used or changed here.
**Origin:**
- rumble STEP 9.4 §6 (`rumble@5509386:planning/STEP_9.4_security_and_robustness.md:112-124, 193`): rumble removed
  its own per-packet allocations; "the UDP encode … and the receive path … allocate inside `mumble-client`. They need
  `encrypt_into`/`decrypt_into`/decode-into-buffer APIs, which should be a librumble work package (the bot benefits
  too)".
- rumble CLAUDE.md, hot-path rule: a real-time hot path (tens of packets per second per speaker) reuses scratch
  buffers held by long-lived objects, including whatever feeds the audio callback.
- librumble-bot WP-B01 review m-10 and ADR-0014 D13: the UDP path's allocations were accepted as a documented residual
  (`bot@56d1992:docs/plans/WP-B01-librumble-bot.md:1772`); WP-L02 §1 listed "no allocation-free UDP encode
  (`voice_crypto::encrypt_into`)" as a non-goal for the same reason. This WP closes that residual.
- Precedent: `VoiceSession::encode_tunnel_audio_frame_into` and `udp::encode_into` (WP-L02, ADR-0015 D-L1 A): append
  to a caller's `BytesMut`, `out` unchanged on error.

## Citation conventions

| Prefix | Revision |
| --- | --- |
| `src/…` | librumble `7416705` (identical to `9408eff` for every file cited except `connection.rs`), `crates/mumble-client/src/` |
| `crypto/…` | librumble `7416705`, `crates/mumble-crypto/src/` |
| `rumble/…` | `rumble@5509386`; `net/` = `crates/rumble/src/net/`, `audio/` = `crates/rumble/src/audio/` |
| `bot/…` | `librumble-bot@56d1992`; `bot/src/` = `crates/mumble-bot/src/` |
| `prost/…`, `prost-derive/…`, `bytes/…`, `zeroize/…`, `opus/…`, `opusic-sys/…` | crates.io sources of the versions in librumble's `Cargo.lock`: prost and prost-derive 0.14.6, bytes 1.12.2, zeroize 1.9.2, opus 0.4.0, opusic-sys 0.7.9 |

Every "allocation" below means a call into Rust's global allocator (`alloc`, `alloc_zeroed` or `realloc`). The
counts in §2 are read from the sources; task T1 measures them before anything else changes (§5.2, §6).

---

## 1. Goal, scope and non-goals

### Goal

A consumer that keeps a few buffers of its own sends and receives voice over UDP (and parses tunnelled voice) with
**zero allocations per packet in steady state**, and the proof is a test that counts allocations, not an argument.

"Steady state" means after the first packet of each sender (which creates that sender's Opus decoder) and after every
reused buffer has grown to the largest packet seen.

### In scope

| Id | Change | Kind |
| --- | --- | --- |
| L04-1 | `VoiceCryptState::encrypt_into` / `decrypt_into` (append to a `BytesMut`); `encrypt` / `decrypt` reimplemented on the same core | additive |
| L04-2 | `VoiceSession::encode_audio_frame_into`, `encode_ping_into` (encrypted UDP datagram appended to a `BytesMut`); `encode_audio_frame` / `encode_ping` reimplemented on top | additive |
| L04-3 | A borrowing parser of the UDP protobuf `Audio` message (crate-private, D-6), equal to prost's on every input (differential test) and allocation-free on success **and** on error | internal |
| L04-4 | `VoiceSession::decode_packet_into`, `decode_tunnel_packet_into` (PCM appended to a `Vec<i16>`, metadata returned as `DecodedVoice`), `decode_packet_raw_ref`, `decode_tunnel_packet_raw_ref` (borrowed `RawVoiceEventRef<'_>`), `voice::MAX_FRAME_SAMPLES_PER_CHANNEL`; the four existing decoders reimplemented on top | additive |
| L04-5 | An allocation-counting integration test (own test binary, own `#[global_allocator]`, no new crate) that proves zero steady-state allocations for every new path and pins the count of every reimplemented allocating function at one | test |
| L04-6 | Informational micro-benchmark `examples/l04_bench.rs` (std only), old vs new, numbers in the work log (D-9) | tooling |
| L04-7 | Module docs of `voice` and `voice_crypto` ("Hot path" section), work log `porting/WP-L04.md`, README "Status" bullet | docs |

### Non-goals

- **No change to `mumble-crypto`.** `CryptOcb2::encrypt`/`decrypt` already write into caller slices
  (`crypto/lib.rs:150, 221-227`) and allocate nothing.
- **No change to the TCP layer** (`tcp.rs`, `connection.rs`, `message.rs`): the receive side of the TCP tunnel copies
  every frame of up to 64 KiB out of the read buffer (`src/tcp.rs:356-359`, one allocation per tunnelled packet).
  Fixing it needs a borrowing reader API on `Connection`/`ConnectionReader`, which WP-L03 has just reworked, and the
  tunnel is the fallback transport. Recorded as residual R-1 (§8) and offered in D-1 (B).
- **No TCP `Ping` change.** `ping::build_ping_message`, `Connection::send_ping` and WP-L03's `ping::KeepAlive` run
  once per 5 s, not per voice packet.
- No change to the wire format, to the crypto state machine, to the Opus settings or to any existing signature.
- No allocation-free *legacy* (pre-1.5) sending: not supported at all (`VoiceSessionError::LegacySendingNotSupported`).
- No consumer change in this WP (§7 describes the alignments).
- No new crate, no Cargo feature change. The only `Cargo.toml` change is the `[[example]]` entry of the optional live
  check (T9, D-11 A). MSRV stays 1.85.

---

## 2. Evidence: every allocation per packet today

Base `7416705` (voice files identical to `9408eff`). Reading only; T1 replaces "predicted" by "measured" (§5.2).

### 2.1 Send path (client → server)

**UDP audio: `VoiceSession::encode_audio_frame`** (`src/voice.rs:496-518`) — predicted **3** per packet:

| # | Where | What |
| --- | --- | --- |
| S1 | `src/voice.rs:511` | `opus_encode_scratch[..len].to_vec()`: the Opus payload copied into a fresh `Vec<u8>` for `Audio.opus_data` |
| S2 | `src/udp.rs:123` (`encode_typed`, via `udp::encode`, `src/voice.rs:515`) | `Vec::with_capacity(1 + encoded_len)`: the plaintext datagram |
| S3 | `src/voice_crypto.rs:200` (`VoiceCryptState::encrypt`, via `src/voice.rs:517`) | `vec![0u8; WIRE_HEADER_LEN + plaintext.len()]`: the encrypted datagram |
| — | `src/voice.rs:517` `.into()` | `Bytes::from(Vec)` with `len == capacity` reuses the allocation (`bytes/src/bytes.rs:952-957`): no allocation |

The Opus encode itself writes into the session's reused scratch (`src/voice.rs:572-575`); `Encoder::encode_i16` passes
slices to libopus (`src/codec.rs:207-209`).

**UDP ping: `VoiceSession::encode_ping`** (`src/voice.rs:579-583`) — predicted **2**: `src/udp.rs:123` and
`src/voice_crypto.rs:200`. Rate: one per ping tick (rumble and the bot each run their own UDP ping timer), not per
voice frame, but on the same code path, so it is covered.

**Tunnel audio: `encode_tunnel_audio_frame_into`** (`src/voice.rs:534-567`) — **0** in steady state already: the
`opus_data` `Vec` is moved through the message and back (`:549-565`), `udp::encode_into` reserves in the caller's
buffer (`src/udp.rs:112-117`). `Connection::send_udp_tunnel` copies into the connection's reused write buffer
(`src/connection.rs:373-381` at `7416705`). Kept as is; the counting test pins it at 0.

### 2.2 Receive path (server → client)

**UDP audio, decoded: `decode_packet`** (`src/voice.rs:589-592`) — predicted **4** per packet (5 with positional audio):

| # | Where | What |
| --- | --- | --- |
| R1 | `src/voice_crypto.rs:280` | `vec![0u8; ciphertext.len()]`: the plaintext (after the early rejects of `:214-216, 268-277`, before the tag check) |
| R2 | `src/udp.rs:87` → prost `bytes::merge` (`prost/src/encoding.rs:722`) → `<&[u8] as Buf>::copy_to_bytes`, which `bytes` does not override for slices (`bytes/src/buf/buf_impl.rs:2895-2930`), so the default runs: `BytesMut::with_capacity(len)` (`buf_impl.rs:2374`) | a temporary copy of `opus_data` |
| R3 | `prost/src/encoding.rs:675-679` (`Vec<u8>::replace_with`: `clear`, `reserve`, `put`) | the `Vec<u8>` of `Audio.opus_data` |
| R4 | prost's repeated-`float` merge, only when the sender sends positional audio (`MumbleUDP.proto` field 6) | `Audio.positional_data: Vec<f32>`, parsed and then dropped (`src/voice.rs:726-741` ignores it) |
| R5 | `src/voice.rs:722` | `opus_decode_scratch[..n].to_vec()`: the decoded PCM |

**UDP audio, raw: `decode_packet_raw`** (`src/voice.rs:617-620`) — predicted **3** (R1-R3; R4 with positional audio).
The `Vec` of R3 is moved into `RawVoiceEvent::Audio` (`src/voice.rs:738`).

**UDP ping received** — predicted **1** (R1): `Ping` has no length-delimited field, prost decodes it in place.

**Tunnel audio: `decode_tunnel_packet_raw` / `decode_tunnel_packet`** (`src/voice.rs:637-658`) — predicted **2** / **3**
(R2, R3; R5), plus R4 with positional audio. Outside `VoiceSession`, the TCP frame copy of `src/tcp.rs:356-359` adds one
(R-1, out of scope).

**Legacy format** (`legacy-udp`, servers before 1.5) — predicted **4** for a decoded Opus packet and **3** raw (rev. 2,
review R4-01): R1; `parse_opus_frame` copies the payload into `Bytes` (`Bytes::copy_from_slice`,
`src/udp/legacy.rs:501-507`); `payload.to_vec()` copies it again (`src/voice.rs:766`); R5 (decoded only). The header,
ping and varint readers of `udp/legacy.rs` borrow (`VarintReader::read_raw_bytes` returns `&'a [u8]`,
`src/udp/legacy.rs:108-115`); only `parse_opus_frame` and the writers allocate. `parse_opus_frame` is public API
(`pub mod legacy`, `src/udp.rs:13-14`) and keeps its signature (§3.5).

**Error paths.**
- A packet rejected by the nonce rules or as too short: 0 (returns before R1).
- A packet that fails the OCB2 tag check: 1 (R1 happens before the check, `src/voice_crypto.rs:280-284`).
- A packet that authenticates but does not parse (rev. 2, review R4-04): R1, plus whatever the fields before the
  error allocated (an `opus_data` before a bad trailing key costs R2 + R3), plus the error itself:
  `prost::DecodeError` is a `Box<Inner>` holding a `stack: Vec<…>` (`prost/src/error.rs:19-31, 94-101`). An error
  raised by `decode_key` or `skip_field` is returned as is (**1** allocation); an error inside a **known** field's
  merge is passed through `error.push(STRUCT_NAME, field)` (`prost-derive/src/lib.rs:118-121`, `error.rs:70-72`),
  which allocates the `Vec` too (**2**). A plaintext whose first byte is the ping type is decoded twice (carve-out,
  then dispatch, `src/voice.rs:692-699`), so its error cost counts twice. An empty plaintext (`vec![0u8; 0]` does not
  allocate) or an unknown type byte (`src/udp.rs:84-86`, no prost call) adds nothing to R1. The same holds for every
  malformed tunnel payload, which any client can make the server relay as long as it parses at the server.

**Not steady state (allowed):** the first packet of a new sender creates an Opus decoder (`src/voice.rs:713-717`).
`opus::Decoder::new` allocates in C only (`opus_decoder_create`, `opus/src/lib.rs:696-704`), which the Rust count
does not see; the Rust side is the `HashMap` insertion, which allocates only when the map grows (hashbrown: the 1st,
4th, 8th, 15th … sender), so a new sender costs 0 or 1 counted allocation (rev. 2, review R4-06).
`VoiceSession::new` allocates its scratch buffers once.

### 2.3 What the allocation count can and cannot see

- libopus is built by `opusic-sys` with CMake defaults, and `OPUS_VAR_ARRAYS` is on by default
  (`opusic-sys/opus/CMakeLists.txt:122-128`; `opusic-sys/build.rs` does not override it): encode and decode use stack
  arrays, not the heap. In any case libopus calls C `malloc`, which a Rust `#[global_allocator]` never sees. The proof
  of this WP covers the **Rust heap**; the plan claims nothing about C allocations beyond the build setting above.
- `mumble-client` spawns no thread and does nothing in the background on the voice path, so a per-thread counter sees
  every allocation a call makes.
- Allocations are counted in a debug build. An optimiser may remove an allocation (LLVM can elide a
  `malloc`/`free` pair) but never add one, so a debug count of zero holds in release too.

### 2.4 Consumers today

- **rumble** (`rumble/net/voice.rs`): `encode_frame` returns the `Bytes` of `encode_audio_frame` (`:936-940`);
  `encode_tunnel_frame` already reuses a `BytesMut` (`:946-951`); `send_udp_ping` (`:955-959`); `handle_incoming`
  (`:964-985`) calls `decode_packet` / `decode_tunnel_packet` and moves the PCM `Vec<i16>` into its jitter buffer
  (`:972`; `rumble/audio/jitter.rs:82, 224`: `BTreeMap<u64, Vec<i16>>`, `push(…, pcm: Vec<i16>, …)`). UDP receive uses
  a reused stack buffer (`rumble/net/bridge.rs:913, 1160-1164`). At 50 packets/s per speaker, a channel with three
  speakers costs about 600 receive allocations per second in librumble today, plus 150 on send while talking.
- **librumble-bot** (`bot/src/voice/task.rs`): `ping_tick` → `encode_ping` (`:416-434`); `datagram` →
  `decode_packet_raw`, then `RawSink::deliver` moves `opus_data` into `Bytes` (`:450-514`; `bot/src/voice/receive.rs:
  133-170`); `tunnel` → `decode_tunnel_packet_raw` (`:516-526`); `send` → `encode_audio_frame` over UDP and
  `encode_tunnel_audio_frame_into` over the tunnel (`:673-701`). The receive buffer is reused (`:106, 124, 217`).
  `RawSink::deliver` checks the sender **after** the packet was parsed, so packets of unknown senders pay R2-R3 for
  nothing. The bot's `VoicePacket.opus` is an owned `Bytes` that crosses a channel to the bot's user: one allocation
  per delivered packet is inherent to that public API and stays (§7.2).

### 2.5 Summary: predicted counts per call

The baseline test of T1 asserts the column "today"; from T5 it asserts the column "after" for the old functions,
and the new functions are asserted at 0 (§5.2).

| Call (one packet) | Today | After, old function | New function |
| --- | --- | --- | --- |
| `encode_audio_frame` | 3 (S1-S3) | 1 | `encode_audio_frame_into`: 0 |
| `encode_ping` | 2 | 1 | `encode_ping_into`: 0 |
| `encode_tunnel_audio_frame_into` | 0 | 0 | — |
| `decode_packet`, audio | 4 (R1-R3, R5) | 1 | `decode_packet_into`: 0 |
| `decode_packet`, audio with positional data | 5 (R1-R5) | 1 | 0 |
| `decode_packet`, ping | 1 | 0 | 0 |
| `decode_packet`, tag failure | 1 | 0 | 0 |
| `decode_packet`, authenticated but unparseable | R1 + 1 per key-level error or 2 per field-level error (twice when the first byte is the ping type) + what the fields before the error allocated; per input in T1's corpus (§5.2) | 0 | 0 |
| `decode_packet_raw`, audio | 3 | 1 | `decode_packet_raw_ref`: 0 |
| `decode_tunnel_packet_raw`, audio | 2 | 1 | `decode_tunnel_packet_raw_ref`: 0 |
| `decode_tunnel_packet`, audio | 3 | 1 | `decode_tunnel_packet_into`: 0 |
| `decode_packet`, legacy Opus (`legacy-udp`) | 4 (R1, `legacy.rs:506`, `voice.rs:766`, R5) | 1 | 0 |
| `decode_packet_raw`, legacy Opus (`legacy-udp`) | 3 | 1 | `decode_packet_raw_ref`: 0 |
| `VoiceCryptState::encrypt` / `decrypt` | 1 / 1 | 1 / 1 | `encrypt_into` / `decrypt_into`: 0 |

---

## 3. Design

### 3.1 Files touched

```
crates/mumble-client/src/voice_crypto.rs        + encrypt_into, decrypt_into; crate-private slice cores; encrypt/decrypt on top
crates/mumble-client/src/udp.rs                 + `mod borrowed;` (crate-private); encode_typed_into generic over BufMut (crate)
crates/mumble-client/src/udp/borrowed.rs        new: AudioRef<'a>, decode_audio_ref, decode_ping, own varint/key/skip readers
crates/mumble-client/src/udp/legacy.rs          + pub(crate) parse_opus_frame_ref (borrowing); parse_opus_frame on top (R4-01)
crates/mumble-client/src/voice.rs               + RawVoiceEventRef, DecodedVoice, MAX_FRAME_SAMPLES_PER_CHANNEL,
                                                  *_into / *_ref methods, scratch fields; old encoders/decoders on top
crates/mumble-client/tests/alloc_free_voice.rs  new: counting #[global_allocator], baseline and steady-state tests
crates/mumble-client/examples/l04_bench.rs      new: informational benchmark (D-9), needs no feature, no [[example]] entry
crates/mumble-client/examples/l04_check.rs      new (T9, D-11 A only); Cargo.toml gains its [[example]] entry
porting/WP-L04.md, README.md                    work log; one README bullet on top of WP-L03's
```

**Not touched:** WP-L03's files (`lib.rs`, `connect.rs`, `connect/dial.rs`, `ping.rs`, `connection.rs`,
`handshake.rs`, `tls.rs`, `examples/l03_check.rs`), and `Cargo.toml` except T9's `[[example]]` entry. `lenient.rs`,
`tcp.rs`, `message.rs`, `codec.rs` and `mumble-crypto` are not touched either. The new parser lives under `udp/`,
declared in `udp.rs`, so `lib.rs` keeps its module list. The integration test and the benchmark example are
discovered by Cargo without a manifest entry.

### 3.2 Buffer conventions (D-2)

The WP-L02 convention, extended:

- **Bytes out: append to a caller's `&mut BytesMut`.** One call appends exactly one packet. On error, `out` has the
  length it had before the call. The zero-allocation guarantee holds for a caller that `clear()`s the buffer before
  reuse. A caller that splits each packet off and hands it to another task (the bot's tunnel lane,
  `bot/src/voice/task.rs:689-698`) gets a fresh allocation whenever the earlier packet is still held; the rustdoc of
  every `_into` function says so (rev. 2, review R4-12).
- **PCM out: append to a caller's `&mut Vec<i16>`.** On error or for a non-audio event, `pcm` is unchanged.
- **Capacity is the caller's.** A call allocates only when the caller's buffer is too small. The constants that size
  the buffers are public: `voice::MAX_UDP_PACKET_SIZE` (1024) for datagrams, and the new
  `voice::MAX_FRAME_SAMPLES_PER_CHANNEL` (5 760 = 120 ms at 48 kHz, today's private `MAX_OPUS_FRAME_SAMPLES`,
  `src/voice.rs:65`) times the channel count for PCM. A larger datagram than 1024 bytes still decrypts (today's
  behaviour, no new limit), it only grows a buffer once.
- **One `reserve` per call, of the exact final size (rev. 2, review R4-09).** The length of a datagram is known only
  after the Opus encode, the length of the PCM only after the Opus decode, so a wrapper cannot allocate the final
  buffer up front. Rule for the cores: they compute the final size first (the plaintext is in the session's scratch,
  the PCM in the decode scratch), then call `reserve(n)` exactly once, then write. A wrapper passes an empty
  `BytesMut::new()` / `Vec::new()`, which `reserve(n)` grows to exactly `n` (for `n ≥ 8` bytes, `n ≥ 4` `i16`s:
  `bytes/src/bytes_mut.rs:681-687` → `Vec::reserve`; every packet and every PCM frame is above these minimums), so
  `freeze()` sees `len == capacity` and reuses the allocation (`bytes_mut.rs:259-266` → `bytes.rs:952-956`). A second
  `reserve` or a growing `put_bytes` would add a reallocation or a `Shared` box (`bytes.rs:958-960`). The counting
  test pins the wrappers at exactly 1 (§5.2).

### 3.3 Crypto layer (L04-1)

```rust
impl VoiceCryptState {
    /// Appends the wire packet for `plaintext` (nonce byte, 3 tag bytes, ciphertext) to `out`. Advances the encrypt
    /// nonce by one on success only. On error `out` and the state are unchanged.
    pub fn encrypt_into(&mut self, plaintext: &[u8], out: &mut BytesMut) -> Result<(), EncryptError>;

    /// Appends the plaintext of `packet` to `out`, with exactly the nonce, history and counter bookkeeping of
    /// [`Self::decrypt`]. On error `out` keeps its previous length and the state is unchanged; bytes that were
    /// written past that length before the tag check failed are zeroed first, so no unauthenticated plaintext stays
    /// in the buffer.
    pub fn decrypt_into(&mut self, packet: &[u8], out: &mut BytesMut) -> Result<(), DecryptError>;
}
```

- Both are thin wrappers over crate-private cores that work on slices:
  `encrypt_to_slice(&mut self, plaintext, out: &mut [u8])` (`out.len() == WIRE_HEADER_LEN + plaintext.len()`) and
  `decrypt_to_slice(&mut self, packet, out: &mut [u8]) -> Result<usize, DecryptError>`. The session (§3.5) uses the
  cores on its own scratch; `encrypt`/`decrypt` become `vec![0; n]` + core, one allocation each, as today.
- The order of checks is kept exactly: size checks before the nonce increment (`src/voice_crypto.rs:189-196`); the
  nonce classification and the history check before any write (`:222-277`); restore of the nonce on tag failure
  (`:281-284`).
- `out` growth: one `reserve(n)` (§3.2), then `put_bytes(0, n)`, which then fits without growing (no `unsafe`, a
  memset of at most ~1 KiB, negligible next to AES), then the core writes into `&mut out[start..]`.
- **Unauthenticated plaintext (D-7).** `CryptOcb2::decrypt` writes `out` before it compares the tag
  (`crypto/lib.rs:243, 266, 275`). Today that output lives in a fresh `Vec` that is dropped unzeroed. With reused
  buffers it would stay readable in the caller's buffer, so the core zeroes `out` on every failure after the write,
  and the `BytesMut` wrapper truncates afterwards.

### 3.4 Borrowing parser of `MumbleUDP.Audio` (L04-3, D-3)

prost can only decode `bytes` fields of `&[u8]` input into an owned `Vec<u8>` through a temporary `Bytes` (R2, R3),
also when merging into a reused message, and every decode error boxes (§2.2). A parser of the eight fields of
`Audio` (`proto/MumbleUDP.proto`: `target`=1 and `context`=2 in a oneof, `sender_session`=3, `frame_number`=4,
`opus_data`=5, `positional_data`=6, `volume_adjustment`=7, `is_terminator`=16) that borrows `opus_data` from the
input removes both.

```rust
// udp/borrowed.rs (crate-private, D-6)
pub(crate) struct AudioRef<'a> {
    pub(crate) header: Option<mumble_proto::udp::audio::Header>,   // last of target/context wins
    pub(crate) sender_session: u32,
    pub(crate) frame_number: u64,
    pub(crate) opus_data: &'a [u8],                                 // last occurrence wins, borrowed
    pub(crate) positional_values: usize,                            // validated and counted, not stored
    pub(crate) volume_adjustment: f32,
    pub(crate) is_terminator: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Malformed;
/// `payload` without the type byte. Accepts exactly the inputs prost's generated `Audio::decode` accepts, with
/// equal field values; never allocates.
pub(crate) fn decode_audio_ref(payload: &[u8]) -> Result<AudioRef<'_>, Malformed>;
```

Rules, each taken from the prost 0.14.6 code that `Audio::decode` runs, and each covered by the differential test
(§5.1):
- **Varint:** at most 10 bytes, the 10th must be below `0x02` (`prost/src/encoding/varint.rs:157-174`); a varint that
  runs past the end is an error.
- **Key:** key above `u32::MAX` is an error, wire types 6 and 7 are errors, field number 0 is an error
  (`prost/src/encoding.rs:115-128`).
- **Known fields:** the wire type must match (prost's `check_wire_type`); `uint32` fields keep the low 32 bits of the
  varint; `bool` is "varint ≠ 0"; `float` is 4 little-endian bytes; length-delimited lengths must fit the rest.
- **`positional_data`:** accepted unpacked (wire type 5, one value) and packed (length-delimited). Packed: the length
  must be a multiple of 4, else `Malformed`; length 0 is accepted with no values. (prost reads 4 bytes at a time from
  the whole remaining buffer and then checks that it stopped exactly at the end of the field, so any other length is
  an error: `BufferUnderflow` at the end of input, `DelimitedLengthExceeded` otherwise, `prost/src/encoding.rs:139-164,
  224-231, 391-403`; rev. 2, review R4-07.) Values are counted, not stored.
- **Unknown fields and the depth budget (rev. 2, review R4-03).** prost's rule, stated exactly: every unknown field,
  top level included, is skipped with a depth budget. The budget is 100 at top level (`DecodeContext::default()`,
  `prost/src/message.rs:130`, `encoding.rs:48-55`, `prost/src/lib.rs:30`) and one less for every enclosing group
  (`enter_recursion`, `encoding.rs:66-70, 187`). Skipping **any** field (varint, fixed, length-delimited or a group)
  with budget 0 is an error, because `skip_field` checks `limit_reached()` first, for every wire type
  (`encoding.rs:166-172, 85-91`). An end-group tag is consumed without a budget check. So 100 nested groups whose
  innermost group is empty are accepted, and any field inside the 100th level is rejected. The end-group number must
  match its start group; a stray end-group at top level is an error; an unterminated group is an error.
  `no-recursion-limit` (the prost feature that lifts the budget) is enabled nowhere in the graph (checked in the
  workspace and in both consumers' manifests); T3 re-checks it with `cargo tree -e features`.
- **Empty `opus_data`** is accepted (prost accepts it; the tunnel's stricter check stays in `voice.rs`,
  `src/voice.rs:637-650`).

The parser reads its own varints instead of calling `prost::encoding::decode_varint` (used by `lenient.rs`): that
function is `#[doc(hidden)]` (`prost/src/lib.rs:17-18`) and its error path allocates, which would break the
zero-allocation claim on malformed input. **`lenient::scan_group` must not be copied:** it rejects the 100th group
level whatever it contains (`src/lenient.rs:260-263`), which is stricter than prost by design (for `lenient`,
rejecting only means "not repaired"; prost still decodes). The new parser implements the budget rule above, and the
fixed boundary cases of §5.1 tell the two apart. `lenient.rs` stays as it is.

`Ping` gets the same treatment. prost decodes it without allocating on success (it has no length-delimited field),
but boxes a `DecodeError` on failure, and the ping carve-out tries a ping decode on every packet whose first byte is
`1` (`src/voice.rs:692-696`). The carve-out and the `Ping` branch therefore call a crate-private `decode_ping`
built from the same primitives (six varint fields plus skipping) that returns `mumble_proto::udp::Ping` by value,
with the same differential test against `mumble_proto::udp::Ping::decode`.

### 3.5 `VoiceSession` (L04-2, L04-4)

New private fields:

```rust
/// Plaintext of the packet being encrypted or the packet just decrypted. Reserved to 2 × `MAX_UDP_PACKET_SIZE` at
/// construction (both consumers read datagrams of up to 2048 bytes); hygiene as decided in D-7.
plain: Vec<u8>,          // Zeroizing<Vec<u8>> under D-7 (A')
```

(`opus_encode_scratch`, `opus_decode_scratch` and `tunnel_payload` exist already, `src/voice.rs:395-400`;
`tunnel_payload` becomes the shared `opus_data` carrier of both encoders. Under D-7 (A') all four buffers become
`Zeroizing<Vec<_>>` and grow only by replacement, §3.6.)

```rust
/// The largest number of samples per channel one Opus packet decodes to (120 ms at 48 kHz). A PCM buffer of this
/// many samples times the channel count never grows in `decode_packet_into`.
pub const MAX_FRAME_SAMPLES_PER_CHANNEL: usize = 5_760;

/// One received event whose PCM went into the caller's buffer.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DecodedVoice {
    Audio { sender_session: u32, frame_number: u64, context: u32,
            /// Number of `i16` values appended (interleaved; divide by the channel count for samples per channel).
            pcm_len: usize,
            is_terminator: bool },
    Ping { timestamp: u64 },
    #[cfg(feature = "legacy-udp")]
    UnsupportedLegacyCodec { sender_session: u32, frame_number: u64, codec: udp::legacy::LegacyVoiceCodec },
}

/// [`RawVoiceEvent`] with the Opus payload borrowed instead of owned.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RawVoiceEventRef<'a> {
    Audio { sender_session: u32, frame_number: u64, context: u32, opus_data: &'a [u8], is_terminator: bool },
    Ping { timestamp: u64 },
    #[cfg(feature = "legacy-udp")]
    UnsupportedLegacyCodec { sender_session: u32, frame_number: u64, codec: udp::legacy::LegacyVoiceCodec },
}
impl From<RawVoiceEventRef<'_>> for RawVoiceEvent { /* one allocation: opus_data.to_vec() */ }

impl VoiceSession {
    // send
    pub fn encode_audio_frame_into(&mut self, pcm: &[i16], target: u32, frame_number: u64, is_terminator: bool,
        out: &mut BytesMut) -> Result<(), VoiceSessionError>;
    pub fn encode_ping_into(&mut self, timestamp: u64, out: &mut BytesMut) -> Result<(), VoiceSessionError>;
    // receive, UDP (decrypts)
    pub fn decode_packet_into(&mut self, packet: &[u8], pcm: &mut Vec<i16>) -> Result<DecodedVoice, VoiceSessionError>;
    pub fn decode_packet_raw_ref(&mut self, packet: &[u8]) -> Result<RawVoiceEventRef<'_>, VoiceSessionError>;
    // receive, tunnel (plaintext, crypto state untouched)
    pub fn decode_tunnel_packet_into(&mut self, payload: &[u8], pcm: &mut Vec<i16>)
        -> Result<DecodedVoice, VoiceSessionError>;
    pub fn decode_tunnel_packet_raw_ref<'a>(&self, payload: &'a [u8]) -> Result<RawVoiceEventRef<'a>, VoiceSessionError>;
}
```

Behaviour, per function, equal to the function it mirrors:

- `encode_audio_frame_into` = `encode_audio_frame` with the output appended: same format check
  (`LegacySendingNotSupported`), same Opus cap (`MAX_OPUS_PAYLOAD`), same protobuf bytes, same encryption. Steps: Opus
  into `opus_encode_scratch`; `opus_data` moved through `tunnel_payload` as the tunnel encoder does
  (`src/voice.rs:549-565`); protobuf into `plain` (cleared, capacity kept); `crypt.encrypt_to_slice` into `out`. All
  fallible steps run before the first write to `out` and before the nonce moves. The Opus encoder's state has advanced
  once Opus succeeded, as today.
- `encode_audio_frame` becomes `encode_audio_frame_into` into a `BytesMut` of the exact final size, then `freeze()`:
  **1** allocation instead of 3. `encode_ping` likewise (1 instead of 2).
- `decode_packet_raw_ref` decrypts into `plain` and returns an event borrowing it (so it borrows the session until the
  event is dropped). Crypto counters move exactly as in `decode_packet_raw`, including when the plaintext then does
  not parse (today's behaviour: `good` counts an authenticated packet that is `UnrecognizedPacket`).
- `decode_tunnel_packet_raw_ref` borrows the caller's `payload`; same strictness as `decode_tunnel_packet_raw`
  (length ≤ 1 and protobuf `Audio` without `opus_data` are `UnrecognizedPacket`, `src/voice.rs:637-650`).
- `decode_packet_into` / `decode_tunnel_packet_into` decode Opus into `opus_decode_scratch` (as today,
  `src/voice.rs:711-723`), then `pcm.extend_from_slice(&scratch[..n])`. Decoding into the scratch first keeps `pcm`
  unchanged when Opus fails; decoding directly into `pcm`'s spare capacity would need a zero-fill of 5 760 × channels
  samples per packet (which the scratch exists to avoid, `:389-395`) or `unsafe`.
- **Borrows.** The parse and the Opus step are free functions over disjoint fields (`plain`, `decoders`,
  `opus_decode_scratch`, `format`), so `decode_packet_into` borrows `plain` and mutates the decoder map in one body.
- The four existing decoders become: `decode_packet_raw` = `decode_packet_raw_ref` + `From` (**1** allocation instead
  of 3); `decode_packet` = `decode_packet_into` into a `Vec` created with the exact length (**1** instead of 4);
  tunnel likewise (1 instead of 2 and 3). The ping carve-out, the format dispatch and the legacy parser keep their
  order (`src/voice.rs:688-706`).
- **Legacy Opus payload (rev. 2, review R4-01).** `udp/legacy.rs` gains
  `pub(crate) fn parse_opus_frame_ref<'a>(reader: &mut VarintReader<'a>) -> Result<(&'a [u8], bool), UnexpectedEof>`
  (the body of today's `parse_opus_frame` without the copy, built on the public, borrowing `read_u64` and
  `read_raw_bytes`). The public `parse_opus_frame` becomes `parse_opus_frame_ref` + `Bytes::copy_from_slice`: same
  signature, same output. `parse_legacy_format` uses the `_ref` variant, so the 13-bit size / `0x2000` flag logic
  stays in one place, and `:766` loses its `to_vec`.

Unchanged: `VoiceSession` stays `Send` (compile-time assertion added; the bot moves it into a task). It is not `Sync`
today and stays so: `opus::Encoder`/`Decoder` hold a raw pointer with only `unsafe impl Send` (`opus/src/lib.rs:371,
692`; rev. 2, review R4-05). The new fields (`Vec`, `Zeroizing<Vec<_>>`) are `Send`. `Debug` is not derived on it
(it is not today).

### 3.6 Secret and plaintext hygiene (D-7)

- **No key material enters a new buffer.** Keys and nonces stay in `VoiceCryptState` (`ZeroizeOnDrop`,
  `src/voice_crypto.rs:109-131`) and in `CryptOcb2` (round keys zeroized by `aes`'s `zeroize` feature); the cores
  copy nothing of them out (the nonce copy `prev_nonce` on the stack, `:222`, exists today and is unchanged).
- **Voice content in session buffers (rev. 2, review R4-02).** Voice is not key material, and CLAUDE.md's zeroize
  rule names keys, nonces and other cryptographic secrets, so this is a consistency choice, not a rule. Rev. 1 wiped
  only the new `plain` and claimed it "never reallocates"; both were wrong. The session holds **four** long-lived
  buffers with voice in them, three of them already today: `plain` (new: the plaintext datagram), `opus_encode_scratch`
  (the outgoing Opus payload), `tunnel_payload` (a copy of it) and `opus_decode_scratch` (the last decoded PCM of any
  speaker, the most directly usable content) (`src/voice.rs:395-400, 421-423`). And `plain` can grow: decryption has
  no upper bound on the packet (`src/voice_crypto.rs:213-216`), both consumers read datagrams of up to 2048 bytes
  (`rumble/net/bridge.rs:913`; `bot/src/voice/task.rs:66`), and `plain` is sized before authentication, so any spoofed
  datagram of 1029-2048 bytes makes it grow. `Vec` growth copies and frees the old block unzeroed, which is the caveat
  of zeroize's own doc (`zeroize/src/lib.rs:501-504`).
- D-7 therefore offers two consistent choices (recommendation: A'):
  - **(A')** All four buffers are `Zeroizing<Vec<_>>` (`u8` and `i16` both implement `Zeroize`; zeroize 1.9.2 wipes
    the whole capacity of a `Vec`, `zeroize/src/lib.rs:497-517`), wiped on drop. Every growth is **by replacement**:
    `if buf.capacity() < n { *buf = Zeroizing::new(Vec::with_capacity(n)) }`, so the old block is wiped as it drops;
    `resize`/`reserve`/`extend` never grow these buffers. `plain` starts at 2 × `MAX_UDP_PACKET_SIZE`, so only an
    oversize datagram (above 2044 bytes of plaintext) triggers a replacement. Cost: four wipes per session lifetime
    plus one per (rare) growth; nothing per packet.
  - **(B)** No wiping. The rustdoc of `VoiceSession` says plainly that the session keeps the last outgoing payload,
    the last received plaintext and the last decoded PCM in memory until it is dropped, and that growth may leave
    copies in freed memory, as today's per-packet `Vec`s do.
- Either way, the old claim "fewer plaintext copies in freed heap than today" holds only under (A'); §3.6 makes no
  claim under (B) beyond "no more than today, per packet".
- **Unauthenticated plaintext** is zeroed on decrypt failure (§3.3), under (A') and (B) alike: it is a property of
  the crypto layer's buffers, including the caller's `out` of `decrypt_into`.
- **Caller buffers** (`out` of `decrypt_into`, the PCM of `decode_*_into`) belong to the caller; the rustdoc says
  they hold plaintext.
- No new `Debug` on anything that holds plaintext; `RawVoiceEventRef`'s derived `Debug` prints `opus_data` like
  `RawVoiceEvent`'s does today (encoded audio, not a secret).

### 3.7 Concurrency, cancel-safety, runtime

All new functions are synchronous, spawn nothing, take no lock and need no runtime. Nothing changes for `Connection`.

---

## 4. Public API changes (all additive)

| Item | After |
| --- | --- |
| `voice_crypto::VoiceCryptState` | `+ encrypt_into`, `+ decrypt_into` |
| `voice` | `+ MAX_FRAME_SAMPLES_PER_CHANNEL`, `+ DecodedVoice`, `+ RawVoiceEventRef<'a>`, `+ impl From<RawVoiceEventRef<'_>> for RawVoiceEvent` |
| `voice::VoiceSession` | `+ encode_audio_frame_into`, `+ encode_ping_into`, `+ decode_packet_into`, `+ decode_packet_raw_ref`, `+ decode_tunnel_packet_into`, `+ decode_tunnel_packet_raw_ref` |
| `udp` | nothing public (D-6 A); `udp::decode` stays the prost decoder and the oracle |
| Cargo | nothing |
| Behaviour | none: byte-identical encoder output, identical decoder results and crypto counters (§5.1) |

Breaking-change check:
- No variant is added to `VoiceEvent`, `RawVoiceEvent`, `VoiceSessionError`, `EncryptError` or `DecryptError`
  (consumers match some exhaustively, e.g. `rumble/net/voice.rs:969-983`).
- The new enums are exhaustive and carry the same `#[cfg(feature = "legacy-udp")]` variant as the existing ones (D-10),
  so a consumer's `match` has the same shape and the `From` conversion is total.
- No glob import of `mumble_client::voice` in either consumer, so the new names cannot collide.
- `udp::legacy::parse_opus_frame` keeps its signature and output (§3.5); the new `_ref` variant is crate-private.
- MSRV 1.85: `BytesMut::put_bytes`, `Vec::spare_capacity_mut` (only in a test), `thread_local!` with `const`
  initialiser and `#[global_allocator]` are all older; `clippy::incompatible_msrv` runs in the gate.

---

## 5. Tests

### 5.1 Unit tests (in the modules, debug build)

| Test | Module | Proves |
| --- | --- | --- |
| `encrypt_into_matches_reference` | `voice_crypto` | 300 packets of sizes 1…1020 through `encrypt_into` and through the **base implementation copied into the test module** (`reference_encrypt`) on a twin state: identical bytes, identical `encrypt_iv()` after each |
| `decrypt_into_matches_reference` | `voice_crypto` | the scenarios of the existing tests (in order, lost, late, wrapped, duplicate, replayed late, tampered, too short) through `decrypt_into` and `reference_decrypt` on twin states: same results, same plaintext, same `good/late/lost/resync` and nonce after each step |
| `encrypt_into_appends_and_errors_leave_out_and_nonce_unchanged` | `voice_crypto` | a non-empty `out` keeps its prefix; empty and 1021-byte plaintext → error, `out` and `encrypt_iv()` unchanged |
| `decrypt_failure_zeroes_what_it_wrote` | `voice_crypto` | the slice core on a tampered packet: `Rejected`, every byte of the output slice is 0 (prefilled with `0xAA`); the `BytesMut` wrapper keeps its length |
| `audio_ref_round_trips_generated_messages` | `udp::borrowed` | 2 000 fixed-seed `Audio` values (both header variants, none, empty and 960-byte `opus_data`, positional data, volume, terminator) encoded by prost: `decode_audio_ref` equals `udp::decode` field by field |
| `audio_ref_agrees_with_prost_on_mutated_input` | `udp::borrowed` | 20 000 fixed-seed mutations of valid payloads (bit flips, truncation, inserted varints of 10 and 11 bytes, wrong wire types on every known field, duplicated fields, packed positional data of every length 0…9, unbalanced groups, field 0, wire types 6 and 7): `Ok`/`Err` agree with prost every time; on `Ok` every field is equal, floats compared **by bits** (`volume_adjustment.to_bits()`, since mutations produce NaNs) and `positional_values` compared with `positional_data.len()` (rev. 2, R4-07). A 1 000 000-case run is `#[ignore]`d and run once in T3 (release), result in the work log, as WP-L02's code review did for `lenient.rs` |
| `audio_ref_group_depth_boundary` | `udp::borrowed` | fixed cases, each compared with prost (rev. 2, R4-03): 99 and 100 nested empty groups → `Ok`; 100 nested with a varint, a fixed32, a fixed64, an empty length-delimited field or a 101st group in the innermost → `Err`; a mismatched end-group at levels 1, 50 and 100; a stray end-group at top level; an unterminated group at levels 1 and 100 → `Err`; the same group cases placed after valid known fields |
| `ping_ref_agrees_with_prost` | `udp::borrowed` | the three tests above for `Ping` |
| `parse_opus_frame_ref_agrees_with_parse_opus_frame` | `udp::legacy` | the existing legacy test vectors plus every truncation of them: same payload bytes and flag, same `UnexpectedEof` (rev. 2, R4-01) |
| `encode_audio_frame_into_matches_reference` | `voice` | two sessions with the same key, nonces and encoder settings; one encodes with the **base `encode_audio_frame` body copied into the test module** (prost encode + `reference_encrypt`), the other with `encode_audio_frame_into`: identical datagrams for mono and stereo, 6 kb/s to 510 kb/s, terminator on/off (libopus is deterministic for equal state and input) |
| `encode_wrappers_match_into` | `voice` | `encode_audio_frame` and `encode_ping` return exactly the bytes of their `_into` twins |
| `encode_into_appends_and_errors_leave_out_unchanged` | `voice` | a wrong PCM length → `Opus` error, `out` and `encrypt_iv()` unchanged; on a `Legacy` session → `LegacySendingNotSupported`, `out` unchanged |
| `decode_packet_into_matches_decode_packet` | `voice` | two senders interleaved, mono and stereo decode, ping, late and lost packets: `DecodedVoice` + appended PCM equal the `VoiceEvent` of the reference path (`reference_decode_packet`: base body, prost + `reference_decrypt`) on a twin session, crypto counters equal |
| `decode_into_leaves_pcm_unchanged_on_error_and_for_pings` | `voice` | tampered datagram, garbage Opus payload, ping: `pcm` keeps its content and length |
| `raw_ref_matches_raw` | `voice` | `decode_packet_raw_ref` and `decode_tunnel_packet_raw_ref` converted with `From` equal the reference raw decoders; legacy format included (`legacy-udp`) |
| `tunnel_ref_keeps_the_tunnel_strictness` | `voice` | length 0 and 1, `Audio` without `opus_data` → `UnrecognizedPacket` (as `tunnel_decode_rejects_short_and_empty_audio`) |
| `positional_audio_is_decoded_like_prost` | `voice` | an `Audio` with 3 positional floats decodes to the same event as today |
| `voice_session_is_send` | `voice` | compile-time assertion of `Send` (rev. 2, R4-05: it is not `Sync`, today or after) |
| `plain_grows_by_replacement` (D-7 A' only) | `voice` | a 2 100-byte datagram, then normal packets: `plain.capacity()` jumps once to the new size and never changes again; no `reserve`/`resize` call site exists for the four buffers (checked by a `grep` in the test's doc comment and in review) |

Every existing test of `voice.rs` (39) and `voice_crypto.rs` (10) runs unchanged; they now exercise the reimplemented
allocating functions. The reference bodies are copied verbatim from `7416705` (= `9408eff` for these files) and marked
as such, so the oracle does not drift with the implementation.

### 5.2 Allocation counting (`tests/alloc_free_voice.rs`, L04-5)

An integration test is its own binary, so its `#[global_allocator]` affects nothing else; it sees only the public API,
which is exactly what consumers call.

```rust
struct Counting;                                   // delegates to std::alloc::System
thread_local! { static ARMED: Cell<bool> = const { Cell::new(false) };
                static COUNT: Cell<u64>  = const { Cell::new(0) }; }
unsafe impl GlobalAlloc for Counting { /* alloc, alloc_zeroed, realloc: if ARMED { COUNT += 1 } (try_with,
                                          so TLS teardown is harmless); dealloc not counted */ }
#[global_allocator] static GLOBAL: Counting = Counting;
fn allocations(f: impl FnOnce()) -> u64;           // arm, run, disarm, return the count
```

- Thread-local counters isolate the parallel tests of libtest; the measured closures never print (printing
  allocates).
- `const` `thread_local!` of `Cell<bool>`/`Cell<u64>` needs no allocation and no destructor, so the allocator can read
  it without recursion.
- **Malformed inputs are a fixed corpus (rev. 2, R4-10).** The integration test cannot reach the crate-private
  mutation generator of §5.1, and a `#[global_allocator]` cannot be scoped to one unit test. So
  `tests/alloc_free_voice.rs` holds one byte literal per mutation class of §5.1 (including the group-depth cases of
  R4-03 and each error kind of R4-04), each with its expected baseline count: e.g. bad key after the type byte → R1 + 1;
  `opus_data` with wire type 0 → R1 + 2; `opus_data` followed by a bad key → R1 + R2 + R3 + 1; ping-type byte with a
  bad key → R1 + 2 (decoded twice); empty plaintext and unknown type byte → R1 only. The authenticated-but-malformed
  UDP variants are built by encrypting the literals with the public `VoiceCryptState::encrypt` on a peer state that
  shares the session's key and nonces.

| Test | Measures (after 50 warm-up packets; 1 000 measured packets) | Expected |
| --- | --- | --- |
| `baseline_counts_of_the_allocating_api` (T1, base commit) | one call each of `encode_audio_frame`, `encode_ping`, `decode_packet` (audio, ping, positional audio, tampered, each literal of the malformed corpus), `decode_packet_raw`, `decode_tunnel_packet[_raw]`, legacy decode (decoded and raw), `VoiceCryptState::encrypt`/`decrypt` | T1: **measured** values recorded in `porting/WP-L04.md` and asserted equal to the predictions of §2.5 and of the corpus, or §2 corrected before T2. From T5: the column "after" of §2.5 |
| `udp_send_allocates_nothing` | `encode_audio_frame_into`, mono 20 ms 40 kb/s and stereo 510 kb/s loud noise (largest packet), terminators included; `out.clear()` per packet | 0 |
| `udp_ping_send_allocates_nothing` | `encode_ping_into` | 0 |
| `udp_receive_allocates_nothing` | `decode_packet_into`, three senders interleaved, mono and stereo decode, with reordering (late, lost), pings, positional audio; `pcm.clear()` per packet, capacity `MAX_FRAME_SAMPLES_PER_CHANNEL × 2` | 0 |
| `raw_receive_allocates_nothing` | `decode_packet_raw_ref` on the same stream | 0 |
| `tunnel_paths_allocate_nothing` | `encode_tunnel_audio_frame_into` (existing), `decode_tunnel_packet_into`, `decode_tunnel_packet_raw_ref` | 0 |
| `rejected_and_malformed_packets_allocate_nothing` | too short, nonce-rejected, duplicate, tag failure, and every literal of the malformed corpus, both authenticated over UDP and as tunnel payloads | 0 |
| `legacy_receive_allocates_nothing` (`legacy-udp`) | legacy Opus and unsupported-codec packets via `decode_packet_into` / `decode_packet_raw_ref` | 0 |
| `crypto_into_allocates_nothing` | `encrypt_into` / `decrypt_into` with a reused `BytesMut` | 0 |
| `a_new_sender_costs_at_most_one` | senders 4 to 8 appear one by one mid-stream | ≤ 1 on the first packet of each new sender (the `HashMap` growth, which hashbrown does only at some sizes), 0 on every later packet. Decoder creation itself is a C allocation outside the count (R-2; rev. 2, R4-06) |

The steady-state tests cannot fail on the base commit (the API is new); the fail-before evidence is the baseline test
of T1, which shows the 2-4 allocations per packet on the base commit and is then tightened to 1 (§6).

### 5.3 Benchmark (L04-6, informational, D-9)

`examples/l04_bench.rs`, std only, `cargo run --release -p mumble-client --example l04_bench`: for 100 000 packets,
ns per packet (median of 5 runs) of encode, decode and raw decode, plus Opus encode/decode alone for scale. Not a gate
and not a test. It answers the bot review's "cost negligible next to Opus" with a figure instead of an estimate.

"Old" must mean the base code, not the reimplemented wrapper (rev. 2, R4-08): after T4/T5 the old functions run on the
new paths, and the verbatim base bodies exist only as `#[cfg(test)]` copies an example cannot call. So the example is
added in **T1** with the old API only and run once on the base code; T7 extends it and runs it again. The work log gets
three columns per path:

| Column | Measured in | Calls |
| --- | --- | --- |
| base | T1, base commit | `encode_audio_frame`, `decode_packet`, `decode_packet_raw` as they are at `7416705` |
| wrapper | T7 | the same functions, reimplemented (1 allocation) |
| `_into` / `_ref` | T7 | `encode_audio_frame_into`, `decode_packet_into`, `decode_packet_raw_ref` with reused buffers (0) |

### 5.4 Gate (every task)

`cargo fmt --check`; `cargo clippy -p mumble-client --all-targets -- -D warnings` (with `clippy::incompatible_msrv`);
the `mumble-client` suite with default features, `--no-default-features --features legacy-udp` and
`--no-default-features`; `cargo test -p mumble-crypto` (must be untouched and green); `CARGO_BUILD_JOBS=2`. Free disk
checked with `df -h` before the first build (CLAUDE.md: clean only below about 15 GB). `CARGO_TARGET_DIR` may point
at the shared `/home/user/target-shared`, which already holds this workspace's dependency graph (rev. 2, R4-14).

---

## 6. Tasks

One worktree from `main` at `7416705` (e.g. `/home/user/wt-librumble-l04`, branch `wp-l04-allocation-free-voice`),
one compile slot; tasks run in order. Conventional Commits, staging by explicit path. WP-L03 is merged, so no
concurrent librumble work package builds; the only heavy build is rumble's (T8 c).

| # | Task | Files | Tests | Depends |
| --- | --- | --- | --- | --- |
| T0 | Owner decisions (§9) recorded in ADR-0051; this plan revised | `porting/decisions/ADR-0051-*.md`, this plan | — | owner |
| T1 | **Measure first.** Counting allocator, the malformed corpus and `baseline_counts_of_the_allocating_api` on the base code only; benchmark example with the old API only, run once in release ("base" column, R4-08); record both in `porting/WP-L04.md` (draft); if a count differs from §2, correct §2 and re-check the design before T2 | `tests/alloc_free_voice.rs`, `examples/l04_bench.rs`, `porting/WP-L04.md` | baseline | T0 |
| T2 | `encrypt_into`, `decrypt_into`, slice cores; `encrypt`/`decrypt` on the cores; reference copies in the test module | `src/voice_crypto.rs`, `tests/alloc_free_voice.rs` | `voice_crypto` rows of §5.1, `crypto_into_allocates_nothing` | T1 |
| T3 | Borrowing parser `udp::borrowed` (`decode_audio_ref`, `decode_ping`), crate-private, with the depth-budget rule of §3.4; `encode_typed_into` generic over `BufMut`; `parse_opus_frame_ref` in `udp/legacy.rs` with `parse_opus_frame` on top; `cargo tree -e features` shows no `no-recursion-limit`; the 1 000 000-case differential run in release, result logged | `src/udp.rs`, `src/udp/borrowed.rs`, `src/udp/legacy.rs` | `udp::borrowed` and `udp::legacy` rows | T1 |
| T4 | Send: `encode_audio_frame_into`, `encode_ping_into`, `plain` scratch; `encode_audio_frame`/`encode_ping` on top; reference copy | `src/voice.rs`, `tests/alloc_free_voice.rs` | encode rows of §5.1, `udp_send_*`, `udp_ping_send_*` | T2, T3 |
| T5 | Receive: `DecodedVoice`, `RawVoiceEventRef`, `From`, `MAX_FRAME_SAMPLES_PER_CHANNEL`, the four new decoders; the four old decoders on top; reference copies; baseline test tightened to 1 | `src/voice.rs`, `tests/alloc_free_voice.rs` | decode rows of §5.1, all remaining rows of §5.2 | T4 |
| T6 | Docs: "Hot path" section in the `voice` module docs (which call allocates what, buffer sizing, a `no_run` steady-state loop for UDP send and receive), `voice_crypto` docs, rustdoc of every new item | `src/voice.rs`, `src/voice_crypto.rs` | `cargo doc -p mumble-client --no-deps` with `RUSTDOCFLAGS=-D warnings` | T5 |
| T7 | Benchmark example extended with the wrapper and `_into`/`_ref` columns (D-9, §5.3); numbers in the work log | `examples/l04_bench.rs`, `porting/WP-L04.md` | runs | T5 |
| T8 | **Consumer checks**, in scratch copies with an uncommitted `[patch."https://github.com/Mello-Bot/librumble"]` to the local crates, nothing committed in either consumer: (a) bot `56d1992` unchanged: `cargo update` of the lock first (separates DEP-01 effects, as WP-L03 T7 a), `cargo check --all-targets`, `cargo test -p mumble-bot`; (b) **prototype alignment of the bot** as in §7.2, `cargo test -p mumble-bot` green, diff size recorded. No allocation count inside the bot's tests (rev. 2, R4-11): they run through an in-memory `DatagramPath`, tokio tasks and channels, which allocate in the harness and on other threads; the library's counting test is the proof. Recorded: the bot builds with `default-features = false, features = ["rustls"]` (`bot/Cargo.toml:14`), so (a) and (b) exercise the shape of `DecodedVoice`/`RawVoiceEventRef` without the `legacy-udp` variant; (c) rumble `5509386` unchanged: `cargo check -p rumble --all-targets`, only with ≥ 15 GB free, `CARGO_BUILD_JOBS=2`, with a shared rumble `CARGO_TARGET_DIR` if one exists (else a scratch `target/`, removed afterwards). A failure in (b) that needs an API change goes back into T2-T5 | `porting/WP-L04.md` | the bot's suite | T6 |
| T9 | (D-11 A) real-Murmur UDP check: A sends 500 frames with `encode_audio_frame_into` over UDP, B receives with `decode_packet_into` and `decode_packet_raw_ref`: every frame number arrives, PCM length per frame as sent, `good` counts them, `late`/`lost` 0 on loopback; the same through the tunnel; image of WP-L02 T6 by digest, bound to `127.0.0.1`, removed afterwards | `examples/l04_check.rs`, `crates/mumble-client/Cargo.toml` (`[[example]]`, `required-features = ["rustls"]`), `porting/WP-L04.md` | the steps | T8, Docker |
| T10 | Work log `porting/WP-L04.md` (what changed, measured tables before/after, benchmark, consumer steps of §7); README "Status" bullet next to WP-L03's | `porting/WP-L04.md`, `README.md` | — | T8 (T9) |

Commit types: T1 `test(voice)`, T2 `feat(voice-crypto)`, T3 `feat(udp)` (crate-private, but it changes behaviour of
nothing and adds the parser; `refactor(udp)` if the owner prefers, no public API), T4/T5 `feat(voice)`, T6 `docs(voice)`,
T7 and T9 `chore(examples)` (WP-L02 code review n-8: an example is not public API), T10 `docs(porting)`.

---

## 7. Alignment of the consumers (after this WP, only when the owner says so)

Both consumers gain without a code change at the pin move: their calls of the old API drop to one allocation per
packet (§3.5). The alignments below reach zero; each is its own work package in the consumer's repository.

### 7.1 rumble (a rumble WP)

- `VoicePath::encode_frame` (`rumble/net/voice.rs:936-940`): `encode_audio_frame_into` into a reused `BytesMut` (like
  `tunnel_scratch`, `:571-573`), returning `&[u8]`; `drive_connection` sends the slice (`rumble/net/bridge.rs:1085`).
- `send_udp_ping` (`:955-959`): `encode_ping_into` into the same scratch.
- `handle_incoming` (`:964-985`): `decode_packet_into` / `decode_tunnel_packet_into` into a `Vec<i16>` taken from a
  pool, with capacity `MAX_FRAME_SAMPLES_PER_CHANNEL × channels`; the jitter buffer takes the `Vec` as today and
  returns consumed frames to the pool. `IncomingOutcome::Audio { samples }` comes from `DecodedVoice::Audio { pcm_len }`.
- **rumble's own remaining allocations are rumble's to measure**: the jitter buffer's `BTreeMap<u64, Vec<i16>>`
  (`rumble/audio/jitter.rs:82`) may allocate nodes as frames come and go. The rumble WP should run its pump and
  `handle_incoming` under the same counting allocator (copy of §5.2's harness) before it claims zero.
- The tunnel receive keeps the one copy of `src/tcp.rs:356-359` (R-1).
- Tests: the existing `encode_frame`/`handle_incoming` tests keep their assertions; one steady-state allocation test
  is added on rumble's side.

### 7.2 librumble-bot (a bot WP)

Public API of `mumble-bot`: **unchanged** (`VoicePacket.opus: Bytes` stays owned). `near` changes nothing.

- `send` (`bot/src/voice/task.rs:673-701`), UDP branch: `encode_audio_frame_into` into a reused `BytesMut`, then
  `udp.path.try_send(&buffer)` (it takes `&[u8]`, `bot/src/voice/datagram.rs:52`), then `clear()`. 0 per frame.
- `ping_tick` (`:416-434`): `encode_ping_into` into the same buffer. 0.
- `datagram` (`:450-514`): `decode_packet_raw_ref`; a ping goes to the policy as today; audio goes to a new
  `RawSink::deliver_ref` that checks the sender **before** copying, then `Bytes::copy_from_slice(opus_data)`. 0 per
  packet when raw receive is off (D14 default) or the sender is unknown, 1 per delivered packet (the owned `Bytes` the
  consumer receives; today 3 + a `Vec`→`Bytes` move).
- `tunnel` (`:516-526`): `decode_tunnel_packet_raw_ref(packet)` and `deliver_ref`.
- The `would_count` peek (`bot/src/voice/receive.rs:125-127`) stays: it runs before the tunnel packet is queued.
- The UDP send buffer is `clear()`ed after each `try_send`; the tunnel lane keeps its split-off pattern, which
  allocates while the writer holds earlier packets (its own comment, `:689-698`; §3.2).
- ADR-0014 D13's residual and WP-B01 m-10 can be closed in that WP.
- T8 (b) prototypes exactly this list before the API is fixed.

---

## 8. Risks

| Risk | Mitigation |
| --- | --- |
| The borrowing parser accepts or rejects differently from prost, which changes behaviour of the **existing** decoders too (D-5 A) | Differential tests: 2 000 generated + 20 000 mutated inputs on every run, 1 000 000 once in release; prost stays in the tree as `udp::decode` and as the oracle; D-5 (B) keeps the old decoders on prost if the owner prefers the lower risk over one code path |
| A future prost changes its decode rules and the parser no longer mirrors it | The differential test fails on the prost update (it compares against the locked prost); prost is pinned by `Cargo.lock` |
| The oracle drifts with the implementation | The reference bodies are verbatim copies of `7416705` (= `9408eff` for these files), never edited. In T2, T4 and T5 the first commit adds the reference copy and a test that it equals the still-unchanged public function; only the next commit changes the implementation, so the oracle is shown equal to the base code before it is used |
| Long-lived buffers keep voice in memory | D-7: (A') wipes all four session buffers on drop and grows them by replacement; (B) documents it. Unauthenticated plaintext is zeroed either way (§3.6) |
| A caller's buffer is too small and allocates | Documented sizing constants; the counting test shows the sized case at 0; the allocation is only a growth, once |
| `decode_packet_raw_ref` holds a borrow of the session | Documented; both consumers process the event before the next call (§7) |
| An attacker grows the session scratch with a large datagram | `plain` starts at 2 048 bytes, the consumers' receive size, so only a datagram larger than what they read could grow it; growth is bounded by the UDP maximum (65 507 bytes), happens at most once per new maximum, and under D-7 (A') by replacement; today the same datagram allocates that much per packet |
| The parser's depth boundary differs from prost's | The exact budget rule (§3.4), fixed boundary tests (§5.1), no `no-recursion-limit` in the graph |
| Overlap with WP-L03 | WP-L03 is merged; WP-L04 touches none of its source files; the README gets one more bullet |
| The count misses C allocations | Stated scope: Rust heap; libopus built with stack arrays (§2.3) |
| MSRV 1.85 | §4, §5.4 |

**Residuals after this WP:**
- **R-1** The TCP read path copies every frame of up to 64 KiB (`src/tcp.rs:356-359`), so each tunnelled packet costs
  one allocation before `decode_tunnel_packet_*` sees it. Candidate for a later WP once WP-L03 has landed (a borrowing
  `next_event` variant or a reused frame buffer in `FrameReader`), see D-1 (B).
- **R-2** The first packet of a new sender may allocate once in Rust (map growth) and always in C (the decoder): by
  design.
- **R-3** The bot's delivered raw packet allocates its owned `Bytes` (public API of the bot, §7.2).

---

## 9. Decisions for the owner

### D-1 — Scope
- (A) **Recommended:** the voice transforms only: UDP send (audio, ping), UDP receive (decoded and raw), tunnel
  receive parsing, and the crypto layer's `encrypt_into`/`decrypt_into`. The TCP frame copy stays (R-1).
- (B) (A) plus an allocation-free tunnel receive in the TCP reader (`FrameReader` + a borrowing event API on
  `Connection`/`ConnectionReader`). Touches the files WP-L03 has just reworked; a separate WP.
- (C) Send only (the residual named in ADR-0014 D13); receive keeps allocating.

### D-2 — Buffer types and semantics
- (A) **Recommended:** append to `&mut BytesMut` for bytes and to `&mut Vec<i16>` for PCM, the caller's buffer
  unchanged on error, as WP-L02's `encode_tunnel_audio_frame_into` (ADR-0015). Zero allocations for a caller that
  `clear()`s its buffer; one that splits packets off and still holds them pays a growth (documented, §3.2). rumble
  already reuses a cleared `BytesMut`.
- (B) Caller slices (`&mut [u8]`, `&mut [i16]`) and a returned length, an error when the slice is too small. No
  growth ever, but a new error variant (breaking for exhaustive matches of `VoiceSessionError`) or a panic.
- (C) Both (A) and (B) public. Twice the surface for no consumer need.

### D-3 — Allocation-free parsing of received `Audio`
- (A) **Recommended:** the crate's own borrowing parser of the eight `Audio` fields (and `Ping`), proven equal to
  prost by differential tests, with its own varint reader so that errors do not allocate either.
- (B) prost `merge` into a session-owned `Audio`: R3 disappears, R2 (`copy_to_bytes`) and the boxed error stay,
  one allocation per packet remains.
- (C) prost-build `bytes = ["."]` for `MumbleUDP.proto`: changes the public field types of `mumble_proto::udp::Audio`
  (`Vec<u8>` → `Bytes`), breaking for every consumer that builds or matches one (the bot's tests build `Audio`), and
  `Bytes` from a slice still copies. Not recommended.

### D-4 — Shape of the receive results
- (A) **Recommended:** `decode_*_into` (PCM appended to the caller's `Vec`, metadata as `DecodedVoice`) plus
  `decode_*_raw_ref` returning `RawVoiceEventRef<'_>` (borrowing the session's plaintext for UDP, the caller's payload
  for the tunnel).
- (B) Callback style (`decode_packet_with(packet, |event| …)`): no borrow kept, but awkward in both consumers'
  `select!` loops and with `?`.
- (C) The session owns the PCM buffer and returns `&[i16]` borrowing it: no PCM argument, but the caller must copy
  the PCM out before the next call, which is the allocation this WP removes for rumble's jitter buffer.

### D-5 — Existing allocating functions
- (A) **Recommended:** reimplemented on top of the new paths: one parser and one encoder path, and both consumers
  drop to one allocation per packet at the pin move without a code change. Equality with the base implementation is
  proven by the verbatim reference copies (§5.1).
- (B) Left untouched (prost-based), the new parser only behind the new functions. Lower risk for unchanged consumers,
  but two decoders that could disagree on a malformed packet, and the benefit arrives only with each consumer's
  alignment.

### D-6 — Visibility of the borrowing parser
- (A) **Recommended:** crate-private for now. A public `udp::decode_ref` / `AudioRef` / `Malformed` can be added later
  without a break.
- (B) Public now. More API to keep stable (field set of `AudioRef`, the `positional_data` representation, the error
  type). The bot could use it in place of its own `peek_sender_session` (`bot/src/voice/receive.rs:191-217`), but that
  would be a **behaviour change for the bot**, not a drop-in: the bot's peek takes the first `sender_session`, returns
  `None` above `u32::MAX`, does not validate the rest of the packet and treats groups as "no sender", while `AudioRef`
  is last-wins, truncating and fully validating; it would change which tunnel packets `would_count` counts towards the
  queue (`:125-127`).

### D-7 — Voice content in the session's buffers (**re-framed in rev. 2**, review R4-02)
Common to both options: unauthenticated plaintext is zeroed on decrypt failure; caller buffers are the caller's
responsibility (documented). Voice is not key material; CLAUDE.md's zeroize rule does not require either option.
- (A') **Recommended:** all four session voice buffers (`plain`, `opus_encode_scratch`, `tunnel_payload`,
  `opus_decode_scratch`) are `Zeroizing<Vec<_>>`, wiped on drop, and grow only **by replacement** (a new buffer of
  the needed capacity; the old one is wiped as it drops), never by `reserve`/`resize`; `plain` starts at 2 × 1024
  bytes. Cost: four wipes per session lifetime and one per rare growth, nothing per packet; one test
  (`plain_grows_by_replacement`). With it the session leaves fewer voice copies in freed memory than today.
- (B) No wiping. The rustdoc of `VoiceSession` states that the session keeps the last outgoing payload, the last
  received plaintext and the last decoded PCM until it is dropped, and that a growth may leave a copy in freed memory.
  No cost, no claim.
- (Rev. 1's (A), wiping `plain` only and assuming it never reallocates, is withdrawn: it wiped one of four buffers and
  its premise was false for 2048-byte receive buffers. Rev. 1's (C), a wipe per packet, is dropped: the next packet
  overwrites the buffer anyway.)

### D-8 — How "zero allocations" is proven
- (A) **Recommended:** the integration test with a thread-local counting `#[global_allocator]` (§5.2), std only, run
  in every `cargo test`; baseline measured on the base commit in T1; the reimplemented allocating functions pinned
  at exactly one.
- (B) A dev-dependency (`stats_alloc`, `dhat`, `assert_no_alloc`): new crates, an owner decision under CLAUDE.md, no
  gain over 40 lines of std code.
- (C) Benchmark only: shows speed, proves nothing about allocations.

### D-9 — Benchmark
- (A) **Recommended:** `examples/l04_bench.rs`, std only (`Instant`, medians), not a gate. Run twice in release: in
  T1 on the base code ("base" column), in T7 for the reimplemented wrappers and the `_into`/`_ref` functions (§5.3),
  so "old vs new" compares today's code with the new code, not the wrapper with itself.
- (B) `criterion` as a dev-dependency (new crate; heavier build).
- (C) No benchmark: the counting test is the acceptance criterion; the speed gain stays an estimate.

### D-10 — Exhaustiveness of the new enums
- (A) **Recommended:** `DecodedVoice` and `RawVoiceEventRef` exhaustive, with the same variants (and the same
  `legacy-udp` variant) as `VoiceEvent`/`RawVoiceEvent`: the `From` conversion is total and consumer matches look the
  same; a future variant is added to all four together as one deliberate breaking change.
- (B) `#[non_exhaustive]` on the new enums only: inconsistent with the owned twins, and a `_` arm on a received voice
  event has no safe meaning.

### D-11 — Real-server check
- (A) **Recommended:** T9: a UDP and a tunnel stream between two librumble clients through Murmur; it needs an
  `[[example]]` entry in `Cargo.toml` (WP-L03 is merged, so no conflict remains).
- (B) None: the encoder output is byte-identical to the base implementation (live-checked in WP-L02 T6) and the
  parser is proven against prost; a live run adds interop evidence only for relayed packets.
- (C) Extend `examples/l02_check.rs` instead (no manifest change, but mixes two WPs' evidence in one example).

### D-12 — Order and alignment (**updated in rev. 2**: WP-L03 is merged)
- (A) **Recommended:** WP-L04 starts now from `main` (`7416705`) and lands alone; the consumers align in their own
  WPs when the owner says so (they may combine it with their WP-L03 alignment, since both need the same pin move), the
  bot's alignment prototyped in T8 (b).
- (B) WP-L04 lands together with both consumers' alignments (one pin move each, but a three-repository change).

---

## 10. Changes in rev. 2 (response to the review)

| Point | Severity | Response | Where |
| --- | --- | --- | --- |
| R4-01 legacy parser allocates | major | **Accepted.** `parse_opus_frame` copies (`legacy.rs:501-507`): legacy counts corrected to 4 decoded / 3 raw; `udp/legacy.rs` added to the files with a crate-private `parse_opus_frame_ref` and the public function on top (same signature and output); agreement test | header, §2.2, §2.5, §3.1, §3.5, §4, §5.1, T3 |
| R4-02 D-7 wipes one of four buffers, `plain` can grow | major | **Accepted.** D-7 re-framed: (A') all four buffers `Zeroizing`, growth by replacement, `plain` at 2 × 1024 (recommended), or (B) no wiping with explicit docs; the false "never reallocates" sentence removed; replacement test | §3.5, §3.6, §5.1, §8, D-7 |
| R4-03 group-depth boundary | major | **Accepted.** The exact budget rule in §3.4; `lenient::scan_group` named as stricter and not to be copied; fixed boundary tests (99/100 empty groups, a field at level 100, mismatched/stray/unterminated end-groups, also for `Ping`); `no-recursion-limit` checked absent | §3.4, §5.1, §8, T3 |
| R4-04 one or two allocations per prost error | minor | **Accepted.** Count rule stated (1 key-level, 2 field-level, plus earlier fields, twice for the ping-type byte); baseline uses a named corpus with a count per literal | §2.2, §2.5, §5.2 |
| R4-05 `VoiceSession` is not `Sync` | minor | **Accepted.** "stays `Send`", test `voice_session_is_send` | §3.5, §5.1 |
| R4-06 new-sender test asserts hashbrown's growth | minor | **Accepted.** `a_new_sender_costs_at_most_one` (≤ 1, then 0), decoder creation documented as C-only | §2.2, §5.2, R-2 |
| R4-07 floats and packed rule in the differential test | minor | **Accepted.** Floats compared by bits, `positional_values` against `positional_data.len()`, packed length must be a multiple of 4 | §3.4, §5.1 |
| R4-08 benchmark "old" is the wrapper | minor | **Accepted.** Example added in T1 and run on the base code; three columns (base, wrapper, `_into`/`_ref`) | §5.3, T1, T7, D-9 |
| R4-09 exact capacity before the length is known | minor | **Accepted.** Rule: the wrapper passes an empty buffer, the core does exactly one `reserve` of the final size before writing | §3.2, §3.3 |
| R4-10 integration test cannot reach the generator | minor | **Accepted.** Fixed corpus of byte literals in the integration test, authenticated variants built with the public `encrypt` | §5.2 |
| R4-11 counting inside the bot's tests | minor | **Accepted.** Measurement dropped from T8 (b): diff size + green suite; the no-`legacy-udp` build of the bot recorded | T8 |
| R4-12 D-6 (B) and the split-off pattern | minor | **Accepted.** D-6 (B) states the behaviour change for the bot; §3.2, D-2 and §7.2 limit the zero claim to the `clear()` pattern | §3.2, §7.2, D-2, D-6 |
| R4-13 rumble branch name | nit | **Accepted.** Cited by commit (`5509386`, on `origin/main`) | header, citations |
| R4-14 shared target directory | nit | **Accepted** as an option in the gate and in T8 (c) | §5.4, T8 |
| (coordinator) WP-L03 merged | — | Base moved to `main` `7416705` (voice files identical); WP-L03 no longer runs in parallel; README is the only overlap; T9 no longer waits; D-1 (B), D-11, D-12 reworded | header, §1, §3.1, §6, D-1, D-11, D-12 |
