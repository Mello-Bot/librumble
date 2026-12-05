# ADR-0051: librumble — allocation-free voice hot path (WP-L04)

**Status:** Accepted
**Date:** 2026-12-05
**Deciders:** Project owner
**Plan:** `porting/plans/WP-L04-allocation-free-voice.md` (rev. 2), review `WP-L04-allocation-free-voice.review.md`

## Context

Both consumers of librumble send and receive voice at 50 packets per second per speaker. `rumble` removed its own
per-packet allocations in STEP 9.4 and found that the rest happen inside `mumble-client`: the UDP encode allocates
three times per packet (Opus payload copy, plaintext datagram, encrypted datagram), a decoded UDP audio packet four
times (plaintext, prost's temporary `Bytes`, the `opus_data` `Vec`, the PCM), the tunnel decode two or three times,
and a malformed packet allocates a boxed `prost::DecodeError`. `librumble-bot` accepted the same allocations as a
documented residual (WP-B01 review m-10, ADR-0014 D13). rumble's CLAUDE.md asks that a real-time hot path reuse
scratch buffers held by long-lived objects, including whatever feeds the audio callback. The owner decided that the
fix belongs in librumble, at the lowest common layer, and that the consumers align afterwards.

The adversarial review of rev. 1 found no blocker; rev. 2 answers its three major findings: the legacy Opus parser
allocates too (a crate-private borrowing variant is added under the unchanged public function), the plaintext
hygiene of rev. 1 wiped one of four buffers on a false "never reallocates" premise (re-framed as D-7 A'), and the
group-depth rule of the new parser is stated exactly as prost's, not as `lenient`'s stricter one.

## Decision

All decisions of plan section 9 are accepted as recommended; D-7 takes the re-framed option (A').

- **D-1 (A) Scope:** the voice transforms only: UDP send (audio, ping), UDP receive (decoded and raw), tunnel
  receive parsing, and `VoiceCryptState::encrypt_into`/`decrypt_into`. Rejected: (B) also a borrowing TCP frame
  reader (touches the files WP-L03 just reworked; a later WP, residual R-1); (C) send only.
- **D-2 (A) Buffers:** append to a caller's `&mut BytesMut` (bytes) and `&mut Vec<i16>` (PCM), the buffer unchanged
  on error, as WP-L02's `encode_tunnel_audio_frame_into`. Zero allocations for a caller that `clear()`s its buffer; a
  caller that splits packets off and still holds them pays a growth (documented). Rejected: (B) caller slices with a
  "too small" error (a new error variant breaks exhaustive matches, or a panic); (C) both (twice the surface).
- **D-3 (A) Parsing:** the crate's own borrowing parser of the eight `MumbleUDP.Audio` fields and of `Ping`, with
  its own varint reader so that errors do not allocate either, proven equal to prost by differential tests.
  Rejected: (B) prost `merge` into a reused message (prost's temporary `Bytes` and the boxed error stay); (C)
  prost-build `bytes` fields (breaking change of `mumble_proto::udp::Audio`, and a `Bytes` from a slice still copies).
- **D-4 (A) Result shape:** `decode_*_into` (PCM appended, metadata returned as `DecodedVoice`) and
  `decode_*_raw_ref` returning `RawVoiceEventRef<'_>` that borrows the session's plaintext (UDP) or the caller's
  payload (tunnel). Rejected: (B) callbacks (awkward in `select!` loops); (C) a session-owned PCM buffer returned as
  `&[i16]` (rumble's jitter buffer would copy it out again).
- **D-5 (A) Existing functions:** `encode_audio_frame`, `encode_ping`, `decode_packet`, `decode_packet_raw`,
  `decode_tunnel_packet`, `decode_tunnel_packet_raw` and `VoiceCryptState::encrypt`/`decrypt` are reimplemented on the
  new paths (one allocation each, for the owned result), proven equal to the base implementation by verbatim
  reference copies. Rejected: (B) leaving them on prost (two parsers that could disagree on a malformed packet; the
  gain only after each consumer aligns).
- **D-6 (A) Visibility:** the borrowing parser (`udp::borrowed`) is crate-private; a public `decode_ref` can be added
  later without a break. Rejected: (B) public now (more API to keep stable; replacing the bot's
  `peek_sender_session` with it would be a behaviour change for the bot, not a drop-in).
- **D-7 (A') Voice content in session buffers:** all four session voice buffers (`plain`, `opus_encode_scratch`,
  `tunnel_payload`, `opus_decode_scratch`) are `Zeroizing<Vec<_>>`, wiped on drop, and grow only by replacement (a
  new buffer of the needed capacity; the old one is wiped as it drops), never by `reserve`/`resize`/`extend`. `plain`
  starts at 2 × `MAX_UDP_PACKET_SIZE` (both consumers read datagrams of up to 2048 bytes). Unauthenticated plaintext
  is zeroed on every decrypt failure, in the session's buffer and in the caller's `out` of `decrypt_into`. Rejected:
  rev. 1's (A) (one buffer of four, false premise); (B) no wiping with documentation only; rev. 1's (C) a wipe per
  packet (the next packet overwrites the buffer anyway).
- **D-8 (A) Proof:** an integration test with its own thread-local counting `#[global_allocator]` (std only), run in
  every `cargo test`; the baseline measured on the base code first; the reimplemented allocating functions pinned at
  exactly one. Rejected: (B) a dev-dependency (`stats_alloc`, `dhat`, `assert_no_alloc`: new crates for 40 lines of
  std); (C) a benchmark only (proves nothing about allocations).
- **D-9 (A) Benchmark:** `examples/l04_bench.rs`, std only, informational, not a gate; run on the base code in T1 and
  again in T7, so the work log compares base, wrapper and `_into`/`_ref`. Rejected: (B) `criterion` (new crate);
  (C) no benchmark.
- **D-10 (A) Exhaustiveness:** `DecodedVoice` and `RawVoiceEventRef` are exhaustive and carry the same
  `legacy-udp`-gated variant as `VoiceEvent`/`RawVoiceEvent`; `From<RawVoiceEventRef<'_>> for RawVoiceEvent` is
  total. Rejected: (B) `#[non_exhaustive]` on the new enums only.
- **D-11 (A) Real-server check:** a UDP and tunnel stream between two librumble clients through Murmur
  (`examples/l04_check.rs`, an `[[example]]` entry with `required-features = ["rustls"]`). Rejected: (B) none; (C)
  extending `l02_check`.
- **D-12 (A) Order:** WP-L04 starts from `main` after WP-L03 and lands alone; the consumers align in their own work
  packages when the owner says so (they may combine it with their WP-L03 alignment); the bot's alignment is
  prototyped in an uncommitted scratch copy. Rejected: (B) one three-repository change.

## Consequences

- librumble gains additive API only: `VoiceCryptState::{encrypt_into, decrypt_into}`,
  `VoiceSession::{encode_audio_frame_into, encode_ping_into, decode_packet_into, decode_packet_raw_ref,
  decode_tunnel_packet_into, decode_tunnel_packet_raw_ref}`, `voice::{DecodedVoice, RawVoiceEventRef,
  MAX_FRAME_SAMPLES_PER_CHANNEL}`. No error variant, feature or crate is added.
- Both consumers drop to one allocation per packet at the pin move without a code change; their alignments reach
  zero per packet in steady state (plan section 7).
- The UDP and tunnel receive paths no longer run prost's `Audio`/`Ping` decoder; `udp::decode` stays public and is
  the test oracle. A future prost update that changes its decode rules shows up as a failing differential test.
- Malformed packets (authenticated or tunnelled) cost no allocation, so a peer cannot make the client allocate per
  packet by sending garbage.
- The session wipes its voice buffers on drop; a caller's own buffers (`decrypt_into`'s `out`, the PCM of
  `decode_*_into`) hold plaintext and are the caller's responsibility (documented).

## Residuals

- **R-1** The TCP read path copies every frame of up to 64 KiB (`tcp.rs`), so each tunnelled packet costs one
  allocation before `decode_tunnel_packet_*` sees it. Candidate for a later WP (a borrowing `next_event` variant or a
  reused frame buffer in `FrameReader`).
- **R-2** The first packet of a new sender may allocate once in Rust (the decoder map's growth) and always in C (the
  Opus decoder, outside the Rust count): by design.
- **R-3** The bot's delivered raw packet allocates its owned `Bytes` (`VoicePacket.opus`, public API of the bot).
