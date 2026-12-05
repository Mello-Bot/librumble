> Moved from the `near` repository (`docs/decisions/0015-librumble-tunnel-and-decoding.md` at `b6a213c`) on 2026-12-05: plans and decisions live in the repository they are about. Paths inside the text are the original ones in `near`; ADR numbers are kept as stable names.

# ADR-0015: librumble — plaintext tunnel voice, bot client type, lenient decoding (WP-L02)

**Status:** Accepted
**Date:** 2026-11-06
**Deciders:** Project owner
**Plan:** `docs/plans/WP-L02-librumble-tunnel-and-decoding.md` (rev. 2), review `WP-L02-librumble-tunnel-and-decoding.review.md`

## Context

WP-B01 (ADR-0014 D3) needs three changes in librumble:
- TCP-tunnelled voice must be plaintext. The official client and Murmur never encrypt the tunnel
  (`ServerHandler.cpp:333-353, 674-684`, `Server.cpp:1180-1183, 1780-1800`), but librumble always encrypts and
  decrypts.
- The bot must announce itself as a bot (`Authenticate.client_type`).
- One user must not be able to disconnect every librumble client with invalid UTF-8, which Murmur forwards verbatim
  and prost rejects.

The adversary review claimed that wrong-wire-type fields and unknown groups also get through Murmur. The plan rebutted
it with evidence: Murmur calls `msg.DiscardUnknownFields()` on every parsed message before handling or forwarding it
(`Server.cpp:1864, 1878` at `08ac9b7`, also present at v1.5.634 to v1.5.939 and v1.4.230). The review's other points
— a 1024-byte packet limit, a real-server check, and the zero-edge build option — were accepted.

## Decision

All decisions are additive and non-breaking for rumble at its pin (`96284a6`, librumble `67c1594`).

- **D-L1 Tunnel API.**
  - `VoiceSession::encode_tunnel_audio_frame_into(…, out: &mut BytesMut)`: one call produces one payload, appended to
    `out`; on error `out` is unchanged; the crypto state is not touched.
  - `decode_tunnel_packet_raw(&self, …)` and `decode_tunnel_packet(&mut self, …)`.
  - `udp::encode_into`.
  - The encrypted functions are documented as UDP-only, and the tunnel path facts are documented on `send_udp_tunnel`.
- **D-L2 Client type.** `#[non_exhaustive] enum ClientType { Regular, Bot }`, set through
  `ConnectionOptions::with_client_type`.
- **D-L3 Lenient decoding, scope B.** Strict decoding stays first. Only on a `DecodeError` is the payload repaired as
  the C++ protobuf runtime would read it, then decoded strictly again:
  - invalid UTF-8 in `string` fields becomes U+FFFD (as `QString::fromUtf8`);
  - a known field with an unexpected wire type is dropped (a group on a known number included);
  - an unknown group is kept, copied up to its matching end tag (depth cap 100);
  - message fields are walked recursively.

  A remaining structural error (truncation, bad varint, unbalanced group) returns the original error.
- **D-L4 Field table generated** from the proto descriptors at build time, never hand-written.
- **D-L5 No new dependency edge.** `mumble-proto/build.rs` uses `protox::Compiler`, its `DescriptorPool`, and the
  `prost_reflect` types that `protox` re-exports.
- **D-L6 Counter** `repaired_decodes()` on `Connection` and `ConnectionReader`; it includes the handshake.
- **D-L7** `client_type` is omitted on the wire for `Regular`, so the handshake is byte-identical to `67c1594`. `Bot`
  sends `1`.
- **D-L8** The generated table is `#[doc(hidden)] pub mod tcp_fields` in `mumble-proto`, looked up by full proto name,
  in deterministic descriptor order, with no stability guarantee.
- **D-L9 Opus payload cap of 960 bytes** in both encoders, as the official client's buffer (`AudioInput.h:197`). It
  keeps every packet ≤ `MAX_UDP_PACKET_SIZE` = 1024 (`MumbleProtocol.h:68`), above which Murmur drops tunnel payloads
  silently. Both constants are exported. Consumers clamp the bitrate to 384 kb/s at 20 ms (ADR-0014 D13).
- **D-L10** Only the new tunnel decoders reject payloads of one byte or less and `Audio` without `opus_data`, as
  upstream does (`MumbleProtocol.cpp:608-611, 909-911`). The existing UDP decoders are unchanged.
- **Verification.**
  - Tests written before the fix, recorded as failing on `67c1594`, including the review's byte vectors.
  - The whole crate suites, run under each feature combination.
  - A rumble compile check plus `cargo test -p rumble net::bridge` through a scratch `[patch]`.
  - A manual check against the image approved in ADR-0014 D20 (`mumblevoip/mumble-server:v1.5.939-0` by digest),
    covering the tunnel both ways, the size cap, the bot user count, invalid UTF-8, and Murmur's discard of unknown
    fields. Disk use is kept low (LESSONS L7).

## Consequences

**Positive**
- Tunnelled voice works for every librumble consumer; rumble can be fixed on top of it (WP-R02).
- Through upstream Murmur, no user can make a librumble client fail to decode a message. Non-upstream peers get the
  same tolerance as the C++ runtime.
- Packets never exceed what Murmur accepts.
- No new dependency.

**Negative**
- `mumble-proto` gains a hidden generated module and a build-script change.
- The UDP encoder keeps its per-frame allocations, an accepted residual (ADR-0014 D13).
- Repaired frames differ from their wire bytes (U+FFFD, dropped fields), as they do for C++ peers.
- Bitrates above 384 kb/s at 20 ms are no longer possible.

## Alternatives considered

The options for each decision are in plan §8:
- a `-> Bytes` tunnel API;
- the client type in `ClientInfo` or `Credentials`;
- UTF-8-only repair (enough for upstream Murmur, scope A);
- `bytes`-typed string fields, or a typed skippable error (both breaking);
- a hand-written table;
- a `prost-types` build-dependency;
- no cap, or a tunnel-only cap;
- stricter UDP decoders.
