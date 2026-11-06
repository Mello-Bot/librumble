# WP-L02: plaintext TCP-tunnel voice, bot client type, lenient decoding

## Status
Complete: T0-T6 are done on the work branch (T6, the check against a real Murmur server, passed 12 of 12).
Open: `cargo test -p rumble net::bridge` has not been run (it cannot link here); the analysis below shows its
outcome cannot change, and the run is carried to WP-R02.

## Goal
Three additive changes that a bot built on `mumble-client` needs: voice inside a TCP `UDPTunnel` message is
plaintext (the crate used to document the OCB2-encrypted bytes as the tunnel payload, which a server cannot
parse); `Authenticate.client_type` can announce a bot; and a message that the C++ protobuf runtime of Murmur
accepts but prost rejects no longer ends the connection. The design, the evidence and the owner decisions are
in the plan `docs/plans/WP-L02-librumble-tunnel-and-decoding.md` (revision 2) of the `near` repository and in
its ADR 0015. The compatibility bar is the one of WP-L01: `rumble` at `96284a6` compiles unchanged.

## What changed

| Task | Change | Commit |
| --- | --- | --- |
| T0 | Golden `Authenticate` bytes of the base commit, taken before T1 and kept as the literal vector of `regular_handshake_is_byte_identical` (no separate commit) | in `6379ad1` |
| T1 | `ClientType { Regular, Bot }` (`#[non_exhaustive]`), `ConnectionOptions::client_type` and `with_client_type`; `Bot` sends `client_type = 1`, `Regular` leaves the field unset | `6379ad1 feat(connection): announce a bot client type in Authenticate` |
| T2 | `VoiceSession::encode_tunnel_audio_frame_into`, `decode_tunnel_packet_raw`, `decode_tunnel_packet`; `udp::encode_into`; `MAX_UDP_PACKET_SIZE` (1024) and `MAX_OPUS_PAYLOAD` (960) exported; both encoders give libopus 960 bytes; docs of `send_udp_tunnel` (both), the `voice` module and `UdpFallbackPolicy` | `4559765 feat(voice): send and receive tunnelled voice as plaintext` |
| T3 | Field table of `MumbleTCP.proto` generated from the `protox::Compiler` descriptor pool (no new dependency); `#[doc(hidden)] mumble_proto::tcp_fields` | `fcf5ecd build(proto): generate a field table of MumbleTCP.proto`, `0a0b666 feat(proto): expose the generated field table as a hidden module` |
| T4 | `lenient` module and the decode fallback: strict first, then repair (invalid UTF-8 to U+FFFD, wrong-wire-type known fields dropped, unknown groups kept, depth cap 100) and a second strict decode; `Connection::repaired_decodes` and `ConnectionReader::repaired_decodes` | `fc83053 feat(message): decode what the C++ protobuf runtime accepts` |
| | Timeless wording of one test comment | `d026f10 docs(voice): make a test comment timeless` |
| T5 | This log | this commit |

### Breaking changes for consumers
None. Every public change is an addition; no signature changed. `ClientType` and `ConnectionOptions` are
non-exhaustive, `VoiceSessionError` gained no variant, and `mumble_proto::tcp_fields` is hidden and carries
no stability guarantee.

### Behaviour changes for consumers
- A frame that strict decoding rejects is repaired and decoded when the damage is one of the four listed
  above; it is an `Ok` message and `repaired_decodes()` counts it. Truncation, a bad varint, an unbalanced
  group and field number 0 still return the original decode error (rumble's `Ping` test frame `ff ff` and
  `read_message_surfaces_decode_errors_for_known_types` are unchanged).
- Both Opus encoders give libopus 960 bytes instead of the 4000-byte scratch, so a frame never exceeds 1024
  bytes. The 960-byte cap binds from `960 * 8 / frame duration`: 384 kb/s at 20 ms, 192 kb/s at 40 ms and
  128 kb/s at 60 ms.
- **This changes rumble's behaviour at its pin, at high bitrates with long frames.** rumble's custom quality
  accepts up to 192 kb/s and frames of 40 and 60 ms. At 60 ms and 129-192 kb/s, and at 40 ms and 192 kb/s,
  a frame used to be larger than 960 bytes (about 1440 bytes at 192 kb/s and 60 ms), so the UDP datagram
  exceeded 1024 bytes and Murmur dropped it silently: the voice never arrived. Now libopus fits the frame
  into 960 bytes, so the packet is delivered at about 128 kb/s (60 ms). This is a fix, but a behaviour change
  that a user of those settings will notice (audio that was silent now plays, at a lower bitrate than set).
  Record it for WP-R02.
- `Regular` handshakes are byte-identical to the base commit; `Bot` adds one field.
- The existing UDP decoders `decode_packet[_raw]` are unchanged; only the new tunnel decoders reject payloads
  of one byte or less and `Audio` without `opus_data`.

## Fail-before evidence
Recorded in the commit bodies; the tests that exercise new API cannot compile on the base commit, so they
were run with the fix disabled instead.

| Tests | Evidence |
| --- | --- |
| `tunnel_frame_never_exceeds_max_udp_packet_size`, `udp_frame_respects_opus_cap` | fail with the 4000-byte encode buffer (stereo, 510 kb/s, noise input: the packet exceeds 1024 bytes), pass with the cap (`4559765`) |
| `encrypted_frame_is_not_a_plain_tunnel_payload` | asserts that `udp::decode` rejects the output of `encode_audio_frame`, i.e. that the documented use of the encrypted bytes as a tunnel payload was wrong (`4559765`) |
| `invalid_utf8_*`, `wrong_wire_type_*`, `unknown_group_is_kept_and_invalid_utf8_is_repaired`, `handshake_with_invalid_channel_name_succeeds`, counter tests | fail with the fallback disabled, i.e. strict decoding as on the base commit (`fc83053`) |
| `regular_handshake_is_byte_identical` | passes on the base commit by design; its vector was captured there before T1 (`6379ad1`) |

## Verification
All run at `fc83053` before this log was added, with `CARGO_BUILD_JOBS=2`.

| Command | Result |
| --- | --- |
| `cargo test -p mumble-client` | 231 passed |
| `cargo test -p mumble-client --no-default-features --features legacy-udp` | 220 passed |
| `cargo test -p mumble-client --no-default-features` | 202 passed |
| `cargo test -p mumble-proto` | 3 passed |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean |
| `RUSTDOCFLAGS='-D warnings' cargo doc -p mumble-client --no-deps` | clean |
| `cargo test -p mumble-client --lib --target x86_64-unknown-linux-musl`, same for `mumble-proto` | 231 and 3 passed |
| rumble `96284a6` in a scratch copy, uncommitted `[patch."https://github.com/Mello-Bot/librumble"]` to the local `mumble-client`, `mumble-proto`, `mumble-crypto` and `mumble-server` crates: `cargo check -p rumble --all-targets` | passed: the library and test targets compile unchanged |
| same copy: `cargo test -p rumble net::bridge` | **not run**: the test binary compiles but cannot link, `unable to find library -lxkbcommon` (and `-lxkbcommon-x11`); the system library is missing and nothing was installed |

The behaviour check of rumble's `net::bridge` decode-error test is therefore open. Its frame (`Ping`, `ff ff`,
a truncated varint) is a structural error that the repair does not touch, as librumble's equivalent test
`read_message_surfaces_decode_errors_for_known_types` confirms. It should be run once on a machine with
`libxkbcommon-dev` (WP-R02 or T6's host).

## Real-Murmur check (T6)
Run with `crates/mumble-client/examples/l02_check.rs` (`2ca9bc7`) against `docker.io/mumblevoip/mumble-server:v1.5.939-0`
at digest `sha256:2373aaf071dfcea95b0d45bc2ddf6c10318674a313a7e4816e826e9ba4bca942`, pulled by digest through the agent
proxy (about 6.8 GB free on `/` before, no build). The container was bound to `127.0.0.1` only, with a throw-away
`SuperUser` password and `MUMBLE_CONFIG_AUTOBAN_ATTEMPTS=0` (see the notes). The server's `Version` message reports
release `1.5.939`, `version_v2` `281496513085440`, OS `Linux`. Result: **12 passed, 0 failed.**

| Step | Result | Evidence |
| --- | --- | --- |
| `client_type`: UDP ping user count | pass | 1 with A as `Bot` and B as `Regular`; 2 after A reconnected as `Regular` |
| Tunnel A to B, plaintext, no UDP | pass | 51 frames (50 plus terminator), sender is A's session, frame numbers 0..=50, terminator only on the last, 960 PCM samples (20 ms) per frame, payloads 108..=162 bytes |
| Tunnel B to A | pass | same, sender is B's session |
| Size cap, 510 kb/s stereo noise | pass | largest payload 968 bytes (cap 1024); 50 of 50 frames received |
| Invalid UTF-8 text message (`68 ff fe`) | pass | B decodes `"h\u{FFFD}\u{FFFD}"`, `repaired_decodes` +1, connection intact |
| Foreign wire type (`28 07`) and unknown group (`4b 08 07 4c`) | pass | B receives `"ok"`, `repaired_decodes` +0 |
| Raw bytes B receives for those | pass | sent `18 00 2a 02 6f 6b 28 07 4b 08 07 4c`, received `08 21 18 00 2a 02 6f 6b`: **Murmur strips both foreign fields** (`DiscardUnknownFields`, plan section 2.3 confirmed on the pinned image) |
| Invalid UTF-8 in a user comment | pass | B decodes the repaired comment, `repaired_decodes` +1 |
| Invalid UTF-8 in a channel name | pass, different outcome than planned | the server refuses the rename (`PermissionDenied`, type `ChannelName`) and relays nothing, so the channel-name repair is not reachable through Murmur; it stays covered by the unit tests |
| B connected throughout | pass | a `Ping` was answered after all steps |

Also observed on the real server: Murmur forwards invalid UTF-8 text and comments **verbatim** (raw payload
`08 21 18 00 2a 03 68 ff fe`), so the lenient decoding is exercised on the live path, not only the handshake.

Deviations from the plan, all caused by Murmur behaviour:
- **`SuperUser` cannot transmit voice.** A tunnelled `Audio` from `SuperUser` (as `Bot` or `Regular`) is neither relayed
  nor looped back (target 31); the same frames from an unregistered user are looped back. Both voice clients are
  therefore unregistered (A is the `Bot`). The `SuperUser` password is only used by a third connection that creates
  and renames the temporary channel (unregistered users cannot create channels) and is optional.
- **Autoban.** Murmur bans an address after 10 connections in 120 s by default; each run opens 6 connections, so
  repeated runs need `MUMBLE_CONFIG_AUTOBAN_ATTEMPTS=0` (or a container restart).
- The example reads raw frames for B after replacing its `Connection` with the TLS stream (`into_inner`), because
  decoded messages cannot show which fields the server forwarded.

Cleanup: the container was removed and the image was removed (`docker rmi`), as WP-B01 CR1 does not follow
immediately.

## Follow-ups
- **T6**: done, see the section above.
- **WP-R02**: rumble's confirm-first UDP policy and its encrypted tunnel are wrong; move rumble to
  `encode_tunnel_audio_frame_into` and `decode_tunnel_packet` and bump its librumble pin.
- **WP-B01 B13**: move the bot's pin to the last commit of this work package; clamp the Opus bitrate at
  `MAX_OPUS_PAYLOAD * 8 / frame duration` (384 kb/s at 20 ms, less for longer frames) rather than a fixed
  384 kb/s if the bot can use frames longer than 20 ms. Set a `FrameLimit` well below the protocol maximum,
  because repairing a hostile frame costs more than decoding it strictly (see the code-review fixes).
- Run `cargo test -p rumble net::bridge` where `libxkbcommon` is available (see above). Analysis: its `Ping`
  payload `ff ff` fails `decode_varint` in `lenient::rewrite`, so `repair` returns `None` and the original
  decode error is returned; the test's outcome cannot change.
- **WP-R02**: the 960-byte cap changes rumble's behaviour at high bitrate with 40/60 ms frames (see
  "Behaviour changes for consumers").

## Code-review fixes
Fixes of `docs/plans/WP-L02-librumble-tunnel-and-decoding.code-review.md` (of the `near` repository), after
`ff393bd`:

| Finding | Fix |
| --- | --- |
| m-1 | `MAX_UDP_PACKET_SIZE` bounds the encrypted datagram (plaintext plus the 4-byte header): documentation, `debug_assert!` and `udp_frame_respects_opus_cap` |
| m-2 | Behaviour change recorded above |
| m-3 | `repaired_decodes` documentation: an unknown group is not a repair reason |
| m-4 | U+FFFD replacements are written straight into the output in one pass, and the output buffer is created at the first change; hostile 8 MiB `TextMessage` 101 ms to 82-85 ms (release build, scratch test), other cases unchanged within noise or 12% faster |
| m-5 | `l02_check`: UDP socket bound to the server's address family, exact comment check, a missing SuperUser password is `SKIP` |
| n-1, n-3, n-4, n-5, n-6, n-7 | assertion removed; group scan refuses the 100th level like prost; all four crypt counters checked; encode scratch is `MAX_OPUS_PAYLOAD` bytes; tunnel-ping documentation; this log |
