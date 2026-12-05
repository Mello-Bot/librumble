> Moved from the `near` repository (`docs/plans/WP-L02-librumble-tunnel-and-decoding.review.md` at `b6a213c`) on 2026-12-05: plans and decisions live in the repository they are about. Paths inside the text are the original ones in `near`; ADR numbers are kept as stable names.

# WP-L02 — adversarial review (revision 1 of the plan)

**Reviewer:** adversary, fresh context. **Plan reviewed:** `docs/plans/WP-L02-librumble-tunnel-and-decoding.md`,
revision 1.
**Sources checked:** librumble `67c1594` (`crates/mumble-client/src/{voice,udp,message,handshake,connection}.rs`,
`crates/mumble-proto/{build.rs,Cargo.toml,src/lib.rs}`, `proto/`, `Cargo.lock`), rumble `96284a6`
(`crates/rumble/Cargo.toml`, `src/net/{bridge,voice}.rs`), upstream Mumble at `08ac9b7` (`ServerHandler.cpp`,
`Server.cpp`, `ServerUser.cpp`, `Messages.cpp` in the planner's scratch copy; `AudioInput.h`, `MumbleProtocol.h`,
`MumbleProtocol.cpp`, `murmur/Messages.cpp`, `QtUtils.h` fetched at the same commit into
`…/scratchpad/adversary-WP-L02/up/`), prost 0.14.4 sources (`encoding.rs`, `encoding/wire_type.rs`), protox 0.9.1 and
prost-reflect 0.16.5 re-exports, pymumble-typed `control.py`, ADR-0006/0012/0014, WP-B01 rev. 3 §2.3/§3.8 and its
review, `LESSONS.md`.
**Experiments** (scratch `…/scratchpad/adversary-WP-L02/`, nothing compiled, nothing installed):
- `unk_group.py` and `wrong_wt.py` (protobuf 7.35.1, upb, the runtime Mello pins): parse a proto2 `TextMessage`,
  mutate it as Murmur does (`set_actor`), re-serialise, and check what survives.
- `cargo tree -p mumble-proto -e build,normal --offline` in librumble.

Severity counts: **1 blocker, 3 major, 9 minor.**

---

## Blocker

### B-1 — The premise "only string contents can be invalid" is false: Murmur forwards wrong-wire-type fields verbatim, prost rejects them, and any user can still disconnect every bot

**Claim (plan §2.3, last bullet):** "Murmur re-serialises every message it forwards (it parses client messages into
C++ objects), so a structurally malformed protobuf cannot reach us from another user. Only string contents can be
invalid." WP-B01 and ADR-0014 D24 rely on the same premise: "Remaining decode errors (structurally malformed frames)
end the connection", and "One user can no longer disconnect every bot with invalid UTF-8 (once WP-L02 is in)".

**Evidence:**
- Protobuf runtimes (C++ and upb) treat a **known field number arriving with the wrong wire type** as an *unknown
  field*, keep it in the unknown-field set, and write it back on serialisation. Experiment `wrong_wt.py`: the
  payload `2a 02 68 69 | 28 07 | 0a 01 41` (`message = "hi"`, then field 5 as a varint, then field 1 `actor` as
  length-delimited) parses, and after `msg.actor = 42; msg.session.append(3)` the output
  `08 2a 10 03 2a 02 68 69 28 07 0a 01 41` still contains both foreign fields.
- Murmur forwards the object it parsed: `msgTextMessage` mutates `msg` (`set_actor`, `Messages.cpp:1689`) and sends it
  to every recipient (`sendMessage(u, msg)`, `Messages.cpp:1781-1786`). `msgUserState`, `msgChannelState` and
  plugin data follow the same pattern (`sendAll(msg)` in `msgChannelState`, `murmur/Messages.cpp` lines 135/140/290/295
  of the function).
- prost checks the wire type of every known field and fails the whole message: `string::merge` →
  `bytes::merge_one_copy` → `check_wire_type(WireType::LengthDelimited, wire_type)?`
  (`prost-0.14.4/src/encoding.rs:726-732`), `check_wire_type` returns `UnexpectedWireType`
  (`encoding/wire_type.rs:37-42`); the scalar and message merges do the same (`encoding.rs:533`, `:838`).
- The plan's fallback runs `rewrite_invalid_utf8`, which copies a listed string field with a non-2 wire type "as it
  is" and only touches UTF-8; the strict re-decode fails again and the original error is returned (plan §3.4).

**Failure scenario:** a user (any client able to send a text to a channel; no special permission) sends a
`TextMessage` whose payload carries a valid `message` plus `28 07`. Murmur accepts it and forwards it to everyone in
the channel. The official client and the Python backend (upb) ignore the unknown field; every librumble client gets
`MessageError::Decode(UnexpectedWireType)` from `next_event`, and per D24 every bot in that channel tears down its
connection and reconnects (charged to the shared budget). Repeating it once per reconnect keeps all bots offline.
After this WP ships, B-2 of the WP-B01 review is still open, through a 2-byte variation of the same attack.

**Resolution:** widen L02-3 from "UTF-8 repair" to "parse as the C++ runtime does", and take the change back to the
owner (D24 rests on the false premise):
- Generate, per message, the full field table (field number → expected wire type(s), and kind: string / message with
  its schema / other). Repeated numeric fields accept both the scalar wire type and length-delimited (packed), as
  prost does.
- In the fallback walk, **drop** every known field whose wire type does not match (C++ keeps it as unknown, and
  readers ignore unknown fields, so dropping reproduces what the official client sees), skip unknown groups (see
  M-1), repair UTF-8 as planned, then decode strictly once more.
- Tests: `wrong_wire_type_known_field_is_dropped` (both directions: string field as varint, varint field as
  length-delimited), `wrong_wire_type_inside_nested_message_is_dropped`; keep `truncated_payload_keeps_original_error`.
- Rename the counter accordingly (e.g. `repaired_decodes`) and correct §2.3's last bullet, WP-B01 §2.3/D24 and
  ADR-0014 D24.

---

## Major

### M-1 — The walker gives up on unknown groups, so "invalid UTF-8 + one unknown group" still disconnects every bot

**Claim (plan §3.4):** "Wire types 3 and 4 (groups) return `None`"; `group_wire_type_is_not_walked` tests it. The
rationale is "the proto has none".

**Evidence:** the proto has no *declared* groups, but unknown groups survive Murmur's round trip. Experiment
`unk_group.py`: `2a 03 68 ff fe | 4b 08 07 4c` (invalid UTF-8 text plus an unknown group, field 9) parses in proto2,
and after `msg.actor = 42` the output `08 2a 2a 03 68 ff fe 4b 08 07 4c` keeps both the raw `ff fe` bytes and the
group. prost's strict decode skips unknown groups without complaint (`skip_field`, `encoding.rs:166-199`), so a
message with an unknown group and valid strings decodes today; only the combination fails, and the plan's fallback
then returns `None` and the original `InvalidString`.

**Failure scenario:** the attacker of B-2 (WP-B01 review) appends `4b 4c` to the invalid-UTF-8 text. The strict
decode fails on the string, the rewrite bails on the group, `next_event` returns `Err`, every bot drops. The fix the
plan is built for is bypassed with two bytes.

**Resolution:** in the walk, copy (or drop) an unknown group by scanning to its matching end-group tag with a depth
cap (prost uses 100, `lib.rs:30`); bail only on an *unmatched* end-group or truncation. A group arriving on a known
field number is a wire-type mismatch and falls under B-1. Replace `group_wire_type_is_not_walked` with
`unknown_group_is_kept_and_invalid_utf8_is_repaired` and `unbalanced_group_keeps_original_error`.

### M-2 — The tunnel encoder can emit packets Murmur drops silently (> 1024 bytes); upstream caps the Opus output at 960 bytes

**Claim (plan §3.2):** `encode_tunnel_audio_frame_into` "errors as `encode_audio_frame`"; no size bound is stated.

**Evidence:**
- Murmur drops a `UDPTunnel` message larger than `MAX_UDP_PACKET_SIZE` without any reply
  (`Server.cpp:1781-1785`), and `MAX_UDP_PACKET_SIZE = 1024` (`MumbleProtocol.h:68`). The UDP receive buffer has the
  same size (`Server.cpp:803-808, 890`).
- Upstream's encoder writes into `std::array<unsigned char, 960>` (`AudioInput.h:197`, `encodeOpusFrame`,
  `AudioInput.cpp:849-858`); libopus fits CBR output into the buffer it is given, so the official client can never
  produce an oversize packet.
- librumble encodes into a 4000-byte scratch (`voice.rs:58, 399, 483`), and the new function reuses it.
- At 20 ms (ADR-0014 D13), Opus CBR yields `bitrate / 400` bytes: above roughly 400 kb/s the payload plus the ~20-byte
  `Audio` envelope exceeds 1024. WP-B01's `opus_bitrate = max(8 000, min(requested, server_max) − overhead)`
  (WP-B01 §3.8.3) reaches that range whenever the configured value and the server's `max_bandwidth` are high (Murmur
  accepts large `bandwidth` settings; Opus goes up to 510 kb/s).

**Failure scenario:** an operator configures a high bandwidth for music; the bot's voice task sends every frame, the
server discards every frame, `frames_sent()` grows, nobody hears anything, and with librumble's fire-and-forget model
nothing reports it.

**Resolution:** in L02-1, encode the tunnel (and, at no API cost, the UDP) frame into an Opus output bounded like
upstream (960 bytes), or refuse a frame whose final payload exceeds `MAX_UDP_PACKET_SIZE` with a typed error; export
the constant. Add `tunnel_frame_never_exceeds_max_udp_packet_size` (encode at 510 kb/s, stereo, 20 ms and assert
`len ≤ 1024`).

### M-3 — No real-server check; every L02 test is self-referential, and the plan's upstream claims are only source-read

**Claim (plan §5, §6 T5):** unit tests built with `prost::encoding` helpers, plus a rumble compile check. No test
against Murmur.

**Evidence:** the bug L02-1 fixes survived because librumble only ever checked its tunnel output against its own
decoder (`tunnel_frame_is_plain_udp_format` repeats that pattern: encode with librumble, decode with librumble).
L02-2's only observable effect is the user count in Murmur's extended UDP ping (`Server.cpp:702-703`), which no unit
test sees. L02-3's whole justification (Murmur forwards raw bytes, `changed` stays false) and B-1/M-1 are statements
about C++ behaviour checked only by reading code and, here, by a upb experiment. The pinned Murmur image is already
approved for the work machine (ADR-0014 D20), and librumble already has a manual real-server harness
(`crates/mumble-client/examples/live_compat.rs`).

**Failure scenario:** a mismatch (for example the server expecting something the self-round-trip does not exercise,
or a C++ behaviour differing from upb) is discovered only at WP-B01's CR1/CR2, after the pin move (B13), and costs a
second librumble WP and a second pin move.

**Resolution:** add a manual T5 step (not a `#[test]`) against the pinned Murmur image on the work machine, recorded
in `porting/WP-L02.md`: two librumble clients; A sends tunnelled voice, B receives it as `UdpTunnel` and
`decode_tunnel_packet_raw` yields A's session and the frame; B sends tunnelled voice back; A connects with
`ClientType::Bot` and an extended UDP ping shows the user count excluding it; A sends a raw `TextMessage` with
`68 ff fe`, with an unknown group, and with a wrong-wire-type field, and B stays connected and counts the repairs.

---

## Minor

### m-1 — D-L5 omits the zero-edge option; the "magic numbers" alternative is a strawman

**Claim:** `prost-types` must become a build-dependency "to name the descriptor types"; the only alternative is raw
type codes.
**Evidence:** the claim that `prost-types` 0.14.4 is already in the graph is true (`librumble/Cargo.lock:582-603`;
`cargo tree` shows it under `prost-build`; rumble's lock has it once). But `protox` re-exports `prost_reflect`
(`protox-0.9.1/src/lib.rs:79`), which re-exports `prost_types` (`prost-reflect-0.16.5/src/lib.rs:16`), so
`protox::prost_reflect::prost_types::field_descriptor_proto::Type` names the enum with no manifest change. Better
still, `protox::Compiler` yields a `prost_reflect::DescriptorPool` whose `FieldDescriptor::kind()`, `is_group()`,
`is_packed()`/`is_list()` and resolved message descriptors give the B-1 table directly, without resolving
`type_name` strings by hand.
**Failure scenario:** none at runtime; an approval spent on an avoidable dependency edge, plus hand-written
type-name resolution that the pool already does.
**Resolution:** add option "use the types re-exported by `protox`" (no new edge) to D-L5 and recommend it, or state
why a direct edge is preferable.

### m-2 — The handshake exposure is overstated for Murmur; live forwarding is the real vector

**Claim (§2.3):** "one channel named with invalid UTF-8 breaks every connect."
**Evidence:** Murmur builds the handshake burst from its stored `QString`s, re-encoded as valid UTF-8:
`mpcs.set_name(u8(c->qsName))`, `set_description(u8(c->qsDesc))`, `mpus.set_name(u8(uSource->qsName))`,
`set_comment(u8(uSource->qsComment))` (`murmur/Messages.cpp`, `msgAuthenticate`, lines 257-328 of the function).
The stored names were themselves read through `u8()` (lossy), and the default channel-name regex rejects U+FFFD
anyway (`validateChannelName`). Raw bytes reach clients only in *live* forwards: `TextMessage`, `UserState` (comment)
and `ChannelState` (rename/description) via `sendAll(msg)`, and `PluginDataTransmission.dataID`.
**Failure scenario:** none in code; the tests are weighted toward a handshake case Murmur cannot produce, while the
live `UserState`/`PluginDataTransmission` cases are not tested.
**Resolution:** correct the evidence (the handshake case remains valid for non-Murmur servers) and add live-path
tests: `UserState.comment`, `ChannelState.description`, `PluginDataTransmission.dataID` (field 4, a string a plugin
user controls).

### m-3 — `encode_tunnel_audio_frame_into`: the state of `out` on error, and append semantics, are unspecified

**Evidence:** plan §3.2 says "Appends to `out`". If the type byte is written before the Opus encode fails, or before
`LegacySendingNotSupported` is returned, `out` keeps a stray byte; the next frame then goes out as `00 00 …`. A
caller that forgets to `split()`/`clear()` concatenates two `Audio` messages in one tunnel payload, which protobuf
*merges* (last `opus_data` wins), so audio frames are lost silently.
**Resolution:** specify and test "on error `out` is unchanged" (`tunnel_encode_error_leaves_out_unchanged`), and
document that one call is one tunnel payload (or make the function clear `out` first and say so).

### m-4 — The generated public module: naming, determinism and semver surface are unspecified

**Evidence:** statics are "named from its full name in SCREAMING_SNAKE_CASE" (`ACL_CHAN_GROUP`, `TEXT_MESSAGE`).
`UDPTunnel`, `ACL`, `ACL.ChanACL` need an acronym-aware conversion; `heck` is in the graph only through `prost-build`,
so using it is another direct edge (an owner decision), and a hand-written converter must be specified. The build
script must emit in descriptor order (no `HashMap` iteration), or the generated file differs between builds. With
D-L8 (A), every message rename or removal in a later proto pin becomes a breaking change of `mumble-proto`'s public
API.
**Resolution:** specify the name derivation (or index the schema by `MessageType` inside `mumble-client`), require
deterministic output, and prefer D-L8 (B) `#[doc(hidden)]` with a "generated, no stability guarantee" note.

### m-5 — Test gaps and two tests that cannot be written as described

**Evidence and resolution:**
- `UserStats.version` (field 12) is a top-level `Version` (strings 2-4) referenced from another message, the only
  cross-message reference with strings; §2.3's list of nested cases omits it and no test covers it. Add it to
  `schema_lists_known_string_fields` and to a rewrite test.
- `valid_payload_is_not_rewritten` with "random valid messages" needs a generator; `proptest`/`rand` are not approved
  dependencies of librumble. Use fixed vectors (one per message type) or an inline PRNG.
- `regular_handshake_is_byte_identical` "built in the test from the same inputs" is a self-comparison if it calls
  `build_authenticate_message`. Use a literal golden byte vector captured once from `67c1594`.
- No fail-before evidence for L02-1: add one assertion that the encrypted output of `encode_audio_frame` is *not* a
  decodable plaintext tunnel payload for a fixed vector, and record the failure of
  `handshake_with_invalid_channel_name_succeeds` / `invalid_utf8_text_is_replaced` on `67c1594` in the work log.
- `depth_is_capped` cannot be reached through the real schema (the walk only recurses into listed fields, maximum
  depth 2); it needs a synthetic self-referencing `MessageSchema`. Say so, or test the group-skipping depth cap of
  M-1 instead.

### m-6 — "Parallel" T1-T3 contradicts "one compile slot for librumble"

**Evidence:** §6 marks T1, T2 and T3 parallel, and the same section allows one compile slot. Parallel implementers
need separate worktrees (WORKFLOW §4), and each worktree rebuilds `aws-lc-sys` and vendored libopus with
`CARGO_BUILD_JOBS=2`.
**Resolution:** mark T1-T3 "independent, run sequentially in one worktree", or budget the second slot explicitly with
the orchestrator.

### m-7 — The rumble check proves compilation only; the behaviour claim "`Err` → `Ok` only improves rumble" is argued, not checked

**Evidence:** T5 runs `cargo check -p rumble --all-targets`. I checked the only rumble test that depends on a decode
error, `drive_connection_reports_disconnect_with_a_reason_on_stream_error` (`rumble/net/bridge.rs:1539-1573`): it
sends a `Ping` frame `ff ff`, a truncated varint, which stays an error under the plan and under the B-1 resolution.
librumble's own `read_message_surfaces_decode_errors_for_known_types` (`message.rs:381-391`, `08 ff`) likewise stays
an error. So the claim holds today, but nothing in T5 would catch a regression.
**Resolution:** record this analysis in the work log, or run `cargo test -p rumble net::bridge` once in the scratch
copy if the compile budget allows.

### m-8 — `decode_tunnel_packet[_raw]` accepts what upstream rejects, and `tunnel_decode_of_encrypted_packet_fails` proves one vector only

**Evidence:** upstream rejects payloads of one byte or less (`MumbleProtocol.cpp:608-611`) and protobuf `Audio` with
empty `opus_data` (`:909-911`); `parse_plaintext`/`raw_protobuf_audio` accept both (`voice.rs:560-597`). An OCB2
packet starts with the IV's low byte, which is `0x00` or `0x01` for 2 of every 256 packets, and prost accepts many
random byte strings as `Audio` (unknown fields skipped), so "an encrypted packet is not misparsed as plaintext" is
not a property the decoder can have.
**Failure scenario:** a peer that still tunnels encrypted packets (rumble at its pin) is decoded into occasional
garbage frames; `decode_tunnel_packet` feeds them to the sender's Opus decoder (noise bursts).
**Resolution:** reject `len ≤ 1` and empty `opus_data` in the tunnel (and protobuf UDP) parse, as upstream does;
rename the test to what it proves (one fixed vector) and document that encrypted and plaintext packets are not
reliably distinguishable.

### m-9 — The tunnel documentation should state when the server switches a client to the tunnel

**Evidence:** Murmur sends to a client by UDP only if `aiUdpFlag == 1` and a UDP address is known
(`Server.cpp:1093`); `sUdpSocket` is `INVALID_SOCKET` until the client's first UDP packet (`ServerUser.cpp:25`);
receiving one tunnelled audio packet sets `aiUdpFlag = 0` (`Server.cpp:1789`) and only UDP *audio* sets it back
(`Server.cpp:1032`); UDP pings do not. Upstream's client also ignores tunnelled pings (`ServerHandler.cpp:680-683`).
**Failure scenario:** a consumer that sends voice by tunnel but expects incoming voice on UDP (or the reverse after
UDP pings resume) waits on the wrong path.
**Resolution:** put these four facts in the `send_udp_tunnel`/`UdpFallbackPolicy` doc fix.

---

## Checked and found sound

- **`client_type` exists in the pinned proto:** `librumble/proto/MumbleTCP.proto:44-45` (`optional int32
  client_type = 6 [default = 0]`, comment "0 = REGULAR, 1 = BOT"); the non-comment lines of librumble's
  `MumbleTCP.proto` are identical to upstream `Mumble.proto` at `08ac9b7`. The generated `Authenticate` already has
  the field, so `Some(1)` needs no proto change.
- **Murmur 1.5 and `client_type`:** `Messages.cpp:673-680` sets `ClientType::BOT` and increments `m_botCount`;
  unknown values are a no-op; `Server.cpp:702-703` subtracts bots from the extended-ping user count; `Server.cpp:
  1710-1712` decrements on disconnect. No other effect. Omitting the field for `Regular` (D-L7 A) is byte-identical
  and equals Murmur's default (`ServerUser.cpp:24`). pymumble sends it (`control.py:101-111`).
- **Tunnel plaintext in both directions:** client `ServerHandler.cpp:334-347` (copy, no encryption) and `:674-684`
  (decode, no decryption); server `Server.cpp:1780-1800` (decode with the *sender's* `m_version`, so a client
  announcing 1.5.0, as librumble does, `handshake.rs` `PROTOCOL_VERSION`, is parsed as protobuf), `:1180-1183` and
  `:1929-1945` (plain copy into a `UDPTunnel` frame). The payload is the UDP format (type byte + protobuf), which
  `udp::encode` produces and `parse_plaintext` parses; legacy servers are handled by the existing legacy parse.
- **Crypt state untouched by tunnel traffic:** upstream's UDP-vs-TCP decision and statistics use only UDP crypt
  counters (`ServerHandler.cpp:704-721`); the plan's tests on `good/late/lost` and the encrypt IV are the right
  invariant.
- **Shared per-sender Opus decoders** between `decode_packet` and `decode_tunnel_packet`: matches upstream (one
  `AudioOutputSpeech` per user regardless of transport); the separate upstream `m_tcpTunnelDecoder` is a parser
  buffer for thread safety, not a codec state.
- **`decode_tunnel_packet_raw(&self)`** is compatible with WP-B01's required `&mut self` signature (less
  restrictive).
- **Additivity for rumble:** `ConnectionOptions` is `#[non_exhaustive]` (`connection.rs:94-100`) and rumble does
  not use it; rumble builds `ClientInfo` with `..Default::default()` and `Credentials` by literal, both untouched;
  `HandshakeOutcome` is untouched; rumble has no glob import of `mumble_client`/`mumble_proto` and no `ClientType`
  of its own; a `[patch]` on `mumble-client` pulls `mumble-proto` by path (`mumble-client/Cargo.toml:9-10`).
- **Hot path:** the strict decode runs first; keeping the payload for a retry is a `Bytes` refcount clone;
  `UdpTunnel` has no schema, so voice frames never enter the fallback.
- **DoS:** the fallback costs at most strict decode + one linear walk + one re-decode, with the rewritten payload at
  most 3× the frame (each invalid byte becomes 3 bytes of U+FFFD), all bounded by the frame limit; through Murmur the
  size is bounded by its text limits. Comparable to what a malicious server can already cause with valid frames.
- **Semantics of the lossy decode:** identifiers are numeric (sessions, channel ids) or server-generated ASCII (cert
  hashes); names and descriptions Murmur stores pass through `u8()` and are re-encoded valid, so a round trip (read
  ACL, write ACL) cannot corrupt server data. The replacement matches Murmur's own reading (`QtUtils.h:107-109`).
- **Completeness of the string table:** generated from descriptors, it covers every `string` in the 26 message
  types, the nested types (`BanList.BanEntry`, `ACL.ChanGroup`/`ChanACL`, `UserList.User`, `VoiceTarget.Target`,
  `UserStats.Stats`/`RollingStats` without strings, `UserState.VolumeAdjustment` without strings), repeated strings
  (`tokens`, `temporary_access_tokens`, `QueryUsers.names`); the TCP proto has no oneofs, maps, extensions or
  declared groups. The plan's `USER_STATE` example (3, 13, 14, 15, 20) and `TEXT_MESSAGE` (5) are correct.
- **Concurrency and cancellation:** the counter lives in the reader that owns the stream and is incremented in the
  synchronous part of `next_event_from` after `read_frame` returns, so cancel safety is kept; no new task, timer,
  lock or queue.
- **musl/static linking:** the change is build-script code and pure Rust; nothing links differently.
- **Citations:** `ServerHandler.cpp:333-353, 674-684`, `Server.cpp:1180-1183, 1780-1800, 702-703`,
  `Messages.cpp:673-680, 1664-1676, 1781-1786`, `QtUtils.h:107-109`, `voice.rs:470-494, 505-530, 560-577`,
  `connection.rs:94-109, 448-468`, `handshake.rs:150-162`, `udp.rs:92-108` all point at what the plan says.
- **Commit typing (L5) and the full-crate test rule (L6)** are applied in §6.
