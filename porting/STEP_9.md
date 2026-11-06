# STEP_9: Voice session assembly (`voice::VoiceSession`)

## Status
DONE

## Goal
Assemble STEP_5's UDP wire formats, STEP_6's OCB2 crypto session, and STEP_7's Opus codec into one
client-side voice pipeline — deliberately deferred by STEP_8 ("the first concrete caller need that
could justify" this, STEP_8.md's own "Notes") until a real caller needed it. That caller is `rumble`
(a downstream GUI/audio client built on this library), whose own plan
(`rumble/planning/PLAN.md`, STEP 6a) requested exactly this: per-packet UDP framing, jitter-buffer
scoping decision, and OCB2 crypto, ready for STEP 6b's Opus encode/decode and cpal mixing/playback.

## Master spec
See STEP_1.md's "Master spec" note — `libmumble/porting/PORTING.md` stays read-only; this repo owns
only its own execution logs. Relevant sections: §5 (UDP voice protocol, both formats), §6.1 point 4
(the three `CryptSetup` shapes), §7 (crypto, already ported), §9 (Opus, already ported), §10 (API
design principles), §12 step 9.

## Prerequisites
STEP_5 (`udp`, `udp::legacy`), STEP_6 (`voice_crypto::VoiceCryptState`), STEP_7 (`codec::{Encoder,
Decoder}`), STEP_8 (`connection::Connection`, `handshake::HandshakeOutcome`).

## Scope

### Included
- **`mumble-client::voice::VoiceSession`**: one OCB2 crypto session, this client's own Opus encoder,
  and one Opus decoder per remote `sender_session` (decoder state — PLC continuity — must not be
  shared across independent senders' streams, unlike the crypto session, which is one shared
  client↔server session regardless of how many remote users are speaking).
  - `VoiceSession::new(crypt_setup, server_version, encoder)` — builds from the handshake's initial
    `CryptSetup` (§6.1 point 4, shape 1) and the server's `Version` (used only to pick `WireFormat`).
  - `encode_audio_frame`/`encode_ping` — outgoing, protobuf format only (see "Deviations").
  - `decode_packet` — incoming, dispatches by the session's negotiated `WireFormat`; handles both
    protobuf `Audio`/`Ping` and legacy voice/ping (gated on the `legacy-udp` feature, already default
    -on).
  - `apply_crypt_setup_update` — routes a `CryptSetup` arriving over the *ongoing* connection (§6.1
    point 4, shapes 2/3) into the crypto session.
  - `set_encoder_bitrate`/`set_encoder_preset` — added post-hoc (see "Notes" below), reconfigure the
    session's outgoing Opus encoder without reconstructing it.
- **Transport-agnostic by design, mirroring `Connection`'s own established precedent**: `VoiceSession`
  does not own a socket. A caller (`rumble`) owns its `tokio::net::UdpSocket` (or drives the TCP
  `UDPTunnel` fallback through `Connection` instead) and calls `encode_*`/`decode_packet` around its
  own `send_to`/`recv_from`. **No new dependency was needed for this step** as a direct result — this
  crate's main `[dependencies]` gained no `tokio` networking feature; the intended usage loop is
  proven by a real two-loopback-`UdpSocket` test (`voice::tests::real_udp_socket_round_trip`), which
  only needed the already-approved dev-dependency `tokio` `net` feature (STEP_8's compat-example
  sign-off already covers it).
- **§6.1 point 4's three `CryptSetup` shapes, fully resolved** (open since STEP_3 → STEP_5 → STEP_6 →
  STEP_8): `classify_crypt_setup`, confirmed against **both** sides' real upstream handlers (not just
  the client's, since understanding what the server does with the shapes a client itself sends was
  necessary to get this right) — `mumble/src/mumble/Messages.cpp:1075-1099` (client-received) and
  `mumble/src/murmur/Messages.cpp:2116-2133` (server-received). Also added: `voice_crypto::
  VoiceCryptState::apply_decrypt_iv_resync` + a `resync` counter (upstream's real `CryptState` tracks
  this, `mumble/src/crypto/CryptState.h:21`, even though the fork this port otherwise mirrors doesn't),
  `VoiceCryptState::encrypt_iv()`, and two outgoing-message builders (`build_resync_request`,
  `build_decrypt_iv_reply`) for the two shapes a client itself sends — **without** implementing the
  failure-count/cooldown policy that decides *when* to send them (deliberately left to the caller,
  matching `ping.rs`'s own precedent of not baking timer-driven policy into the library).
- **UDP wire-format mode decided once per session, not per packet** — a deliberate, confirmed-by-source
  departure from PORTING.md §5.1's framing (see "Deviations").
- **`handshake::HandshakeOutcome.server_version`**: the server's own `Version` message, previously
  silently discarded (fell through the handshake read loop's catch-all) — confirmed upstream actually
  sends this unprompted right after the TLS handshake (`mumble/src/murmur/Server.cpp:1516-1527`,
  `Server::encrypted()`). Needed for `VoiceSession`'s wire-format-mode decision; a genuine gap, fixed
  alongside this step rather than left for a future discovery.
- Unit tests: `CryptSetup` shape classification (all three, plus a wrong-field-length rejection),
  `VoiceSession::new` rejecting a non-initial shape, wire-format-mode threshold, resync application,
  the two outgoing builders, protobuf `Audio`/`Ping` round trips (in-memory and over a real loopback
  `UdpSocket`), legacy `Audio` (Opus-tagged) decode, and an unsupported-legacy-codec (CELT) surfaced
  without erroring.

### Excluded (deferred)
- **The jitter buffer — explicitly scoped OUT of `librumble`, into `rumble`.** `rumble`'s own request
  flagged this as an open design question to resolve consciously, not silently. Decision: it does
  **not** belong in `librumble`. Reasoning: no jitter buffer exists anywhere in `libmumble` or this
  port's master spec (PORTING.md never mentions one); upstream's own implementation
  (`mumble/src/mumble/AudioOutputSpeech.cpp`) lives entirely in Qt-based audio-output code, tightly
  coupled to the actual playback device's consumption clock — a jitter buffer's whole purpose is
  pacing arrival against *that* clock, which this library has no visibility into and has no business
  needing. Building one here without that visibility would just be an arbitrary-depth FIFO, not a real
  jitter buffer, and `rumble` would still need to do the actual clock-paced buffering at its `cpal`
  callback boundary regardless — so building a partial version here wouldn't even save `rumble` real
  work. `VoiceEvent::Audio` therefore carries raw, arrival-order `frame_number`/`sender_session`/PCM
  with no reordering or pacing applied; `rumble`'s own STEP 6b is confirmed as the right place for
  this. **`rumble/planning/PLAN.md` should be corrected to reflect the jitter buffer living in STEP 6b,
  not STEP 6a** — flagged here since this repo has no access to edit that file.
- **TCP `UDPTunnel` fallback is not wired transparently into `VoiceSession`.** Same reasoning as
  STEP_8's decision not to fold UDP into `Connection`: `Connection<S>` owns its TCP stream exclusively
  behind `&mut self`, with no split-ownership mechanism for a second, concurrently-running task to
  interleave `UDPTunnel` writes/reads through it alongside the caller's own control-channel use. Since
  `VoiceSession::encode_*`/`decode_packet` already operate on plain bytes regardless of origin, a
  caller *can* drive the tunnel fallback manually — extract `Message::UdpTunnel`'s payload from
  `Connection::next_event()` and feed it to `decode_packet` directly, and wrap `encode_audio_frame`'s
  output in a `MessageType::UdpTunnel` frame via the raw `tcp`/`message` layer (not
  `Connection::send_raw`, since `UdpTunnel`'s payload isn't a `prost::Message` — see
  `message::Message::UdpTunnel`'s docs, STEP_3.md's DEV-30) — just with no ready-made convenience for
  it. Revisit if/when `Connection` itself grows split-ownership (out of this step's scope).
- **Legacy-format *sending*.** `encode_audio_frame`/`encode_ping` only produce the modern protobuf
  format; calling them on a session negotiated as `WireFormat::Legacy` returns
  `VoiceSessionError::LegacySendingNotSupported`. A from-scratch client has little real reason to speak
  the legacy format outbound to a server old enough to require it — unlike *decoding* received legacy
  traffic, which this step does support, since a modern client may still need to interoperate with an
  old server's relayed audio from other legacy-only clients.
- **STEP 9's original PORTING.md framing** — "a minimal CLI conformance client... the Rust equivalent
  of `libmumble/examples/ExampleClient`" (§12) — was **not** built this step; see "Deviations".

## Original-source references
- `mumble/src/MumbleProtocol.h`, `mumble/src/MumbleProtocol.cpp` (`UDPDecoder<role>::decode`, read in
  full) — the real, current upstream UDP dispatch algorithm (persistent per-connection mode by
  negotiated version, not per-packet content-sniffing for the Audio-vs-legacy-voice case).
  `PROTOBUF_INTRODUCTION_VERSION`.
- `mumble/src/mumble/Messages.cpp:1075-1099` (`MainWindow::msgCryptSetup`) and
  `mumble/src/murmur/Messages.cpp:2116-2133` (`Server::msgCryptSetup`) — both sides of the three
  `CryptSetup` shapes, read directly rather than relying on PORTING.md's client-only paraphrase.
- `mumble/src/crypto/CryptStateOCB2.cpp:86-91` (`setDecryptIV`) — confirmed a plain nonce memcpy, no
  other state touched.
- `mumble/src/crypto/CryptState.h:21` — confirmed upstream's real `CryptState` does track a `resync`
  counter (unlike the `libmumble` fork example this port otherwise mirrors).
- `mumble/src/murmur/Server.cpp:1516-1527` (`Server::encrypted()`) — confirmed the server sends its own
  `Version` unprompted, immediately after the TLS handshake.
- `proto/MumbleUDP.proto` (`Audio`, `Ping` — both proto3, read again for exact field semantics:
  `sender_session`'s client-omits/server-fills convention, `Header::Target` vs `Header::Context`).

## C++ → Rust mapping
| C++ element | Rust counterpart | Crate/module |
|---|---|---|
| `UDPDecoder<role>::decode` (`MumbleProtocol.cpp:607-668`) | `VoiceSession::decode_plaintext` + `decode_legacy_format` | `mumble-client::voice` |
| `MainWindow::msgCryptSetup` / `Server::msgCryptSetup` (`Messages.cpp`, both repos) | `classify_crypt_setup`, `VoiceSession::apply_crypt_setup_update` | `mumble-client::voice` |
| `CryptStateOCB2::setDecryptIV` | `VoiceCryptState::apply_decrypt_iv_resync` | `mumble-client::voice_crypto` |
| `CryptState::m_statsLocal.resync` (`CryptState.h:21`) | `VoiceCryptState::resync()` | `mumble-client::voice_crypto` |
| `ServerHandler`'s empty-`CryptSetup`/`client_nonce`-reply sends (`ServerHandler.cpp`, `Messages.cpp:1096-1098`) | `build_resync_request`, `build_decrypt_iv_reply` | `mumble-client::voice` |
| `Server::encrypted()`'s unprompted `Version` send (`murmur/Server.cpp:1516-1527`) | `handshake::HandshakeOutcome::server_version` | `mumble-client::handshake` |

## Tasks
- [x] Read `mumble/src/MumbleProtocol.{h,cpp}` directly to resolve the real (non-fork) UDP dispatch
      algorithm, rather than assuming PORTING.md §5.1's per-packet framing applied unchanged.
- [x] Read both `Messages.cpp` handlers (client- and server-side) to fully resolve §6.1 point 4's three
      `CryptSetup` shapes.
- [x] `voice_crypto::VoiceCryptState`: `resync` counter, `encrypt_iv()`, `apply_decrypt_iv_resync`.
- [x] `handshake::HandshakeOutcome::server_version`, captured in `perform_handshake`'s read loop.
- [x] `mumble-client::voice`: `WireFormat`, `wire_format_for`, `CryptSetupUpdate`,
      `classify_crypt_setup`, `build_resync_request`, `build_decrypt_iv_reply`, `VoiceSessionError`,
      `VoiceEvent`, `VoiceSession`.
- [x] Wire `pub mod voice;` into `mumble-client`'s `src/lib.rs`.
- [x] Unit tests (see "Included") — 14 new in `voice` (12 without the `legacy-udp` feature), 2 new in
      `handshake`, 1 new in `voice_crypto`. 93 tests passing workspace-wide (82 in `mumble-client`, 11
      in `mumble-crypto`).
- [x] `cargo build --workspace`, `cargo test --workspace`, `cargo clippy --workspace --all-targets`
      clean under default, `--no-default-features`, `--no-default-features --features rustls`,
      `--no-default-features --features legacy-udp`, and `--all-features`.
- [x] Confirmed no new crates.io dependency was needed (the transport-agnostic design keeps
      `tokio`'s `net` feature out of this crate's main `[dependencies]` entirely).

## Deviations from the spec
- **[DEV-31] UDP wire-format mode is a persistent per-`VoiceSession` decision, not per-packet
  content-sniffing**, despite PORTING.md §5.1's own framing ("Negotiation/detection is per-packet, not
  a persistent mode"). That framing describes `libmumble`'s own low-level `Peer.cpp` heuristic, which
  has no access to a negotiated protocol version at all and so has no better option. Reading the
  *real*, current upstream desktop client's actual dispatcher
  (`mumble/src/MumbleProtocol.cpp::UDPDecoder<role>::decode`) directly showed it picks its mode from
  `this->getProtocolVersion() < PROTOBUF_INTRODUCTION_VERSION`, a persistent per-connection setting,
  falling back to per-packet sniffing only for one specific carve-out (a protobuf-tagged `Ping` can
  arrive even before version negotiation settles) — which this port replicates exactly. This matters
  because the two non-ping formats are **not** reliably distinguishable from framing alone: a legacy
  `VoiceCELTAlpha`-tagged packet with `target_or_context` 0 or 1 produces the identical header byte (0
  or 1) as the modern format's `Audio`/`Ping` type tag — per-packet sniffing for that case would be
  genuinely ambiguous, not just inconvenient. Since this port has full version-negotiation information
  available (unlike `libmumble`), following the better-founded real-client design was the correct call,
  not a case for reproducing the fork's necessarily-weaker fallback.
- **[DEV-32] STEP 9's actual deliverable is `voice::VoiceSession`, not PORTING.md §12's literal "a
  minimal CLI conformance client."** The master roadmap's step 9 envisioned an in-repo example
  (`libmumble/examples/ExampleClient`'s Rust equivalent) as the natural place to assemble the full voice
  path against a real server. In practice, the concrete need that arrived first was a downstream
  library consumer (`rumble`) needing the assembled API itself, not another in-repo example — exactly
  the scenario STEP_8.md's own "Notes" anticipated ("the first concrete caller need that could justify
  whether a higher-level 'voice session' convenience type is worth adding"). The CLI-conformance-client
  deliverable itself remains not-yet-built and is still a reasonable thing to do later, but doesn't need
  to happen before `rumble` can consume this API.
- Not a deviation, but confirmed directly rather than assumed: `libmumble`'s own fork example (`User`
  class, this port's primary reference for `voice_crypto`) has no `resync` counter at all, since it
  never implements the resync-request flow — but upstream's *real* `CryptState` does track one
  (`CryptState.h:21`). Added to `VoiceCryptState` now that the resync flow is actually wired up, not a
  correction to STEP_6's original work (which was faithful to its own narrower scope at the time).

## Acceptance criteria
- [x] `classify_crypt_setup` correctly identifies all three `CryptSetup` shapes and rejects a
      wrong-length field with a specific error (not a panic or silent truncation).
- [x] `VoiceSession::new` succeeds only given the initial-key-exchange shape; a resync or
      unexpected-shape `CryptSetup` is rejected with a distinct error.
- [x] `wire_format_for` matches upstream's `PROTOBUF_INTRODUCTION_VERSION` threshold exactly (`1.5.0`
      and above → `Protobuf`; below → `Legacy`; unknown → `Protobuf`).
- [x] A protobuf `Audio` frame and a `Ping` both round-trip end to end (encode → OCB2-encrypt →
      OCB2-decrypt → dispatch → Opus-decode where applicable) correctly, including over a **real**
      loopback `UdpSocket`, not just in-memory buffers.
- [x] A legacy-framed Opus voice packet round-trips through a session negotiated as `WireFormat::
      Legacy`; a legacy CELT-tagged packet is surfaced as `VoiceEvent::UnsupportedLegacyCodec`
      (sender/frame identified) rather than erroring or silently dropping.
- [x] `encode_audio_frame`/`encode_ping` reject a `WireFormat::Legacy` session with a specific error
      rather than producing a malformed packet.
- [x] `cargo build --workspace`, `cargo test --workspace`, `cargo clippy --workspace --all-targets`
      all clean across the full feature-combination matrix.

## Notes / open questions carried forward
- **[Post-hoc addition] `VoiceSession::set_encoder_bitrate`/`set_encoder_preset`.** Raised via an
  explicit `/grill-me` session after `rumble`'s STEP 7.2 (`rumble/planning/PLAN.md`) added quality/
  latency presets and found no way to reach an already-constructed `VoiceSession`'s `Encoder` — every
  other STEP 7.1/7.2 voice option hot-applies through `VoicePath::update_options`, but bitrate/preset
  only ever took effect on the *next* connection (`VoiceSession::new`), a real, reported downstream
  gap, not a speculative one. `Encoder` and `VoiceCryptState` are separate, independently-lived fields
  (already true since this step's own original design — see "Included" above); exposing narrow
  pass-throughs onto `encoder` alone cannot touch `crypt`'s OCB2 state or encrypt IV/nonce sequencing,
  confirmed by a new test (`encoder_bitrate_and_preset_change_mid_session_without_disturbing_crypt_state`).
  Two narrow methods were added rather than one raw `encoder_mut(&mut self) -> &mut Encoder` accessor,
  matching this same file's own precedent (`VoiceCryptState` mutation always goes through narrow
  domain methods like `apply_crypt_setup_update`, never a raw `crypt_mut()`) over `Connection`'s
  separate "raw escape hatch" precedent (`send_raw`/`into_inner`) — a real, user-made tradeoff call,
  not an obvious one either way. **Does not close the whole gap**: `rumble`'s quality/latency presets
  each pair a bitrate with an Opus frame duration (packet size), and the frame-duration half is not
  addressed here at all — it drives `rumble`'s own `VoicePath::packet_samples`/`frame_number_step`
  bookkeeping (fixed at `VoicePath::start` time), which has no equivalent field on `VoiceSession` to
  begin with. Hot-applying frame duration, if ever wanted, is a `rumble`-side redesign of that
  bookkeeping, not a further `librumble` accessor.
- **`rumble/planning/PLAN.md` needs a correction this repo can't make**: the jitter buffer belongs in
  STEP 6b (mixing/playback via `cpal`), not STEP 6a (framing/crypto, this step) — flag this to whoever
  owns that file.
- The failure-count/cooldown policy for *when* to send `build_resync_request` (upstream: 5 failed UDP
  decrypts within 5s of the last request) is entirely `rumble`'s responsibility now — this step only
  provides the message builders, consistent with `ping.rs`'s own precedent for not baking timer-driven
  policy into this library.
- `UdpFallbackPolicy::udp_confirmed` (§5.1, STEP_5) should presumably flip to `true` once a caller
  receives *any* `VoiceEvent::Ping` reply over a real UDP socket — wiring that policy update is the
  caller's job (`VoiceSession` doesn't know which transport delivered a given packet), same reasoning
  as the TCP-tunnel-fallback exclusion above.
- §12's original step 9 (a minimal CLI conformance client) and step 10 (optional server logic) remain
  the next not-yet-started roadmap items, in that order.
