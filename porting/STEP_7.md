# STEP_7: Opus

## Status
DONE

## Goal
Wrap the Opus codec per §9, exposing encode/decode on byte buffers directly compatible with STEP_5's
`Audio` message payloads (`mumble_proto::udp::Audio.opus_data`), per the master roadmap's step 7
(`libmumble/porting/PORTING.md` §12).

## Master spec
See STEP_1.md's "Master spec" note — `libmumble/porting/PORTING.md` stays read-only; this repo owns
only its own execution logs. Relevant section: §9 (Opus codec, in full — wrapping surface, recommended
crate, and the explicit instruction to verify CTL coverage before committing to a crate rather than
trusting the doc's tentative naming).

## Prerequisites
STEP_5 (`mumble_proto::udp::Audio`'s `opus_data: Vec<u8>` field this step's byte buffers slot into).

## Scope

### Included
- **Dependency choice, verified rather than assumed** (§9 explicitly calls for this): `audiopus`
  (PORTING.md's tentatively-named crate, 0.2.0 stable / 0.3.0-rc.0 pre-release) has had no release
  since 2021, and — checked directly by reading its source — its `Decoder`'s CTL-passthrough methods
  (`decoder_ctl_request`/`set_decoder_ctl_request`) are private, with no public accessor to the raw
  `*mut OpusDecoder` pointer either, meaning `OPUS_GET_IN_DTX` (which the fork's `Opus::inDTX()` uses
  on *both* encoder and decoder) is simply unreachable through `audiopus`'s `Decoder` at all. `opus`
  (crates.io name `opus`, `SpaceManiac/opus-rs`, last released 2026-01-03) wraps the same underlying
  `audiopus_sys` → libopus FFI layer, is materially more current, and exposes a symmetric
  `generic_ctls!` set (including `get_in_dtx`) on *both* its `Encoder` and `Decoder`, plus full
  packet-introspection coverage (`opus::packet::{get_nb_channels, get_nb_frames, get_nb_samples,
  get_samples_per_frame}`) — a strict superset of what the fork's wrapping surface needs. User chose
  `opus 0.3.1` over `audiopus` after this comparison was presented.
- `mumble-client::codec`: `Encoder`/`Decoder` wrapping `opus::{Encoder, Decoder}`, `Preset` (mirrors
  `Opus::Encoder::Preset` minus the fork's `Unknown` sentinel — `opus::Application::from_raw` already
  models an unrecognized CTL value as `Err`, a cleaner fit than a fake stored variant), `Bitrate` (an
  enum mirroring `opus::Bitrate`, replacing the fork's `uint32_t` `0`-means-auto/`UINT32_MAX`-means-max
  overloaded-sentinel convention — an idiomatic-Rust improvement §10 explicitly invites), `OpusError`.
- Full CTL/introspection parity with the fork's wrapping surface: `channels`/`sample_rate`, `reset`,
  `encode_float`/`encode_i16` (encoder), `decode_float`/`decode_i16` with an FEC flag and
  empty-packet-means-loss-concealment (decoder), `preset`/`set_preset`, `bitrate`/`set_bitrate`,
  `uses_vbr`/`toggle_vbr` (encoder-only, matching the fork), `in_dtx` (both), `uses_phase_inversion`/
  `toggle_phase_inversion` (both, with the fork's negative-CTL-to-positive-API sense flip preserved),
  `packet_samples` (decoder), and the four static packet-introspection free functions.
- Deliberately *no* Audio-message-specific bridging function: `Audio.opus_data`'s `Vec<u8>`/`&[u8]`
  shape already matches `encode_*`/`decode_*`'s byte buffers directly, so a caller passes
  `audio.opus_data.as_slice()` / builds `Audio { opus_data: encoded, .. }` without any adapter needed.
- Unit tests: mono `f32` and stereo `i16` encode→decode round trips producing the expected sample
  count, empty-packet packet-loss-concealment decode, invalid-channel-count rejection, preset/bitrate/
  VBR/phase-inversion get-set round trips, and packet-introspection functions matching a real encoded
  frame both via the static helpers and via the decoder's own `packet_samples`.

### Excluded (deferred)
- Wiring `codec::{Encoder, Decoder}` into an actual audio pipeline (device I/O, jitter buffering,
  resampling, or connecting encoded/decoded bytes to STEP_6's `VoiceCryptState`/STEP_5's `udp::Audio`
  end to end). This step wraps the codec; assembling it with the rest of the port into a running
  voice path is STEP 8's job (§10, final client API), same reasoning as STEP_5's and STEP_6's own
  "Excluded" sections for not building a premature partial pipeline ahead of the event-stream design.
- `usize`-vs-`i32` frame-size validation beyond what libopus itself already rejects (e.g. explicit
  20ms-frame-size checking). The fork's own wrapper doesn't validate this either — it's libopus's
  `opus_encode*`/`opus_decode*` that reject bad frame sizes via their own error codes, which surface
  through `OpusError::Opus` unchanged.
- Multistream/repacketizer support (`opus::multistream`/`opus::repacketizer` modules exist in the
  `opus` crate but have no counterpart anywhere in the fork's `Opus` wrapping surface, §9) — out of
  scope, not named by PORTING.md at all.
- Resolving §9's `⚠️ TO VERIFY` about `OpusBase`'s custom `new std::byte[...]`-based allocation
  (`Opus.cpp:308-318`, avoiding `opus_encoder_create`/`opus_decoder_create`'s all-in-one alloc+init in
  favor of `opus_*_get_size` + a separate explicit `init` call). Read directly and confirmed:
  purely an internal allocation-strategy choice with no wire/behavioral consequence — `opus::Encoder::
  new`/`Decoder::new` use the standard `opus_encoder_create`/`opus_decoder_create` one-step API
  instead, exactly as PORTING.md predicted would be "very unlikely to be relevant to the Rust port."

## Original-source references
- `libmumble/include/mumble/Opus.hpp`, `libmumble/src/Opus.cpp` (full files read directly) — the
  wrapping surface: `Opus`/`Opus::Encoder`/`Opus::Decoder`, `OpusBase<T>`, `interpretLibCode`,
  `toApplication`/`toPreset`.
- `~/.cargo/registry/src/.../audiopus-0.3.0-rc.0/src/coder/{encoder,decoder}.rs` (read directly) — the
  private-CTL-passthrough gap on `Decoder` that ruled this crate out.
- `~/.cargo/registry/src/.../opus-0.3.1/src/lib.rs` (read directly) — confirmed `generic_ctls!`
  instantiated symmetrically for both `Encoder` and `Decoder`, and the `packet` module's free
  functions.

## C++ → Rust mapping
| C++ element | Rust counterpart | Crate/module |
|---|---|---|
| `Opus::Encoder`/`Opus::Decoder` (`Opus.hpp:42-109`) | `codec::Encoder`/`codec::Decoder` | `mumble-client::codec` |
| `Encoder::Preset` (`Opus.hpp:74`) | `codec::Preset` (no `Unknown` variant) | `mumble-client::codec` |
| `Encoder::setBitrate(uint32_t)`'s 0/`UINT32_MAX` sentinels (`Opus.cpp:241-252`) | `codec::Bitrate` enum | `mumble-client::codec` |
| `Code`/`interpretLibCode` (Opus-specific errors, `Opus.cpp:39-57`) | `codec::OpusError` | `mumble-client::codec` |
| `Opus::packetChannels`/`packetFrames`/`packetSamples`/`packetSamplesPerFrame` (`Opus.hpp:36-39`) | `codec::packet_channels`/`packet_frames`/`packet_samples`/`packet_samples_per_frame` | `mumble-client::codec` |
| `OpusBase<T>::get`/`set` generic CTL passthrough (`Opus.cpp:324-346`) | `opus::Encoder`/`Decoder`'s named CTL methods (via the `opus` crate directly) | `mumble-client::codec` (delegated) |

## Tasks
- [x] Compare `audiopus` (PORTING.md's tentative name) against `opus` by reading both crates' source
      directly; get explicit user sign-off on `opus = "0.3.1"` given the concrete finding (§9's own
      "not yet confirmed" CTL-coverage caveat, resolved here).
- [x] `mumble-client::codec`: `Encoder`, `Decoder`, `Preset`, `Bitrate`, `OpusError`, the four static
      packet-introspection functions.
- [x] Wire `pub mod codec;` into `mumble-client`'s `src/lib.rs`.
- [x] Unit tests (see "Included" above) — 10 passing in `mumble-client::codec` (69 total across the
      workspace: 58 in `mumble-client`, 11 in `mumble-crypto`).
- [x] `cargo build --workspace`, `cargo test --workspace`, `cargo clippy --workspace --all-targets`
      clean; also re-verified the existing feature-combination matrix
      (`--no-default-features --lib --tests`) and the `live_compat` example still build.
- [x] Confirmed the build actually links against this machine's system libopus 1.6 via `pkg-config`
      (no `cmake` invocation needed here); noted the fallback build-tool requirement (`cmake` + a C
      compiler, via `audiopus_sys`'s vendored-libopus path) for machines without a system libopus —
      same category of native-build-tool trade-off already accepted for `aws-lc-rs` in STEP_4.

## Deviations from the spec
- **[DEV-25] `opus` (SpaceManiac/opus-rs), not `audiopus`, is the Opus binding crate.** PORTING.md §9
  names `audiopus` as the recommended approach but explicitly flags CTL coverage as "not yet
  confirmed" and tells whoever executes this step to verify before committing. Verification found a
  concrete, disqualifying gap (`audiopus`'s `Decoder` cannot reach `OPUS_GET_IN_DTX` at all — no public
  CTL escape hatch, no public raw-pointer accessor) plus a five-year-stale release history. `opus`
  0.3.1 wraps the identical underlying `audiopus_sys` FFI layer (same native-build-tool profile: system
  libopus via `pkg-config`, or vendored-and-built via `cmake` as a fallback) and covers the fork's full
  wrapping surface symmetrically on both encoder and decoder. This is exactly the kind of
  doc-recommendation re-verification STEP_4 was already told to do for `rustls`'s exact API, now
  extended to STEP_7's crate *choice* itself, not just its API surface.
- **[DEV-26] `Preset` drops the fork's `Unknown` variant; `Bitrate` replaces two overloaded `uint32_t`
  sentinel values with a proper enum.** Both are idiomatic-Rust redesign choices explicitly invited by
  §10 ("this is a redesign, not a translation") rather than literal translations of the fork's C++
  conventions — `opus::Application::from_raw`/`opus::Bitrate::from_raw` already model these more
  cleanly than the fork's own approach, so this port follows their lead instead of re-introducing the
  C++-shaped awkwardness on top.
- Not a deviation, but confirmed directly rather than left open: §9's `⚠️ TO VERIFY` about the fork's
  custom `OpusBase` allocation strategy (get-size-then-manually-allocate instead of
  `opus_{en,de}coder_create`'s all-in-one call) is purely an internal C++ implementation detail with no
  wire or behavioral consequence — `opus::Encoder::new`/`Decoder::new` use the standard one-step
  create API, exactly as PORTING.md itself predicted "very unlikely to be relevant."

## Acceptance criteria
- [x] A mono `f32` PCM frame and a stereo `i16` PCM frame both encode then decode back to the correct
      sample count (48kHz, 20ms frame — Mumble's standard framing).
- [x] Decoding an empty packet (Opus's packet-loss-concealment convention) produces a full frame's
      worth of samples rather than an error.
- [x] `Encoder::new`/`Decoder::new` reject channel counts other than 1 or 2 with a specific error
      variant, not a panic or a libopus-level error surfaced without context.
- [x] `preset`/`bitrate`/`uses_vbr`/`uses_phase_inversion` all round-trip through their respective
      setters (with `Bitrate::Max`'s libopus-resolves-it-to-a-concrete-number behavior on read-back
      explicitly verified, not assumed).
- [x] The four static packet-introspection functions, and the decoder's own `packet_samples`, agree
      with each other on a real encoded frame's channel count, frame count, and sample count.
- [x] `cargo build --workspace`, `cargo test --workspace`, `cargo clippy --workspace --all-targets` all
      clean.

## Notes / open questions carried forward
- `in_dtx()` is now implemented on *both* encoder and decoder (unlike what `audiopus` would have
  allowed) — worth remembering this was a real, concrete reason to prefer `opus` over `audiopus`, not
  a stylistic preference, if a future dependency audit ever questions why this port didn't follow
  PORTING.md's named suggestion literally.
- STEP 8 (client API surface) is next per §12's roadmap — the point at which `codec::{Encoder,
  Decoder}`, STEP_5's `udp`/`udp::legacy`, and STEP_6's `voice_crypto::VoiceCryptState` all actually get
  wired together into one running audio path, plus the handshake (STEP 3) and TLS (STEP 4) transport.
  Every prior step's "Excluded" section has been pointing here; this is where that debt gets paid off.
