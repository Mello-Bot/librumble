> Moved from the `near` repository (`docs/plans/WP-L01-librumble-bot-readiness.md` at `b6a213c`) on 2026-12-05: plans and decisions live in the repository they are about. Paths inside the text are the original ones in `near`; ADR numbers are kept as stable names.

# WP-L01 — librumble fixes for bot use

**Status:** Revision 3. Rev. 2 answered the adversary review (`WP-L01-librumble-bot-readiness.review.md`:
0 blockers, 3 majors, 13 minors, all accepted, see §10). Rev. 3 applies the owner's answers (§11): D2 changed (the
library tracks the server limits and rejects over-limit sends with a recoverable error), everything else accepted
as recommended, D13 deferred. Recorded in ADR-0012.
**Target repository:** `librumble` (branch `claude/tender-turing-yan0p4`, base `d3769ce`), crate `mumble-client`.
**Follow-up repository:** `rumble` (base `1d4619b`, pins librumble `d3769ce`): pin move, a small adaptation of the
send-error handling (D2), build verification only.
**Inputs:** ADR-0006 (Mumble stack), ADR-0007 (build, TLS, native deps), ADR-0011 (crate baseline),
`docs/analysis/mumble-bot-layer.md` (§1, §2, §4.1, Appendix A), `docs/analysis/dependency-audit.md` (opus rows, F6, F7).

## Citation conventions

| Prefix | Revision |
| --- | --- |
| `librumble/…` | `d3769ce` (paths relative to the repository root; `src/` means `crates/mumble-client/src/`) |
| `rumble/…` | `1d4619b` (`net/` means `crates/rumble/src/net/`) |
| `mumble@08ac9b7:…` | upstream `mumble-voip/mumble` at `08ac9b7ee87ad996eb7b4238bc57f160d0b01fce`, fetched and read for this plan |
| `mello-backend/…` | `f8091d9` |
| `pymumble@efc27cd:…` | `pymumble-typed` at the commit `mello-backend/pyproject.toml:32` pins |
| `opus-0.4.0/…`, `opusic-sys-0.7.7/…`, `tokio-1.53.1/…`, `rustls-0.23.42/…`, `tokio-rustls-0.26.4/…`, `bytes-1.12.1/…` | crates.io sources as unpacked by Cargo |

"Verified" means read in source or run in a scratch copy for this plan (see §2).

---

## 1. Scope and non-goals

### In scope (owner-decided, ADR-0006 / ADR-0011)

1. **Configurable incoming frame cap.** Replace the hard-coded 64 KiB cap (`src/tcp.rs:13-16`, enforced at
   `:138-140`) with an application-chosen limit whose default and ceiling are the upstream protocol maximum.
2. **Follow the server's announced limits for outgoing messages** (`ServerConfig.message_length`,
   `image_message_length`, `allow_html`), with the upstream semantics (§3.2). **The library tracks them itself**
   (client defaults until `ServerConfig`, then the full and every partial live `ServerConfig`, shared between split
   halves) and **rejects an over-limit send with a distinct, recoverable error** that writes nothing and leaves the
   connection usable (owner, D2 rev. 3). This changes the error type of the `send_*` methods (allowed by the owner).
3. **`opus` 0.3.1 → 0.4.0** (`opusic-sys`, vendored libopus), replacing `audiopus_sys`
   (RUSTSEC-2026-0150, CMake 4 breakage). May break librumble's API (ADR-0006 exception).
4. **rumble adaptation**: move rumble's pin to the resulting librumble revision and make rumble treat the
   recoverable send rejection as a message to the user, not a disconnect; verified at build level only.

### Mandatory hygiene (no owner decision: required by rules the agents already follow)

5. **Secret redaction in `Debug`** (LS): types holding a password, token or key get a hand-written `Debug`
   (rumble's `CLAUDE.md`, first code-style rule; near's privacy rule). At `d3769ce`, `Credentials`
   (`src/handshake.rs:71-76`), `HandshakeOutcome` (`:108`, through `crypt_setup`), `Message` (`src/message.rs:22`,
   through `CryptSetup` and `Authenticate`) and `CryptSetupUpdate` (`src/voice.rs:92-106`) derive it. Added types
   holding I/O buffers (`Connection`, `ConnectionReader`, `ConnectionWriter`) print lengths only.
6. **Integration check** (L13) after the parallel lanes are merged.

### Proposed in rev. 1-2, accepted by the owner (§11) unless noted

L0 rustfmt baseline · L4 dependency floors (includes an AWS-LC upgrade) · L5 cancel-safe reader · L6 buffered
writer · L7 read/write split · L8 TLS client-certificate hook · L9 `version_v1` · L10 voice receive (decoder
eviction, stereo decode as low priority, raw receive) · L11 pre-sync message log (**deferred**, not implemented in
this WP).

### Non-goals

- **No widening of supported servers** (owner decision): servers ≥ 1.5 only. Legacy (pre-1.5) audio *sending* stays
  unimplemented (`src/voice.rs:379-382`). L9 improves *detection* of older servers, it does not support them.
- **No bot layer in librumble**: no state cache, driver loop, timers, reconnect, awaitable commands or command
  correlation. librumble keeps its fire-and-forget rule (`librumble/porting/COMPAT_TESTING.md:35-48`); all of that is
  WP-B01 (`librumble-bot`). Nothing below spawns a task or owns a timer.
- No change to the TLS trust model (accept-any server certificate, `src/tls.rs:25-63`) and no second crypto
  provider (ADR-0007).
- No extended `PingStats`: it has public fields and rumble builds it by struct literal (`rumble/net/voice.rs:901`).
  Every TCP `Ping` overwrites the server's copy of the client's ping averages and packet counts
  (`mumble@08ac9b7:src/murmur/Messages.cpp:2134-2144`), so a caller that wants them right sends a complete
  `mumble_proto::tcp::Ping` through the existing `send_raw(MessageType::Ping, ..)`. That path is what WP-B01 uses for
  keepalive and barrier pings.
- No allocation-free `encode_audio_frame` (three allocations per sent frame, `src/voice.rs:384-395`): follow-up
  candidate for WP-B01's audio work.
- No rumble feature work beyond R1 (adopting the TLS hook, split halves): candidate follow-up WP-R01. R1 only makes
  rumble survive and display the recoverable send rejection.
- **No change to `mumble-proto`, `mumble-crypto`, `mumble-server`, except formatting-only changes from L0**
  (`mumble-crypto/src/lib.rs`, `mumble-proto/build.rs`, `mumble-server/src/lib.rs` have rustfmt diffs).
- Exact pinning of `opusic-sys` (ADR-0011, single maintainer) and a `deny.toml` licence allow-list belong to the
  consumers' manifests and lockfiles (near: WP-N01). librumble's lockfile is ignored by its consumers.

### Compatibility contract used in this plan

ADR-0006 says librumble is fixed "without breaking changes" except for the opus move. In this plan a change is
**non-breaking** when rumble at `1d4619b`, library *and* test targets, compiles unchanged against the changed
librumble. Every task below states whether it meets that bar. Two tasks change public types, both allowed by the
owner: L3 (opus, `OpusError`, D3-B), which does not break rumble, and L2b (D2 rev. 3: `send_*` return `SendError`,
`send_raw` requires `OutgoingMessage`), which rumble still compiles against but whose new non-fatal variant rumble
must handle to keep the connection open (R1). Changes to `Debug` output are not API changes. Every public item the
WP adds is a permanent commitment under ADR-0006/ADR-0012, so the added surface is kept to what WP-B01 needs (§4).

---

## 2. Evidence gathered for this plan

| Question | Finding | How |
| --- | --- | --- |
| Upstream absolute frame maximum | **`0x7fffff` = 8 388 607 bytes** (8 MiB − 1), both directions, in the `Connection` class shared by client and server. Incoming: `iPacketLength > 0x7fffff` → "Host tried to send huge packet", disconnect (`mumble@08ac9b7:src/Connection.cpp:146-150`); the check runs only after the whole payload is buffered (`:143-144`). Outgoing: `messageToNetwork` refuses `len > 0x7fffff` and the message is not sent (`:184-185`). | read |
| User-configurable incoming cap in the official client | **None exists.** The only user knobs near this area are pasted-image dimensions `iMaxImageWidth/Height = 1024` (`mumble@08ac9b7:src/mumble/Settings.h:528-530`). The incoming cap is the fixed constant above. The owner's "user/application-chosen maximum" is therefore a librumble-specific knob (D1). | read |
| Server defaults | `textmessagelength = 5000`, `imagemessagelength = 1048576` (`mumble@08ac9b7:src/murmur/Meta.cpp:105-106`), read from the ini (`:323-324`) and per-virtual-server config, where 0 falls back to the Meta default (`src/murmur/Server.cpp:551-565`). | read |
| How the server announces limits | `ServerConfig { allow_html, message_length, image_message_length, … }` right **after** `ServerSync` (`src/murmur/Messages.cpp:589` then `:624-630`), and again as a partial `ServerConfig` carrying only the changed field when an admin changes it live (`src/murmur/Server.cpp:551-565`, `sendAll`). | read |
| Client defaults before `ServerConfig` | `bAllowHTML = true`, `uiMessageLength = 5000`, `uiImageLength = 131072` (`src/mumble/MainWindow.cpp:3588-3590`, in `serverConnected`); each field overwritten only if present (`src/mumble/Messages.cpp:210-215`). The client does not pre-check text length; it uses `uiImageLength` only to recompress pasted images until they fit (`src/mumble/CustomElements.cpp:226`, `src/mumble/Log.cpp:612-640`). | read |
| Server enforcement | `Server::isTextAllowed` (`src/murmur/Server.cpp:2497-2556`), lengths in **UTF-16 code units** (`QString::length`), 0 = unlimited. Applied to `TextMessage.message` (`Messages.cpp:1667-1668`), `UserState.comment` (`:933-934`), `ChannelState.description` (`:1346-1347`); `UserState.texture` is checked in **bytes** against the image limit (`:942-945`). Rejection is `PermissionDenied{type: TextTooLong}`. Plain-text mode first runs `HTMLFilter::filter` (`src/HTMLFilter.cpp`: `simplified()` when there is no `<`, XML re-serialisation otherwise). | read |
| How servers close connections | Forced disconnects (kick, ban, oversized packet, timeout) use `QSslSocket::abort()` (`mumble@08ac9b7:src/Connection.cpp:224-225`): no TLS `close_notify`. rustls then reports `ErrorKind::UnexpectedEof` (`rustls-0.23.42/src/conn.rs:188-189,302`), passed through by tokio-rustls (`tokio-rustls-0.26.4/src/common/mod.rs:212-230`). The usual real-world close is therefore `Io(UnexpectedEof)` **at a frame boundary**. librumble at `d3769ce` maps any `UnexpectedEof` to `Event::Closed` (`src/connection.rs:82-84`). | read (review M3) |
| `tokio::io::split` lifetime | Both halves hold an `Arc` to the shared stream (`tokio-1.53.1/src/io/split.rs`): dropping one half closes nothing; the stream closes when both are dropped. The internal `std::sync::Mutex` is held for a single `poll_*` only. | read (review M3) |
| `BytesMut` growth | Reserving `min(remaining, 64 KiB)` per read for one maximum-size frame ends at a capacity of 16 MiB (2× the frame): `reserve` doubles a unique buffer (`bytes-1.12.1/src/bytes_mut.rs`). A payload split off with `split_to(..).freeze()` pins the whole allocation while the consumer keeps it. | scratch experiment (review m1) |
| opus 0.3.1 vs 0.4.0 | `src/lib.rs` is **identical except one line**: `extern crate audiopus_sys as ffi` → `extern crate opusic_sys as ffi`; the manifest swaps the dependency. librumble's `codec.rs` compiles unchanged. | `diff` of both crate sources |
| opus 0.4 build and tests | With `opus = "0.4.0"`: `codec` tests 14/14 pass (gnu), 15/15 on `x86_64-unknown-linux-musl`, test binary `static-pie linked`, `libopus.a` from the vendored CMake build. Lockfile delta: `-audiopus_sys 0.2.2`, `opus 0.3.1 → 0.4.0`, `+opusic-sys 0.7.7`. With opus 0.3.1 and the L4 floors, a musl test build failed to link (undefined `sqrt`, `log`, `cos` from `audiopus_sys`'s `libopus.a`); not investigated further, since L3 removes `audiopus_sys`. | scratch copy, `CARGO_BUILD_JOBS=2` |
| opusic-sys build | Default feature `bundled` → always builds vendored **libopus 1.6.1** with CMake and links it **static** (`opusic-sys-0.7.7/build.rs:240`); system libopus and `pkg-config` are never consulted; `cmake_minimum_required(VERSION 3.16)` (`opus/CMakeLists.txt:1`), so the CMake 4 policy workaround of ADR-0007 is not needed. Uses Ninja if present. | read |
| L4 floors pull an AWS-LC upgrade | `rustls 0.23.46` needs a newer `aws-lc-rs`. `cargo update -p opus -p rustls -p tokio -p rustls-webpki -p aws-lc-rs` gives: `aws-lc-rs 1.17.3 → 1.19.0`, **`aws-lc-sys 0.43.0 → 0.47.0`**, `rustls 0.23.42 → 0.23.46`, `rustls-webpki 0.103.13 → 0.103.16`, `tokio 1.53.1 → 1.54.1` (plus the opus delta). With that lock, **all 87 `mumble-client` lib tests pass on `x86_64-unknown-linux-musl`**, binary `static-pie linked`, AWS-LC built with the `cc` builder ("Building with: CC", no CMake invocation for AWS-LC). | scratch copy (review M1) |
| Mono decoder fed a stereo packet | Correct **downmix**: L = sine, R = silence → mono RMS 4276 = ½ of left RMS 8553. Not an error, not garbage (contrary to the remark in `rumble/net/voice.rs:1606-1616`). | scratch probe test |
| Upstream receive decoding | The upstream client always creates a **stereo** Opus decoder per speaker (`src/mumble/AudioOutputSpeech.cpp:81-84`). librumble decodes mono (`src/voice.rs:485-492`). Mello decodes with `CHANNELS` from pymumble (stereo) and drops the decoder on user removal (`mello-backend/mello/backend/clients/mumble/client.py:236-249,291-293`), but receiving is switched off (`client.py:121`). | read |
| Version fields | Upstream sets both `version_v1` and `version_v2` (`src/ProtoUtils.cpp:20-23`), reads v2 and falls back to v1 (`:10-18`); v1 layout and clamping in `src/Version.h:85-111`. pymumble sends both and reads v2 then v1 (`pymumble@efc27cd:src/pymumble_typed/network/control.py:93-98`, `mumble.py:373-377`). librumble sends v2 only (`src/handshake.rs:78-89`) and reads v2 only (`src/voice.rs:77-84`). | read |
| Pre-sync burst | The whole burst up to `ServerSync` is produced inside one synchronous `Server::msgAuthenticate` (`src/murmur/Messages.cpp:171-589`), so other clients' events cannot interleave before `ServerSync`. What librumble drops (`src/handshake.rs:190`) is limited to `CodecVersion` (`Messages.cpp:395-402`), the `PermissionQuery` of the entry channel, and a warning `TextMessage` sent when the server has Opus disabled and fakes CELT support (`:404-409`; librumble always announces Opus without CELT, `src/handshake.rs:91-100`). | read (review m4) |
| tokio cancel safety | `AsyncReadExt::read_buf` is cancel-safe: "no data was read" if cancelled (`tokio-1.53.1/src/io/util/async_read_ext.rs:216-220`). `write_all_buf` advances the buffer by what was written before cancellation (`async_write_ext.rs:292-301`). | read |
| Session ids | Returned to a pool and reused (`mumble@08ac9b7:src/murmur/Server.cpp:1503,1748`). | read |
| librumble quality-gate baseline | `cargo clippy -p mumble-client --all-targets -- -D warnings`: clean (rustc 1.97). **`cargo fmt --check`: 159 diffs** with default rustfmt; 39 with `max_width = 120` + `use_small_heuristics = "Max"`; 31 with `max_width = 130` (review m5); no config matches exactly (no `rustfmt.toml`). | scratch copy |
| `cargo-deny` | Not installed in this container (`~/.cargo/bin`); approved as a dev tool by ADR-0011. | `ls` |
| rumble build prerequisites | rumble is one crate; `cpal → alsa → alsa-sys` runs `pkg-config --libs alsa` in its build script (`alsa-sys-0.4.0/build.rs`), which fails without `alsa.pc`. A previous build attempt in `rumble/target` stopped there: `alsa-sys` is the only build script without output. Other Linux native build scripts (`aws-lc-sys`, `freetype-sys`, `yeslogic-fontconfig-sys`, `wayland-sys`, `inotify-sys`) completed; `clang-sys` is not in the Linux graph (`cargo tree --offline -i clang-sys`). `apt-get download libasound2-dev` works in this container (1.2.11-1ubuntu0.3). | read, `apt-get download` into scratch |
| rumble's exposure to API changes | rumble builds `HandshakeOutcome` by full struct literal without `..Default::default()` in three tests (`rumble/net/voice.rs:1015,1082,1630`): **any added field breaks rumble's test build**. It builds `Credentials` by literal (`bridge.rs:671,1256`). It matches `VoiceEvent` variants with `..` (`voice.rs:864-872`, `:1045-1119`). It uses `OpusError` only as a type with `Display` (`voice.rs:294,303`). It never names `opus::*`, `FramingError` variants or `MessageError` variants. It treats **every** `Connection::send_*` error as fatal and disconnects (`rumble/net/bridge.rs:1199-1200`). It uses `tcp::read_frame`/`write_frame`/`message::write_message` as a fake server in tests (`bridge.rs:1318-1349` and others). | grep |

---

## 3. Design

### 3.1 Module layout after the WP

```
crates/mumble-client/src/
  tcp.rs         FrameLimit, PROTOCOL_MAX_PAYLOAD_LEN, read_frame, write_frame (pub, protocol max)   (L1)
                 FrameReader (pub(crate), cancel-safe, buffered)                                   (L1+L5)
  message.rs     read_message, write_message (pub); decode_frame, encode_frame_into (pub(crate));  (L1, L6)
                 hand-written Debug for Message                                                    (LS)
  handshake.rs   perform_handshake (pub, unchanged); buffered handshake (pub(crate));              (L5)
                 to/from_legacy_version, negotiated_version (L9); Debug for Credentials/Outcome    (LS)
  connection.rs  Connection, ConnectionOptions, ConnectionReader, ConnectionWriter, SendError,      (L1+L5, L6, L7, L2b)
                 shared limit tracking (Arc<Mutex<ServerTextLimits>>)
  limits.rs      ServerTextLimits, LimitExceeded, OutgoingMessage trait                            (L2, added module)
  tls.rs         client_config_with_client_auth, connect_with_config (verifier stays private)      (L8)
  codec.rs       OpusError decoupled from opus::Error                                               (L3, D3)
  voice.rs       Debug for CryptSetupUpdate (LS); DecodeChannels, RawVoiceEvent, forget_sender,    (L10)
                 decode_packet_raw
```

No new crate, no new dependency, no new tokio feature (`io-util` already provides `split`, `read_buf`,
`write_all_buf`). `zeroize` is already a direct dependency (`crates/mumble-client/Cargo.toml:20`).

### 3.2 Frame limit and outgoing text limits (in scope)

**Incoming.** The default limit is the protocol maximum `0x7fffff`, matching what every upstream peer can send
(`Connection.cpp:184`). An application may choose a lower limit (memory hardening for a process with many
connections), down to a floor of 64 KiB (`FrameLimit::MIN`, the cap librumble used at `d3769ce`, which real servers
completed handshakes under, `librumble/porting/COMPAT_TESTING.md` phase 1). A limit outside `64 KiB..=0x7fffff` is a
programming error rejected at construction (`FrameLimitError`). Unlike upstream, librumble rejects at the header,
before buffering the payload. An application that lowers the limit below what the server relays (other users' image
messages up to `image_message_length` UTF-16 units, roughly the same in bytes for base64 images; textures up to that
many bytes) gets `PayloadTooLarge` and loses the connection; the docs say so. The incoming limit is **not** derived
from `ServerConfig` (owner remark on D1): the server announces text limits in UTF-16 units, not a frame size, and with
the default limit every frame the server can relay fits. `server_limits()` (§3.2.1) lets an application that lowered
the limit compare it with what the server announced.

**Where the limit lives.** Only on the buffered path: `ConnectionOptions`/`Connection`/`ConnectionReader`. The public
free functions `tcp::read_frame`, `message::read_message` and `handshake::perform_handshake` keep their signatures and
use the protocol maximum (review m8: no `*_limited` variants). Their payload buffer grows as bytes arrive
(`AsyncReadExt::take(size).read_to_end` into a `Vec` starting at `min(size, 64 KiB)`), so a 6-byte header no longer
allocates and zero-fills up to 8 MiB up front (`src/tcp.rs:142`; review m2). If D7 is rejected, the limit is applied
to `Connection` through a `pub(crate)` exact-read helper instead (§5.2 L1).

**Outgoing frame cap.** `write_frame` (raw API) refuses a payload above `0x7fffff` with
`FramingError::PayloadTooLarge`, writing nothing (upstream `messageToNetwork` parity); every `send_*` refuses it with
the recoverable `SendError::Rejected(LimitExceeded::FrameTooLarge)`. This also removes the silent
`payload.len() as u32` truncation in `src/tcp.rs:157`.

**Outgoing text limits.** `ServerTextLimits` mirrors what the upstream client tracks, and its checks mirror
`Server::isTextAllowed`, **reporting only certain rejections**:

| Server state | Text | Result |
| --- | --- | --- |
| both limits 0 | any | Ok |
| `allow_html`, image limit ≠ 0 | `len16 > image` | `Err(MessageTooLong)` (server always rejects, `Server.cpp:2514-2516`) |
| `allow_html` | `len16 ≤ text` or text limit 0 | Ok |
| `allow_html` | `len16 > text`, no `<` | `Err(TextTooLong)` (`:2522-2524`) |
| `allow_html` | `len16 > text`, contains `<` | Ok: the server strips `<img src>` values through an XML round trip; replicating that needs an XML parser, so the server decides |
| `!allow_html`, no `<` | `simplified(text)` length > text limit | `Err(TextTooLong)` (`HTMLFilter.cpp`: `simplified()` path) |
| `!allow_html`, contains `<` | any | Ok (server decides) |
| texture | `bytes > image` (image ≠ 0) | `Err(TextureTooLarge)` (`Messages.cpp:942-945`) |

`len16` = `str::encode_utf16().count()`. `simplified()` follows Qt: trim, collapse each internal run of whitespace
to one space (`char::is_whitespace` is close enough to `QChar::isSpace`; the implementer documents the residual
difference). The checks never reject what the server would accept; a message they pass may still come back as
`PermissionDenied{TextTooLong}`.

#### 3.2.1 Tracking and enforcement inside the library (D2, changed in rev. 3 by the owner)

The owner rejected caller-side pre-checks: the library handles the case itself.

- **State.** Every `Connection` owns a `SharedLimits` (private newtype over
  `Arc<std::sync::Mutex<ServerTextLimits>>`). It starts at `ServerTextLimits::CLIENT_DEFAULT` (HTML allowed, 5000,
  131072: the upstream client's assumption until `ServerConfig`, `MainWindow.cpp:3588-3590`). `into_split` clones the
  `Arc` into both halves, so a `ServerConfig` read by the reader half applies to the writer half. The lock is held
  only for a field update or one check, never across an `.await`; poisoning cannot leave a torn value (the critical
  sections do not panic) and is recovered with `PoisonError::into_inner`. No lock-free alternative is needed: text
  sends are not a hot path, and a check-then-write race with a concurrent `ServerConfig` only means one message is
  judged by the limits announced a moment earlier (the server still enforces).
- **Updates.** Whenever the connection decodes a `Message::ServerConfig` (in `next_event` of `Connection` or
  `ConnectionReader`, and in the buffered handshake for a server that sends it before `ServerSync`), it calls
  `apply_server_config` **before** returning the event: only the fields present are overwritten, exactly like
  `mumble/Messages.cpp:210-215`, so the full config after `ServerSync` and every partial live update
  (`Server.cpp:551-565`) are covered. The event is still delivered to the caller unchanged.
- **Enforcement.** `send_text_message` and `send_raw` check the message against the current limits **before
  encoding**. `send_raw` gains the bound `M: OutgoingMessage`, a public trait (`limits.rs`) with a default no-op
  `check_limits` implemented by a macro for every `mumble_proto::tcp` message; `TextMessage` (message), `UserState`
  (comment, texture) and `ChannelState` (description) override it. Over-limit → `Err(SendError::Rejected(..))`,
  **nothing written, `out` and the stream untouched, connection fully usable**. Every `send_*` also returns
  `Rejected(FrameTooLarge)` for an encoded payload above `0x7fffff`. I/O and encoding failures are
  `SendError::Failed(MessageError)` and are fatal as before.
- **Error type.** `send_*` (on `Connection` and `ConnectionWriter`) return `Result<(), SendError>`;
  `SendError::is_fatal()` tells the two apart and is documented as the rule for callers: only `Failed` ends the
  connection. `next_event`, `flush_pending` and `shutdown` keep returning `connection::Error` (`MessageError`).
- **Introspection.** `server_limits(&self) -> ServerTextLimits` (a snapshot) on `Connection`, `ConnectionReader` and
  `ConnectionWriter`, so a caller can size or split a long message before sending instead of discovering the
  rejection afterwards (whether WP-B01 splits outgoing text is its own decision; Mello's Mumble `chunkify` parses
  *incoming* HTML, `mello-backend/mello/backend/clients/mumble/client.py:340`, it does not split outgoing text).
  `ServerTextLimits::check_text`/`check_texture` stay public for that purpose; `apply_server_config` stays public for
  users of the raw `read_message` path. Nothing else is needed public.
- **Pre-`ServerConfig` window.** Between `ServerSync` and the `ServerConfig` that follows it in the same burst
  (`murmur/Messages.cpp:589,624-630`) the stricter client defaults apply (image 131072 against the server default
  1048576), as the owner asked. A send issued in that window can be rejected locally although the server would take it;
  the rejection is recoverable and documented.

### 3.3 Reading pipeline (L1+L5)

```
 socket/TLS ──read_buf──► FrameReader.buf (BytesMut) ──try_decode──► Frame{type_id, payload: Bytes}
                           ▲  bytes survive a dropped future           │
                           └─ header checked against FrameLimit        ▼
                              as soon as 6 bytes are buffered      message::decode_frame ──► Message
```

- `read_buf` is cancel-safe, `try_decode` is synchronous and consumes only whole frames, so a `next_event()` future
  dropped by `select!` loses nothing (fixes Appendix A, rumble's `rumble/net/bridge.rs:834,990` loop, and
  `live_compat.rs`'s `timeout(next_event)` at `librumble/crates/mumble-client/examples/live_compat.rs:90`). The
  limit is checked on every `try_decode`, so lowering it while a frame is partly buffered applies to that frame too.
- **Memory bound (review m1).** While no header is buffered, reserve 8 KiB per read. Once a header passes the
  limit, reserve **exactly** the rest of that frame once (bounded by the limit), so no doubling occurs.
  Extraction: a payload up to 64 KiB is **copied** out (`Bytes::copy_from_slice`, then `advance`), so small frames
  (voice tunnel packets, state updates) never pin the read buffer. A larger payload is split off zero-copy
  (`split_to(..).freeze()`) and the buffer is then **replaced** by a fresh `BytesMut::with_capacity(8 KiB)` holding
  any bytes already read past that frame, so the large allocation is owned only by that payload. Peak per connection:
  `limit + 6 + one read (≤ 64 KiB)`, i.e. about 1× the limit, not 2×.
- `Connection::from_stream*` runs the handshake **through the same `FrameReader`**, so bytes read past `ServerSync`
  (e.g. `ServerConfig` arriving in the same TLS record) stay buffered for `next_event`. The public
  `handshake::perform_handshake` keeps exact reads because it hands the bare stream back to the caller and must not
  over-read. The shared handshake loop sits behind a private `MessageSource` trait (`async fn next_message(&mut self)`,
  stable since 1.75, MSRV 1.85; the review compiled the `Send`-from-generic-spawn case) with an exact-read and a
  buffered implementation.
- **EOF and close semantics (review M3).** `FrameReader::read_frame` returns `Ok(None)` when the transport reports a
  clean EOF (`read_buf` returns 0) with an empty buffer, `Err(Io(UnexpectedEof))` when a clean EOF cuts a frame, and
  passes through any transport error unchanged, including the `UnexpectedEof` rustls reports for a close without
  `close_notify` (the normal case for Murmur's `abort()`, §2). `Connection::next_event` and
  `ConnectionReader::next_event` map `Ok(None)` **and** every `Io(UnexpectedEof)` to `Event::Closed`, as at
  `d3769ce` (`src/connection.rs:82-84`; rumble relies on it, `rumble/net/bridge.rs:1543-1545`). Consumers should
  treat `Closed` as "the server ended the connection" whatever its TLS shape.

### 3.4 Writing pipeline (L6)

```
 send_*(msg) ── encode header+protobuf into out (BytesMut, reused) ──write_all_buf──► stream ──flush
```

- One buffer, one `write_all_buf`, one `flush` per message instead of two `write_all` and a flush
  (`src/tcp.rs:159-161`); `prost::Message::encode` writes straight into the buffer (no `encode_to_vec`,
  `src/message.rs:165`). After a write drains `out`, a capacity above 64 KiB is released (fresh 8 KiB buffer). Honours
  rumble's "reuse a scratch buffer in the hot path" rule (the TCP voice tunnel sends 50-100 frames/s).
- **Cancellation (reviews L6 / m3).** A dropped `send_*` future leaves its unwritten tail in `out`; the next `send_*`,
  `flush_pending()` or `shutdown()` writes it first, so the stream never carries a torn frame. Two consequences are
  documented on every `send_*`: a "cancelled" message may still be delivered (and executed by the server) later; and
  each further cancellation while the peer is slow adds one more frame to `out`. `pending_len()` exposes the backlog.
  The supported pattern is a writer that is never cancelled (WP-B01's writer task, rumble's select-arm bodies);
  `select!` around a send is allowed but its caller owns the backlog.
- The handshake's `Authenticate` (password, tokens) is encoded into a separate `zeroize::Zeroizing<Vec<u8>>` and
  written with `write_all`, never into the reused `out`, so the password does not linger in a buffer that lives as
  long as the connection (rumble rule on secret buffers).

### 3.5 Split halves, task boundaries, shutdown (L7)

librumble itself spawns nothing. The intended bot shape (WP-B01, `mumble-bot-layer.md` §4.2 D1):

```
                      ┌────────────── reader task ──────────────┐
 TlsStream ─split─┬─► │ ConnectionReader::next_event() loop      │──mpsc──► actor (state, limits, commands,
                  │   └──────────────────────────────────────────┘             VoiceSession in a voice task)
                  │   ┌────────────── writer task ──────────────┐             │
                  └─► │ ConnectionWriter::send_*()  ◄──mpsc──────┼─────────────┘
                      └──────────────────────────────────────────┘
```

- `Connection::into_split` uses `tokio::io::split` and moves the `FrameReader` (with buffered bytes) into the reader
  half and `out` (with any pending tail) into the writer half.
- Ownership: each half is an owned value, `Send` when `S: Send` (`TlsStream<TcpStream>` is). The only shared state
  inside librumble is the server-limit tracker (`Arc<std::sync::Mutex<ServerTextLimits>>`, §3.2.1), cloned into both
  halves; besides it, only `tokio::io::split`'s per-poll mutex.
- **Closing (review M3).** The underlying stream closes only when **both** halves are dropped: dropping one half
  closes nothing. A supervisor must therefore abort or drop both tasks when either ends (WP-B01 requirement,
  documented on `into_split`). `ConnectionWriter::shutdown()` and `Connection::shutdown()` first write any pending
  tail of `out`, then call `AsyncWriteExt::shutdown`, which for `TlsStream` sends `close_notify` and shuts the write
  side; the peer reads a clean EOF.
- **`VoiceSession` ownership (review m10).** `VoiceSession` needs `&mut self` for both encode and decode
  (`src/voice.rs:273-288`), and `CryptSetup` updates (`apply_crypt_setup_update`) touch the same crypto state.
  WP-B01 must give it a single owner, one voice task per client that receives UDP packets, tunnelled packets and
  `CryptSetup` updates over channels and runs the pacer. librumble does not change this.

### 3.6 TLS client certificate (L8)

rumble already presents its identity certificate by duplicating the private verifier
(`rumble/net/client_cert_tls.rs:1-86`, `with_client_auth_cert` at `:82`); Mello needs the same for its per-bot RSA
2048 certificates stored as PKCS#1 PEM (`mello-backend/mello/backend/clients/mumble/client.py:38-75`,
`TraditionalOpenSSL` at `:69`). Additive API, minimal surface (review m8): the verifier **stays private**; a config
builder takes a chain and a `PrivateKeyDer<'static>` (PKCS#1, PKCS#8 or SEC1; its `Debug` already elides the key,
`rustls-pki-types-1.15.1/src/lib.rs:355-361`) and always uses `aws-lc-rs` (ADR-0007); a `connect` variant takes a
shared `Arc<ClientConfig>` so a process builds one config per identity instead of one per connection
(`src/tls.rs:85`). librumble stores no key material. The rustls types in these signatures (`ClientConfig`,
`TlsStream`) are already in librumble's API through `client_config()`/`connect()`; `CertificateDer`/`PrivateKeyDer`
come from the stable 1.x `rustls-pki-types`.

### 3.7 Secret hygiene (LS)

| Type | `Debug` at `d3769ce` | After |
| --- | --- | --- |
| `handshake::Credentials` | derived: prints `password`, `tokens` | hand-written: `username`, `password: Some("<redacted>")`/`None`, `tokens: <n redacted>` |
| `handshake::HandshakeOutcome` | derived: prints `crypt_setup` key and nonces (prost `Debug`) | hand-written: every field, `crypt_setup` shown as `Some(<redacted>)`/`None` |
| `message::Message` | derived: `CryptSetup` prints key and nonces, `Authenticate` prints password and tokens | hand-written: those two variants redacted, every other variant delegates to the inner `Debug` |
| `voice::CryptSetupUpdate` | derived: `InitialKeyExchange` prints key and nonces | hand-written: variant names only (nonces of `ServerInitiatedDecryptIvResync` redacted too) |
| `Connection`, `ConnectionReader`, `ConnectionWriter` (L5-L7) | `Connection` derived (stream only) | hand-written: buffered/pending lengths and the frame limit, never buffer contents |

Changing `Debug` output is not an API change (rumble does not depend on these strings). Residual, documented:
`CryptSetup` key bytes also live in prost `Vec<u8>` fields and in the read buffer region of their frame until it is
overwritten or freed; zeroizing those needs changes in `mumble-proto` (non-goal). `VoiceCryptState` already zeroizes
its own copy (`src/voice_crypto.rs:109`).

### 3.8 Error model

All errors stay hand-written enums with `Display` + `std::error::Error` (librumble does not use `thiserror`).

| Type | Change | Breaking for rumble? |
| --- | --- | --- |
| `tcp::FramingError` | Variants unchanged. `PayloadTooLarge(u32)` also covers outgoing payloads above the protocol maximum; `Display` no longer names a fixed constant. | No |
| `tcp::FrameLimitError` (added) | `struct FrameLimitError { pub requested: u32 }`: outside `FrameLimit::MIN..=PROTOCOL_MAX_PAYLOAD_LEN`. | No (additive) |
| `limits::LimitExceeded` (added) | `TextTooLong { length, limit }`, `MessageTooLong { length, limit }`, `TextureTooLarge { length, limit }`, `FrameTooLarge { length }`. Never fatal. | No (additive) |
| `connection::SendError` (added, D2 rev. 3) | Return type of every `send_*`: `Rejected(LimitExceeded)` (nothing written, connection usable) / `Failed(MessageError)` (fatal); `is_fatal()`. | Yes in API terms; rumble compiles unchanged (it only uses `Display`), but must stop disconnecting on `Rejected` (R1) |
| `codec::OpusError` | D3 option B: `Opus(opus::Error)` becomes `Codec { function: &'static str, kind: OpusErrorKind }`. | Yes in API terms; no for rumble |
| `message::MessageError`, `handshake::HandshakeError`, `voice::VoiceSessionError` | Unchanged. An EOF before `ServerSync` on the buffered handshake still yields `HandshakeError::Message(Framing(Io(UnexpectedEof)))` (rumble displays it, `rumble/net/bridge.rs:701-704`). | No |

No `unwrap`/`expect` in library code beyond the existing provably infallible ones (`src/tls.rs:72`, `src/udp.rs`'s
`Vec` `BufMut`); `prost::Message::encode` into a `BytesMut` cannot fail (`remaining_mut` is `usize::MAX - len`), and
the implementer comments it the same way.

---

## 4. Public API changes (before → after)

All in crate `mumble-client`. "Added" items are additive. Items marked `pub(crate)` are internal and carry no
compatibility commitment.

### L1 — frame limit (`tcp.rs`, `message.rs`, `connection.rs`)

```rust
// before (src/tcp.rs:16, private)
const MAX_PAYLOAD_LEN: u32 = u16::MAX as u32;

// after
/// Largest frame payload upstream Mumble sends or accepts (mumble Connection.cpp: 0x7fffff).
pub const PROTOCOL_MAX_PAYLOAD_LEN: u32 = 0x7f_ffff;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameLimit(u32);
impl FrameLimit {
    pub const MIN: FrameLimit;                                // 64 KiB
    pub const PROTOCOL_MAX: FrameLimit;                       // PROTOCOL_MAX_PAYLOAD_LEN
    pub const fn new(max_payload_len: u32) -> Result<Self, FrameLimitError>;
    pub const fn max_payload_len(self) -> u32;
}
impl Default for FrameLimit { /* PROTOCOL_MAX */ }

// unchanged signatures; limit becomes PROTOCOL_MAX (behaviour change: 64 KiB -> 0x7fffff); payload read incrementally
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Frame, FramingError>;
pub async fn read_message<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Message, MessageError>;
pub async fn perform_handshake<S>(stream: &mut S, client_info: &ClientInfo, credentials: &Credentials)
    -> Result<HandshakeOutcome, HandshakeError>;
pub async fn Connection::from_stream(stream: S, client_info: &ClientInfo, credentials: &Credentials)
    -> Result<(Connection<S>, HandshakeOutcome), HandshakeError>;
// unchanged signature, refuses payload.len() > PROTOCOL_MAX_PAYLOAD_LEN before writing
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, type_id: u16, payload: &[u8]) -> Result<(), FramingError>;

// added
#[derive(Debug, Clone, Default, PartialEq, Eq)]          // no Copy: options may grow (review m7)
#[non_exhaustive]                                       // build via Default + with_*
pub struct ConnectionOptions { pub frame_limit: FrameLimit }
impl ConnectionOptions { pub fn with_frame_limit(self, limit: FrameLimit) -> Self; }

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<S> {
    pub async fn from_stream_with_options(stream: S, client_info: &ClientInfo, credentials: &Credentials,
        options: ConnectionOptions) -> Result<(Self, HandshakeOutcome), HandshakeError>;
    pub fn frame_limit(&self) -> FrameLimit;
    pub fn set_frame_limit(&mut self, limit: FrameLimit);
}
```

### L2 — server text limits (`limits.rs`, added module)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerTextLimits { allow_html: bool, message_length: u32, image_message_length: u32 }
impl ServerTextLimits {
    /// Upstream client's assumption before ServerConfig (MainWindow.cpp): HTML on, 5000, 131072.
    pub const CLIENT_DEFAULT: Self;
    pub fn apply_server_config(&mut self, config: &mumble_proto::tcp::ServerConfig); // only fields present
    pub fn allow_html(&self) -> bool;
    pub fn message_length(&self) -> Option<NonZeroU32>;        // None = unlimited
    pub fn image_message_length(&self) -> Option<NonZeroU32>;  // None = unlimited
    pub fn check_text(&self, text: &str) -> Result<(), LimitExceeded>;      // for sizing/splitting before a send
    pub fn check_texture(&self, texture: &[u8]) -> Result<(), LimitExceeded>;
}
impl Default for ServerTextLimits { /* CLIENT_DEFAULT */ }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitExceeded {
    TextTooLong { length: usize, limit: u32 },     // UTF-16 code units, as the server counts
    MessageTooLong { length: usize, limit: u32 },  // over image_message_length: always rejected
    TextureTooLarge { length: usize, limit: u32 }, // bytes
    FrameTooLarge { length: usize },               // encoded payload above PROTOCOL_MAX_PAYLOAD_LEN
}

/// Messages a `Connection` can send; the check runs against the tracked server limits before encoding.
pub trait OutgoingMessage: prost::Message {
    fn check_limits(&self, limits: &ServerTextLimits) -> Result<(), LimitExceeded> { Ok(()) }
}
// implemented by a macro for every mumble_proto::tcp message; overridden for TextMessage (message),
// UserState (comment, texture), ChannelState (description). Not sealed: a caller may implement it for its own type.
```
The per-message checks of rev. 2 (`check_text_message`, `check_user_state`, `check_channel_state`) are no longer
public: the connection applies them itself through `OutgoingMessage`.
`ServerTextLimits` is `Copy`: it mirrors three wire fields of `ServerConfig` and has no reason to hold non-`Copy`
data; its fields are private, so adding a field later is not breaking either way.

### L3 — opus 0.4 (`Cargo.toml`, `codec.rs`)

```toml
# before: opus = "0.3.1"        after: opus = "0.4.0"
```
D3 option B (recommended):
```rust
// before
pub enum OpusError { InvalidChannelCount(u8), Opus(opus::Error) }
// after
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpusErrorKind { BadArg, BufferTooSmall, InternalError, InvalidPacket, Unimplemented, InvalidState, AllocFail, Unknown }
#[derive(Debug)]
pub enum OpusError { InvalidChannelCount(u8), Codec { function: &'static str, kind: OpusErrorKind } }
```
The conversion from `opus::Error` becomes a private helper, so the codec binding can change again without an API
break, as `codec.rs:13-16` already intends for the other types.

### L5-L7 — reader, writer, split (`tcp.rs`, `message.rs`, `connection.rs`)

```rust
// pub(crate) (tcp.rs): FrameReader { buf: BytesMut, limit: FrameLimit } with read_frame (cancel-safe) and try_decode
// pub(crate) (message.rs): decode_frame(Frame) -> Result<Message, MessageError>,
//                          encode_frame_into(&mut BytesMut, MessageType, &M), encode_raw_frame_into(&mut BytesMut, u16, &[u8])
// Connection<S>: next_event signature unchanged, documented cancel-safe (L5); send_* buffered (L6).
// changed (L2b, D2 rev. 3), on Connection and ConnectionWriter alike:
//   before: send_text_message(&TextMessage) -> Result<(), Error>; send_raw<M: prost::Message>(..) -> Result<(), Error>;
//           send_ping / send_udp_tunnel -> Result<(), Error>
//   after:  every send_* -> Result<(), SendError>; send_raw<M: OutgoingMessage>(..)
#[derive(Debug)]
pub enum SendError {
    /// Refused before anything was written; the connection is intact and fully usable. Not fatal.
    Rejected(LimitExceeded),
    /// I/O or encoding failure; the connection must be considered broken.
    Failed(MessageError),
}
impl SendError { pub fn is_fatal(&self) -> bool; }                 // + Display, Error, From<MessageError>
impl<S> Connection<S> { pub fn server_limits(&self) -> ServerTextLimits; }   // also on ConnectionReader/Writer
// added (L6)
impl<S: AsyncRead + AsyncWrite + Unpin> Connection<S> {
    pub async fn flush_pending(&mut self) -> Result<(), Error>;
    pub fn pending_len(&self) -> usize;
}
// added (L7)
impl<S: AsyncRead + AsyncWrite + Unpin> Connection<S> {
    pub fn into_split(self) -> (ConnectionReader<ReadHalf<S>>, ConnectionWriter<WriteHalf<S>>);
    pub async fn shutdown(&mut self) -> Result<(), Error>;    // writes pending tail, then close_notify
}
pub struct ConnectionReader<R> { /* stream: R, reader: FrameReader */ }   // Debug: lengths only
impl<R: AsyncRead + Unpin> ConnectionReader<R> {
    pub async fn next_event(&mut self) -> Result<Event, Error>;   // cancel-safe
    pub fn frame_limit(&self) -> FrameLimit;
    pub fn set_frame_limit(&mut self, limit: FrameLimit);
    pub fn server_limits(&self) -> ServerTextLimits;              // applies ServerConfig before returning it
}
pub struct ConnectionWriter<W> { /* stream: W, out: BytesMut */ }         // Debug: lengths only
impl<W: AsyncWrite + Unpin> ConnectionWriter<W> {
    pub async fn send_ping(&mut self, timestamp: u64, stats: &PingStats) -> Result<(), SendError>;
    pub async fn send_text_message(&mut self, message: &mumble_proto::tcp::TextMessage) -> Result<(), SendError>;
    pub async fn send_raw<M: OutgoingMessage>(&mut self, message_type: MessageType, message: &M) -> Result<(), SendError>;
    pub async fn send_udp_tunnel(&mut self, payload: &[u8]) -> Result<(), SendError>;
    pub fn server_limits(&self) -> ServerTextLimits;
    pub async fn flush_pending(&mut self) -> Result<(), Error>;
    pub fn pending_len(&self) -> usize;
    pub async fn shutdown(&mut self) -> Result<(), Error>;    // writes pending tail, then close_notify
}
```
`into_inner()` keeps its signature; its docs state that buffered unread input and unwritten output are discarded.
No `reunite`: nothing needs it.

### L8 — TLS hook (`tls.rs`)

```rust
// kept unchanged: client_config(), connect(), peer_certificates(); AcceptAnyServerCert stays private
// added
pub fn client_config_with_client_auth(
    cert_chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>,
) -> Result<ClientConfig, rustls::Error>;                                  // aws-lc-rs provider, accept-any verifier
pub async fn connect_with_config<IO: AsyncRead + AsyncWrite + Unpin>(
    stream: IO, server_name: ServerName<'static>, config: Arc<ClientConfig>,
) -> std::io::Result<TlsStream<IO>>;
```

### L9 — version fields (`handshake.rs`, `voice.rs`)

```rust
// added
pub const fn to_legacy_version(version_v2: u64) -> u32;    // Version.h:100-111, clamps minor/patch to 255
pub fn negotiated_version(version: &mumble_proto::tcp::Version) -> Option<u64>; // v2, else v1 (ProtoUtils.cpp:10-18)
// behaviour: build_version_message also sets version_v1 = to_legacy_version(info.version_v2)
// behaviour: wire_format_for(server_version) uses negotiated_version (signature unchanged)
```
`from_legacy_version` stays `pub(crate)` (used by `negotiated_version` only).

### L10 — voice receive (`voice.rs`)

```rust
// added
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DecodeChannels { #[default] Mono, Stereo }
#[derive(Debug, Clone, PartialEq)]
pub enum RawVoiceEvent {
    Audio { sender_session: u32, frame_number: u64, context: u32, opus_data: Vec<u8>, is_terminator: bool },
    Ping { timestamp: u64 },
    #[cfg(feature = "legacy-udp")]
    UnsupportedLegacyCodec { sender_session: u32, frame_number: u64, codec: udp::legacy::LegacyVoiceCodec },
}
impl VoiceSession {
    pub fn forget_sender(&mut self, sender_session: u32) -> bool;   // drop that sender's decoder
    pub fn forget_all_senders(&mut self);
    pub fn decode_channels(&self) -> DecodeChannels;
    pub fn set_decode_channels(&mut self, channels: DecodeChannels); // drops existing decoders
    pub fn decode_packet_raw(&mut self, packet: &[u8]) -> Result<RawVoiceEvent, VoiceSessionError>; // decrypt + parse, no Opus decode
}
// VoiceEvent unchanged; VoiceEvent::Audio.pcm is interleaved per decode_channels() (doc change only).
```
Each sub-item (a: `forget_*`; b: `DecodeChannels`; c: `RawVoiceEvent`/`decode_packet_raw`) is added only if its D12
item is accepted.

### L11 — pre-sync log (`connection.rs`, `handshake.rs`) — deferred (D13), kept for a later WP

```rust
impl ConnectionOptions { pub fn with_presync_log(self, keep: bool) -> Self; }   // default false
impl<S> Connection<S> { pub fn take_presync_messages(&mut self) -> Vec<Message>; } // every message before ServerSync, in order
```
`HandshakeOutcome` is **not** extended (rumble builds it by full struct literal, §2).

---

## 5. Task details

### 5.1 Ordering, branches and parallelism

```
L0 ─► LS ─┬─► lane A: L1+L5 ─► L6 ─► L7 ─► (rebase on C) ─► L2b ─┐
          ├─► lane B: L3 ─► L4                                     ├─► L9 ─► L13 (integration) ─► L12 (docs) ─► push ─► R1
          ├─► lane C: L2                                           │
          ├─► lane D: L8                                           │
          └─► lane E: L10 (a, c, then b) ──────────────────────────┘
          L11: deferred (D13), not scheduled
```

- **L0, then LS, first and alone** on the session branch (L0 touches every file; LS touches `handshake.rs`,
  `message.rs`, `voice.rs`, which lanes A and E share).
- **L1 and L5 are one task when D7-A is accepted** (review m13): the frame limit is implemented directly on
  `FrameReader`. If D7 is rejected, L1 alone puts the limit on `Connection` through a `pub(crate)` exact-read helper.
- **Branches:** one branch per lane, `wp-l01/lane-a` … `wp-l01/lane-e`, each forked from the session branch after LS,
  each worked in its own git worktree with its own `CARGO_TARGET_DIR`. Merge (rebase, then fast-forward) onto the
  session branch in the fixed order **B, C, D, E, A**: smallest and most isolated first, so the large lane A rebases
  last. L9 then L13 run on the session branch after the last merge.
- **L2b depends on lane C:** lane A rebases onto the session branch once lane C (`limits.rs`) is merged, then does
  L2b. Lane C is small, so this is not expected to stall lane A.
- **File ownership:** lanes touch disjoint files; `src/lib.rs` belongs to lane C only (`pub mod limits;`). Test
  doubles (one-byte-per-poll `AsyncRead`/`AsyncWrite`) stay local to each module's `#[cfg(test)]` block, never in
  `lib.rs`'s `test_support`.
- **At most two compiling agents at once** (WORKFLOW budget); a cold librumble build takes about 1.5 min at
  `CARGO_BUILD_JOBS=2` (measured).
- Rejected proposals are skipped; successors in the same lane still apply (L7 without L6 keeps unbuffered writes;
  L7 requires L5).
- R1 runs after the librumble branch is reviewed, integrated (L13), documented (L12) and pushed (WORKFLOW
  "Work packages across repositories").

### 5.2 Tasks

Every task: Conventional Commit(s) in librumble, module docs updated in the same commit, timeless comments, quality
gate of §6.1, tests listed below written and run with a filter.

**L0 — rustfmt baseline** *(D5; small)*
- Files: `rustfmt.toml` (added), every `*.rs` in the workspace (formatting only, including `mumble-crypto`,
  `mumble-proto`, `mumble-server`: the non-goal exception of §1). One commit `style: format the workspace with
  rustfmt`, no logic change; `git diff -w --stat` reviewed for non-whitespace changes.
- Proof: `cargo fmt --check` clean; `cargo clippy -p mumble-client --all-targets -- -D warnings` still clean;
  `cargo test -p mumble-client` (one full run of this crate, 87 tests at `d3769ce`, as proof that formatting changed
  nothing).

**LS — secret redaction** *(mandatory; small; non-breaking)*
- Files: `src/handshake.rs` (`Credentials`, `HandshakeOutcome`), `src/message.rs` (`Message`), `src/voice.rs`
  (`CryptSetupUpdate`).
- Tests: `handshake::tests::credentials_debug_redacts_password_and_tokens`;
  `handshake::tests::handshake_outcome_debug_redacts_the_crypt_setup`;
  `message::tests::message_debug_redacts_crypt_setup_and_authenticate` (and still prints e.g. a `ChannelState` name);
  `voice::tests::crypt_setup_update_debug_redacts_key_material`. Each asserts the secret bytes or string do not
  appear in `format!("{:?}", ..)`.

**L1+L5 — frame limit and cancel-safe buffered reader** *(L1 in scope; L5 = D7; medium; non-breaking)*
- Files: `src/tcp.rs` (`PROTOCOL_MAX_PAYLOAD_LEN`, `FrameLimit`, `FrameLimitError`, incremental exact read,
  outgoing cap, `pub(crate) FrameReader`), `src/message.rs` (`pub(crate) decode_frame`), `src/handshake.rs` (private
  `MessageSource`, buffered loop), `src/connection.rs` (`ConnectionOptions`, `from_stream_with_options`,
  `frame_limit`/`set_frame_limit`, `Connection` holds a `FrameReader`, hand-written `Debug`).
- Tests (L1 part):
  - `tcp::tests::protocol_max_matches_upstream` (`PROTOCOL_MAX_PAYLOAD_LEN == 0x7f_ffff`, default limit equals it).
  - `tcp::tests::read_frame_accepts_payload_above_64_kib` (70 000 bytes; regression for the old cap).
  - `tcp::tests::read_frame_accepts_payload_at_protocol_max` (exactly `0x7fffff` bytes).
  - `tcp::tests::read_frame_rejects_protocol_max_plus_one_from_the_header_alone` (header only, no payload sent).
  - `tcp::tests::read_frame_does_not_preallocate_the_announced_size` (header announcing `0x7fffff`, then EOF after
    10 bytes: `Err(Io(UnexpectedEof))`, and a counting reader shows at most 64 KiB requested).
  - `tcp::tests::frame_limit_new_accepts_min_and_max_and_rejects_outside`.
  - `tcp::tests::write_frame_refuses_payload_above_protocol_max_and_writes_nothing`.
  - `connection::tests::from_stream_with_options_enforces_the_limit_after_the_handshake` (limit = `MIN`, server sends
    a 70 000-byte `ChannelState` → `Err(Framing(PayloadTooLarge(_)))`).
  - `connection::tests::the_limit_also_applies_to_presync_frames`.
  - `connection::tests::lowering_the_limit_applies_to_a_partly_buffered_frame`.
  - `connection::tests::large_blob_reply_is_delivered_with_the_default_limit` (a 200 KiB `UserState.texture`, the
    `RequestBlob` reply Mello triggers through `get_avatar`,
    `mello-backend/mello/backend/clients/mumble/common/sessions.py:147-158`).
  - Existing `read_frame_rejects_oversized_payload` (`src/tcp.rs:209-219`) rewritten against the new constant.
- Tests (L5 part):
  - `tcp::tests::frame_reader_keeps_bytes_across_a_dropped_future`: deterministic; a test `AsyncRead` that yields one
    byte per poll and `Pending` in between; poll the future once with `std::task::Waker::noop()` (stable since
    1.85), drop it, read to completion: the frame is intact.
  - `tcp::tests::frame_reader_rejects_an_oversized_header_before_the_payload_arrives`.
  - `tcp::tests::frame_reader_eof_cases` (clean EOF at a boundary → `Ok(None)`; clean EOF inside a frame →
    `Err(Io(UnexpectedEof))`; transport `UnexpectedEof` error at a boundary → passed through).
  - `tcp::tests::frame_reader_reserves_at_most_one_frame` (capacity after a `0x7fffff` frame stays below
    `limit + 6 + 64 KiB`).
  - `tcp::tests::frame_reader_copies_small_payloads_and_releases_large_buffers`.
  - `connection::tests::next_event_survives_select_cancellation_mid_frame`: the Appendix A reproduction (server writes
    one `ChannelState` in two halves 50 ms apart, then a second frame; client `select!`s with a 10 ms interval);
    expects both messages, no `PayloadTooLarge`.
  - `connection::tests::bytes_read_past_server_sync_are_not_lost` (server writes `ServerSync` and `ChannelState` in
    one `write_all`).
  - `connection::tests::eof_inside_a_frame_is_still_reported_as_closed` (compatibility with `d3769ce`).
  - `connection::tests::eof_before_server_sync_is_a_handshake_error` (buffered handshake →
    `HandshakeError::Message(Framing(Io(UnexpectedEof)))`).
  - `connection::tests::debug_shows_lengths_not_contents`.
  - **TLS** (`#[cfg(feature = "rustls")]`, fixtures of `src/tls.rs`): `tls::tests::abrupt_tcp_close_without_close_notify_is_reported_as_closed`
    (server takes the inner duplex out of its `TlsStream` and drops it; client `next_event` → `Event::Closed`).

**L2 — server text limits: value type, checks, `OutgoingMessage`** *(in scope; medium; additive)*
- Files: `src/limits.rs` (added: `ServerTextLimits`, `LimitExceeded`, `OutgoingMessage` with a macro implementing it
  for every `mumble_proto::tcp` message), `src/lib.rs` (`pub mod limits;`).
- Tests (`limits::tests`): `client_default_matches_upstream`; `apply_server_config_overrides_only_present_fields`
  (partial config as sent on a live change); `zero_limits_mean_unlimited`; `length_is_counted_in_utf16_code_units`
  (an emoji counts 2); `over_image_limit_is_rejected_even_with_markup`; `over_text_limit_without_markup_is_rejected`;
  `over_text_limit_with_markup_is_left_to_the_server`; `plain_text_mode_counts_the_simplified_text`;
  `plain_text_mode_with_markup_is_left_to_the_server`; `texture_over_image_limit_is_rejected`;
  `outgoing_text_message_checks_message`; `outgoing_user_state_checks_comment_and_texture`;
  `outgoing_channel_state_checks_description`; `outgoing_other_messages_are_never_limited` (e.g. `UserRemove`,
  `CryptSetup`, `Ping`).

**L2b — the connection tracks the server limits and rejects over-limit sends** *(in scope, D2 rev. 3; medium;
breaking in API terms, allowed by the owner)*
- Files: `src/connection.rs` (`SharedLimits`, `SendError`, `server_limits()`, `ServerConfig` applied in
  `next_event` of `Connection`/`ConnectionReader`, checks in every `send_*`, `send_raw` bound `M: OutgoingMessage`),
  `src/handshake.rs` (buffered handshake applies a pre-sync `ServerConfig`).
- Requires L2 merged (lane C) and L7 (split halves share the tracker).
- Commit: `feat(connection)!: reject over-limit sends with a recoverable error`, `BREAKING CHANGE:` footer naming
  `SendError` and the `OutgoingMessage` bound.
- Tests (`connection::tests`, duplex fake server):
  - `limits_start_at_the_client_defaults`.
  - `a_server_config_after_server_sync_updates_the_limits` (full config) and
    `a_partial_live_server_config_updates_only_its_fields`; the `ServerConfig` event is still delivered.
  - `a_server_config_before_server_sync_is_applied`.
  - `an_over_limit_text_message_is_rejected_and_nothing_is_written` (counting writer: zero bytes;
    `SendError::Rejected(LimitExceeded::TextTooLong { .. })`, `is_fatal() == false`), then
    `the_connection_stays_usable_after_a_rejection` (next `send_ping` succeeds, peer decodes it, `next_event` works).
  - `send_raw_rejects_an_over_limit_comment_texture_and_description`.
  - `a_payload_above_the_protocol_maximum_is_rejected_non_fatally`.
  - `an_io_failure_is_fatal` (writer returning `BrokenPipe` → `SendError::Failed(_)`, `is_fatal() == true`).
  - `a_server_config_read_by_the_reader_half_applies_to_the_writer_half` (split, reader in one task, writer in
    another).
  - `rejection_display_names_the_limit` (the text rumble shows).

**L3 — opus 0.4** *(in scope; small; D3 decides the error type)*
- Files: `crates/mumble-client/Cargo.toml`, `Cargo.lock`, `src/codec.rs` (module doc: binding is `opus` 0.4 over
  `opusic-sys`, vendored libopus 1.6.1; with D3-B the error decoupling).
- Commands: `cargo update -p opus` (expected lock delta exactly as in §2: `-audiopus_sys`, `opus 0.4.0`,
  `+opusic-sys 0.7.7`).
- Tests: the 13 existing `codec::tests` unchanged; with D3-B add
  `codec::tests::encode_into_a_too_small_buffer_reports_buffer_too_small` (1-byte output →
  `OpusError::Codec { kind: OpusErrorKind::BufferTooSmall, .. }`).
- Proof: `cargo tree -p mumble-client -i audiopus_sys` reports no match; `cargo tree -p mumble-client -i opusic-sys`
  shows it; `cargo test -p mumble-client --lib --target x86_64-unknown-linux-musl codec` passes (`musl-tools` and the
  rustup target are present in this container).
- Commit type: `build(deps)!:` with a `BREAKING CHANGE:` footer if D3-B is accepted, `build(deps):` otherwise.

**L4 — dependency floors, including AWS-LC** *(D6; small; native-dependency change)*
- Files: `crates/mumble-client/Cargo.toml`, `Cargo.lock`.
- `tokio = "1.54.1"` (dependency and dev-dependency), `rustls = "0.23.46"`, `tokio-rustls` latest 0.26.x, `bytes`
  unchanged (1.12.1 ≥ 1.11.1); then `cargo update -p tokio -p rustls -p rustls-webpki -p aws-lc-rs -p tokio-rustls`.
  Expected lock delta (§2, measured): `aws-lc-rs 1.17.3 → 1.19.0`, `aws-lc-sys 0.43.0 → 0.47.0`, `rustls → 0.23.46`,
  `rustls-webpki → 0.103.16`, `tokio → 1.54.1`, `tokio-rustls` to its latest 0.26.x. Any other change is listed in
  the commit body or questioned.
- Proof: **musl re-verification** `cargo test -p mumble-client --lib --target x86_64-unknown-linux-musl` (all lib
  tests, measured green with this delta) and the verbose build line `aws-lc-sys@0.47.x: Building with: CC`;
  `cargo test -p mumble-client tls connection` on gnu; `cargo deny check advisories` if `cargo-deny` is installed
  (it is not in this container; ADR-0011 approves it; licences are checked by near's `deny.toml`, WP-N01).

**L6 — buffered writer** *(D9; small-medium; non-breaking)*
- Files: `src/message.rs` (`pub(crate) encode_frame_into`, `encode_raw_frame_into`), `src/connection.rs`
  (`out`, `flush_pending`, `pending_len`, handshake `Authenticate` through `Zeroizing<Vec<u8>>`).
- Tests:
  - `connection::tests::each_message_is_written_with_a_single_write_call` (counting `AsyncWrite`).
  - `connection::tests::a_cancelled_send_does_not_tear_the_stream`: writer accepting one byte per poll; drop a
    `send_text_message` future after one poll, then `send_ping`; the peer decodes `TextMessage` then `Ping`;
    `pending_len()` is non-zero between the two.
  - `connection::tests::send_refuses_payload_above_protocol_max_and_writes_nothing`.
  - `connection::tests::the_write_buffer_is_released_after_a_large_frame`.

**L7 — read/write split and shutdown** *(D8; medium; additive; requires L5)*
- Files: `src/connection.rs`.
- Tests (duplex): `connection::tests::split_halves_read_and_write_from_separate_tasks`;
  `connection::tests::split_keeps_bytes_buffered_before_the_split`;
  `connection::tests::split_keeps_a_pending_write_tail`;
  `connection::tests::dropping_one_half_keeps_the_stream_open` (documents the semantics of §3.5).
- Tests (TLS, `#[cfg(feature = "rustls")]`, fixtures of `src/tls.rs`; review M3):
  - `tls::tests::split_halves_work_concurrently_over_tls` with a frame larger than one TLS record (> 16 KiB) in each
    direction;
  - `tls::tests::shutdown_writes_the_pending_tail_then_close_notify` (a send cancelled after its first poll, then
    `shutdown()`; the server decodes the whole message and then reads a clean EOF, `Ok(0)`, not `UnexpectedEof`).

**L8 — TLS client-certificate hook** *(D10; small-medium; additive)*
- Files: `src/tls.rs`, `crates/mumble-client/tests/fixtures/` (added: an RSA 2048 PKCS#1 key and its self-signed
  certificate, DER, generated once with the system `openssl` CLI as for the existing fixtures, DEV-15 in
  `librumble/porting/STEP_4.md`; subject `CN=example.org`, no personal data; non-secret test material; the
  generation command is recorded in a comment next to the `include_bytes!`).
- Tests: `tls::tests::client_certificate_is_presented_to_a_server_that_requires_it` (server-side verifier accepting
  any client certificate, as in `rumble/net/client_cert_tls.rs:98-151`; asserts the server sees our certificate),
  run with the existing ECDSA PKCS#8 fixture and with the RSA PKCS#1 fixture;
  `tls::tests::connect_with_config_accepts_a_shared_config` (two connections from one `Arc<ClientConfig>`).

**L9 — version fields** *(D11; small; behaviour change)*
- Files: `src/handshake.rs`, `src/voice.rs`.
- Tests: `handshake::tests::to_legacy_version_matches_upstream` (`1.5.0 → 0x0001_0500`; `1.5.735 → 0x0001_05FF`);
  `handshake::tests::version_message_carries_both_v1_and_v2`; `handshake::tests::negotiated_version_prefers_v2_then_v1`;
  `voice::tests::a_v1_only_server_is_classified_legacy`.

**L10 — voice receive** *(D12 as decided: a and c accepted, b accepted at low priority; medium; order a, c, then b, and b may move to a follow-up if lane E runs long)*
- Files: `src/voice.rs`.
- Fix required by b: `decode_i16` returns samples **per channel** (`src/codec.rs:255-258`), so the scratch slice at
  `src/voice.rs:494-496` becomes `[..samples * channels]`; the decode scratch grows to `2 × MAX_OPUS_FRAME_SAMPLES`.
- Tests:
  - a: `voice::tests::forget_sender_drops_only_that_decoder`.
  - b: `voice::tests::stereo_decode_of_a_stereo_packet_is_interleaved_stereo` (`pcm.len() == 2 * frame`);
    `voice::tests::stereo_decode_of_a_mono_packet_is_interleaved_stereo` (the common case: almost every speaker sends
    mono); `voice::tests::set_decode_channels_resets_decoders`.
  - c: `voice::tests::decode_packet_raw_returns_the_opus_payload_untouched`;
    `voice::tests::raw_and_decoded_paths_agree_on_metadata`;
    `voice::tests::decode_packet_raw_updates_the_crypt_counters_like_decode_packet` (`good`/`late`/`lost` feed the
    `Ping` stats); `voice::tests::decode_packet_raw_handles_the_legacy_format` (`#[cfg(feature = "legacy-udp")]`).
- `decode_packet_raw` moves the `opus_data` already allocated by prost, no extra copy.

**L11 — pre-sync log** *(D13: **deferred by the owner**; not implemented in this WP; design kept in §4 for a later
WP)*

**L13 — integration check** *(mandatory; small)*
- On the session branch after lanes B, C, D, E, A (including L2b) and L9 are merged.
- Full gate once: §6.1 feature matrix, `cargo test -p mumble-client` (whole crate, once),
  `cargo test -p mumble-client --lib --target x86_64-unknown-linux-musl` (if L3 or L4 landed),
  `cargo tree -p mumble-client -i audiopus_sys` (no match), `cargo doc -p mumble-client --no-deps` without warnings
  (intra-doc links of moved items).
- Any failure goes back to the lane that owns the file.

**L12 — documentation** *(always)*
- Files: `README.md` (status: frame limit, cancel-safe reading, opus 0.4/libopus 1.6.1 build note),
  `porting/WP-L01.md` (execution log in the style of the `STEP_*.md` files: what changed, deviations, link to this
  plan), `crates/mumble-client/examples/live_compat.rs` only if an API it uses changed (none expected).
  `porting/STEP_*.md` are historical logs and are not rewritten.

**R1 — rumble pin move and send-rejection handling** *(in scope; small edits, long build; build-level verification
only)*
- Precondition: librumble branch reviewed, integrated (L13), documented (L12), pushed; its head revision `<rev>`
  known.
- Files: `crates/rumble/Cargo.toml` (the `mumble-client` `rev`), `Cargo.lock`, `crates/rumble/src/net/bridge.rs`.
  rumble compiles against the changed types unchanged (it only formats send errors with `Display`, §2); the only
  `.rs` change is the behaviour fix below. Any other compile failure: stop and report, do not patch around it.
- Behaviour fix (owner, D2): at `rumble/net/bridge.rs:1199-1200` the command loop ends the connection on any send
  error. Replace with: if `e.is_fatal()`, `break Some(e.to_string())` as before; otherwise
  `tracing::warn!` the rejection and emit `NetEvent::PermissionDenied(PermissionDenied { r#type:
  Some(DenyType::TextTooLong as i32), reason: Some(e.to_string()), ..Default::default() })`, which rumble's chat
  already renders as "Denied: Text message too long." (`rumble/crates/rumble/src/state/chat.rs:207`), and continue the
  loop. The other send sites stay unchanged: keepalive ping (`bridge.rs:839-841`), voice tunnel (`:932-937`),
  `CryptSetup` replies (`:980-982`, `:1035-1037`, `:1053-1055`). Their messages have no text fields and are far below
  `0x7fffff`, so they cannot be `Rejected`; any error there is still fatal.
- rumble is not rustfmt-clean at `1d4619b` (`cargo fmt --check`: 1129 diffs, no `rustfmt.toml`): do **not** run
  `cargo fmt` on rumble; format the edited hunk by hand in the surrounding style. The gate for rumble is clippy only.
- Steps (worktree of rumble; `CARGO_BUILD_JOBS=2`; `CARGO_TARGET_DIR` pointing at the existing rumble `target/` to
  reuse its 1.5 GB cache; only one rumble compile at a time):
  1. Prerequisite (D14): `apt-get install -y --no-install-recommends libasound2-dev`.
  2. Baseline on the unchanged pin: `cargo clippy -p rumble --all-targets 2>&1 | tee $SCRATCH/clippy-before.txt`;
     record the warning count.
  3. Optional pre-push check: uncommitted `.cargo/config.toml` `[patch."https://github.com/Mello-Bot/librumble"]`
     pointing at the local librumble checkout (rumble's own documented flow, gitignored), `cargo clippy` again;
     remove the patch afterwards.
  4. Set `rev = "<rev>"`; `cargo update -p mumble-client` (if L4 landed and the resolver refuses, add
     `-p tokio -p rustls -p rustls-webpki -p aws-lc-rs -p tokio-rustls`). Inspect `git diff Cargo.lock`. Allowed
     delta: the `mumble-client`/`mumble-proto`/`mumble-crypto` sources, `opus 0.4.0`, `+opusic-sys`,
     `-audiopus_sys`, and **the L4 crates and their transitive dependencies** (expected: `aws-lc-rs`, `aws-lc-sys`,
     `rustls`, `rustls-webpki`, `tokio`, `tokio-rustls`); every changed package is listed in the commit body.
     rumble's own direct `rustls = "0.23.42"` and `tokio = "1.53"` requirements accept those versions.
  5. `cargo tree -p rumble -i audiopus_sys` → no match. `cargo clippy -p rumble --all-targets` → no compile error,
     warning count not above the baseline.
  6. Two commits: `build(deps): move the librumble pin to <short-rev>` (Cargo files; body lists the lock delta and the
     behaviour changes rumble inherits: frame cap 64 KiB → 0x7fffff, cancel-safe `next_event`, redacted `Debug`,
     `version_v1`, opus 0.4, AWS-LC 0.47, local rejection of over-limit sends), then
     `fix(net): keep the connection open when an over-limit message is refused` (`bridge.rs`). If the pin commit
     alone would leave rumble disconnecting on rejections, the two may be squashed; never commit the pin without
     the fix on the branch.
- No `cargo test` / `cargo build` for rumble (owner: build-level only; linking would need further system libraries).
- Fallback if apt is refused: a stub `alsa.pc` in `$SCRATCH/pkgconfig` with `PKG_CONFIG_PATH` set makes the
  `alsa-sys` build script pass; `cargo check`/`clippy` never link, so this is enough for type-checking.

---

## 6. Verification commands

### 6.1 Quality gate (every librumble task)

```sh
cd <librumble worktree>
export CARGO_BUILD_JOBS=2
cargo fmt --check
cargo clippy -p mumble-client --all-targets -- -D warnings
cargo clippy -p mumble-client --no-default-features --features legacy-udp --all-targets -- -D warnings
cargo clippy -p mumble-client --no-default-features --all-targets -- -D warnings
cargo test -p mumble-client <module filter of the task>      # e.g. tcp, limits, codec, connection::tests::split
```
The feature matrix mirrors `librumble/porting/STEP_4.md` (acceptance criteria) and `STEP_7.md` (Notes).
Implementers never run the whole workspace; the whole crate runs once in L0 and once in L13.

### 6.2 Task-specific

- L3: `cargo tree -p mumble-client -i audiopus_sys` (no match), musl `codec` tests.
- L4: lock delta check, musl lib tests, `cargo deny check advisories` if available.
- L13: §5.2 L13.
- R1: §5.2 R1 steps 2-5.

### 6.3 Live check (manual, optional)

`live_compat` against a 1.5 server through `MUMBLE_TEST_HOST`/`MUMBLE_TEST_PASSWORD`
(`librumble/porting/COMPAT_TESTING.md`), read-only as that file requires. Not part of the gate.

---

## 7. Test strategy summary

| Area | Level | Technique |
| --- | --- | --- |
| Framing limits, buffered reader, writer | unit | byte slices, `tokio::io::duplex`, module-local `AsyncRead`/`AsyncWrite` test doubles that yield one byte per poll or count calls, `Waker::noop()` for deterministic cancellation |
| Connection / handshake | in-process integration | duplex fake server written with librumble's own `tcp`/`message` functions (the existing pattern, `src/connection.rs:138-258`) |
| TLS-level behaviour of reader, writer, split | in-process integration | `tokio_rustls::TlsAcceptor` over duplex with the DER fixtures (existing pattern, `src/tls.rs:94-175`): records larger than one TLS record, abrupt close without `close_notify`, `shutdown` |
| Secret redaction | unit | `format!("{:?}")` must not contain the secret |
| Text limits | unit, table-driven | cases derived from `Server::isTextAllowed`, each test names the upstream line it mirrors |
| Limit tracking and send rejection | in-process integration | duplex fake server sending full and partial `ServerConfig`; counting writer proves nothing is written on rejection; split halves in two tasks |
| TLS client certificate | in-process integration | server requiring client auth, PKCS#8 ECDSA and PKCS#1 RSA fixtures |
| Opus | unit + build | existing round-trip suite; musl test run |
| Voice | unit | client/server `VoiceSession` pair (existing `session_pair`, `src/voice.rs:532-545`) |
| Integration | crate-wide | L13 full gate after merges |
| rumble | build only | `cargo clippy -p rumble --all-targets` before/after |

Not covered: a live server (manual), CMake 4 (not installed here; `cmake_minimum_required(3.16)` makes the policy
error impossible, but the Alpine build is the real check, owned by WP-N01), Alpine itself.

---

## 8. Risks

| Risk | Mitigation |
| --- | --- |
| Raising the cap to 0x7fffff lets a hostile server make a client buffer up to about 8 MiB per connection | Exact reserve after the header, copy-out of small payloads, buffer replacement after large ones: peak ≈ limit + 64 KiB (§3.3); the exact-read free functions grow as bytes arrive; applications may lower the limit (D1). |
| Buffered handshake drops bytes past `ServerSync` | Same `FrameReader` carries over into `Connection` (test `bytes_read_past_server_sync_are_not_lost`). |
| Real servers close with `UnexpectedEof`, not a clean EOF | `next_event` maps every `UnexpectedEof` to `Closed` (§3.3), tested over TLS. |
| Half-closed connection after a split | Documented: both halves must be dropped (§3.5); WP-B01's supervisor aborts both tasks. |
| Secrets in logs | LS: redacted `Debug` for every type holding a password, token or voice key (§3.7). |
| rumble disconnects on the added send rejection | `SendError::Rejected` is distinct and `is_fatal() == false`; R1 changes rumble's command loop to show it instead of disconnecting, in the same branch as the pin move (never the pin alone). |
| Local rejection in the window before `ServerConfig` (stricter client defaults) | Owner's choice; recoverable and documented (§3.2.1). |
| L4 upgrades AWS-LC (native C) by four minor versions | Measured green on musl with the full lib suite (§2); re-verified in L4 and L13; owner weighs it in D6. |
| L9 makes a pre-1.5 server visible as `Legacy`: rumble then logs "voice encode failed" for every frame (`rumble/net/bridge.rs:914`) | Pre-1.5 is unsupported (non-goal); the owner weighs this in D11; a rate-limited warning is a rumble follow-up. |
| opusic-sys is single-maintainer (ADR-0011) | Exact pin in consumers' manifests (WP-N01); L3 keeps `opus` types out of librumble's API (D3-B). |
| rumble check is slow and memory-hungry (gpui) | Reuse rumble's target cache; schedule R1 when no other compile runs. |

---

## 9. Decisions for the owner

Already decided and only recorded here: configurable frame cap following the server for outgoing messages
(ADR-0006), opus 0.4 with a possible API break and rumble adaptation (ADR-0006, ADR-0011), supported servers =
librumble's (≥ 1.5). **No new dependency** is requested by any task: `opus` 0.4 / `opusic-sys` are approved by
ADR-0011; `bytes`, `tokio` (`io-util`), `rustls`, `tokio-rustls`, `prost`, `zeroize` are existing librumble
dependencies and no feature is added. Test fixtures are generated once with the `openssl` CLI (not a dependency,
precedent DEV-15). Not decisions: LS (secret redaction) and L13 (integration check) are mandatory.

Each item below can be accepted or rejected on its own; the recommendation is marked. **(changed in rev. 2)** marks
items revised after the review, **(changed in rev. 3, owner)** items the owner changed. The owner's answers are in
§11; this section keeps the option analysis for the record.

### D1 — Incoming frame-cap semantics (refines the accepted decision) — **(changed in rev. 2)**

Upstream has no user knob for the incoming cap: it is the fixed `0x7fffff` in the shared `Connection` class
(§2). The "user-chosen" setting of the official client is the pasted-image size, which does not apply to librumble.
The limit is configured only through `ConnectionOptions`/`set_frame_limit`; the public free functions use the
protocol maximum.

| Option | Default | Range | Notes |
| --- | --- | --- | --- |
| **A (recommended)** | `0x7fffff` | `64 KiB..=0x7fffff`, outside rejected (`FrameLimitError`) | upstream parity by default; lower values for memory hardening; the floor keeps handshakes working (64 KiB is the cap real servers were reached with) |
| B | 1 MiB (server image default) | same | smaller worst case, but a server configured above 1 MiB, or one relaying non-ASCII text near the limit, kills the connection |
| C | `0x7fffff` | any `u32` | allows caps no upstream peer can reach, and caps so small every handshake fails |

### D2 — Where outgoing text limits are enforced — **(changed in rev. 3, owner)**

| Option | Shape | Breaking | Notes |
| --- | --- | --- | --- |
| L1 (rev. 2 recommendation, **rejected by the owner**) | caller-owned `ServerTextLimits` + `check_*` functions; `Connection` unchanged | no | every caller must remember to pre-check |
| L2 | `Connection` tracks `ServerConfig` itself and exposes `server_limits()` | no | tracking without enforcement |
| L3 | `send_*` refuse over-limit messages with an error | yes | as stated in rev. 2, rumble would disconnect on it unless adapted |
| **L4 (owner decision)** | library tracks the limits (client defaults, then full and partial `ServerConfig`; shared between split halves) **and** every `send_*` refuses an over-limit message with `SendError::Rejected`, distinct from the fatal `SendError::Failed`, writing nothing and leaving the connection usable; rumble is adapted in R1 to show it | yes (send return type, `send_raw` bound); rumble compiles, behaviour fixed in R1 | design §3.2.1, tasks L2/L2b, R1 |

### D3 — `OpusError` and the `opus` crate type

| Option | Shape | Breaking |
| --- | --- | --- |
| A | Only bump the version; `OpusError::Opus(opus::Error)` then carries the type of opus 0.4 | nominally (different `opus::Error` type); not for rumble |
| **B (recommended)** | `OpusError::Codec { function, kind: OpusErrorKind }`, own enum, conversion private | yes (variant renamed); not for rumble |

B uses the opus exception ADR-0006 already grants, honours `codec.rs:13-16` ("a future codec-crate swap wouldn't be a
public API break") and rumble's rule "convert external crate types at the module boundary" (`rumble/CLAUDE.md`).

### D4 — Amend ADR-0007 for `opusic-sys`

ADR-0007 prescribes `audiopus_sys` with `LIBOPUS_STATIC=1` and `CMAKE_POLICY_VERSION_MINIMUM=3.5`. With opus 0.4:
libopus 1.6.1 is always vendored and linked static (`bundled` default feature), system libopus is ignored, the CMake
minimum is 3.16 so the policy workaround is unnecessary, and those environment variables have no effect. CMake and a
C compiler are still required in the Alpine builder (unchanged: `build-base`, `cmake`, `linux-headers`); Ninja is used
if present. **Recommendation:** record this as an amendment to ADR-0007; WP-N01's Dockerfile then drops the two
variables. The `opusic-sys` features `no-runtime-feature-detection`, `dred`, `osce` stay off.

### D5 — rustfmt baseline for librumble (L0) — **(changed in rev. 2)**

The near quality gate requires `cargo fmt --check`, which fails on `d3769ce` (159 diffs, no `rustfmt.toml`). Every
option formats the whole workspace, including the three crates the WP otherwise leaves alone (formatting-only
exception to the non-goals).

| Option | Notes |
| --- | --- |
| **A (recommended)** | `rustfmt.toml` with `max_width = 120`, `use_small_heuristics = "Max"`: 39 diffs, closest to the existing style at the width rumble and near also read comfortably |
| A' | same with `max_width = 130`: 31 diffs; `style_edition = "2024"` saves two more at either width |
| B | default rustfmt (100 columns): 159 diffs, larger churn |
| C | no baseline; gate with `cargo fmt -p mumble-client --check` restricted to files a task adds: touched files that are not formatted keep failing |

### D6 — Dependency floors in librumble (L4), including an AWS-LC upgrade — **(changed in rev. 2)**

Raise `tokio ≥ 1.54.1`, `rustls ≥ 0.23.46` and refresh the lock to `rustls-webpki ≥ 0.103.16` (lock at `d3769ce`:
tokio 1.53.1, rustls 0.23.42, rustls-webpki 0.103.13; minimums from ADR-0011 / audit F7). **This requires
`aws-lc-rs 1.19.0` and `aws-lc-sys 0.47.0`** (from 1.17.3 / 0.43.0): a native C/asm library (ADR-0007) moves four
minor versions, which also clears the five 2026 aws-lc-sys advisories the audit lists as fixed from 0.39 on. Measured
here: all 87 lib tests pass on `x86_64-unknown-linux-musl`, static-pie, AWS-LC built with the plain `cc` builder (no
CMake). The same crates move in rumble's lockfile at R1. **Recommended: yes.** Alternative: leave floors to
consumers (near's lock enforces them for near; rumble and librumble's own tests keep the advisory-affected versions).

### D7 — Cancel-safe reading (L5) — **(changed in rev. 2: merged with L1 into one task if accepted)**

| Option | Cost | Breaking | Effect |
| --- | --- | --- | --- |
| **A (recommended)** internal buffering (`FrameReader`, crate-private), `next_event` cancel-safe | medium (~250 lines + tests) | no | fixes Appendix A for every caller, including rumble's `select!` loop and `live_compat`, with no caller change |
| B split halves only (L7 without L5), callers read in a dedicated task | small | no | bot is safe, rumble keeps the latent bug, `next_event` documented "never in `select!`" |
| C documentation only | none | no | the bot cannot even read and write concurrently without B |
| D `tokio_util::codec::FramedRead` | small | no | **new dependency** (`tokio-util`) for ~60 lines of logic; not recommended |

### D8 — Read/write split (L7) — **(changed in rev. 2: close semantics and shutdown specified)**

| Option | Notes |
| --- | --- |
| **A (recommended)** `Connection::into_split` over `tokio::io::split`, `shutdown()` on the writer half and on `Connection` (pending tail, then `close_notify`) | additive; matches the bot driver D1 of `mumble-bot-layer.md` §4.2; TLS streams have no native split. The stream closes only when both halves are dropped |
| B `Connection::from_halves(reader, writer)` over caller-supplied halves | allows lock-free `TcpStream::into_split` but not TLS; not needed |
| C no split | bot must use one task with `select!` (needs D7-A) and a write stalls reads |

### D9 — Buffered writer and write cancellation semantics (L6) — **(changed in rev. 2: `pending_len`, documented backlog)**

**Recommended: accept.** One write and one flush per message from a reused buffer (hot path for the TCP voice
tunnel), a defined behaviour when a send future is dropped (tail written by the next send, `pending_len()` exposes
the backlog, a cancelled message may still be delivered), and the handshake password kept out of the reused buffer.
Alternative: keep `write_frame`'s three awaits per message and document "never cancel a send" (the bot's writer task
never cancels anyway). Non-breaking either way.

### D10 — TLS client-certificate hook (L8) — **(changed in rev. 2: verifier stays private)**

| Option | Breaking | Notes |
| --- | --- | --- |
| **A (recommended)** `client_config_with_client_auth` + `connect_with_config`; `AcceptAnyServerCert` stays private | no | covers Mello's PKCS#1 RSA keys and rumble's PKCS#8 keys; one shared config per identity; no provider knob (ADR-0007) |
| B builder struct `ClientConfigBuilder { client_auth, provider }` | no | more surface; a provider knob invites a second provider, against ADR-0007 |
| C nothing; each consumer copies the verifier (as rumble did) | no | duplicates security-relevant code in every consumer |

### D11 — `version_v1` (L9)

| Option | Behaviour change | Notes |
| --- | --- | --- |
| **A (recommended)** send v1 (clamped, as upstream) **and** read v1 as fallback | servers ≥ 1.5 ignore v1 when v2 is present (`ProtoUtils.cpp:10-15`): none there. Pre-1.5 servers see a 1.5.0 client instead of an unknown one and are classified `Legacy`, so audio sending fails with `LegacySendingNotSupported` instead of sending packets the server cannot parse | upstream and pymumble parity; does not add pre-1.5 support |
| B read fallback only | pre-1.5 detection as in A, client still unknown to old servers | |
| C nothing | pre-1.5 servers are silently mis-handled (protobuf audio, client seen as version 0) | |

Side effect of A and B on rumble: against a pre-1.5 server it logs a warning for every audio frame
(`rumble/net/bridge.rs:914`).

### D12 — Voice receive (L10), three independent items — **(changed in rev. 2: b includes the per-channel slice fix)**

| Item | Recommendation | Why |
| --- | --- | --- |
| a. `forget_sender` / `forget_all_senders` | **accept** | Mello drops the decoder on user removal (`client.py:291-293`); session ids return to a pool and are reused (`mumble@08ac9b7:src/murmur/Server.cpp:1503,1748`), so a stale decoder state would carry over to another user; rumble's `UserRemove` handler (`rumble/net/bridge.rs:1001-1009`) can call it later |
| b. `DecodeChannels::Stereo` | accept, low priority | upstream decodes everything as stereo (`AudioOutputSpeech.cpp:81-84`); Mello decodes stereo (`client.py:243`); a mono decoder yields a correct downmix (verified), so this is fidelity, not correctness; receiving is off in Mello (`client.py:121`). Needs the `[..samples * channels]` fix and a mono-packet test |
| c. `decode_packet_raw` | **accept** | lets a bot that does not consume audio decrypt and dispatch UDP packets (pings, crypt stats) without paying an Opus decode per packet per speaker per bot (goal 1, performance) |

All additive; `VoiceEvent` unchanged.

### D13 — Pre-sync message log (L11) — **(changed in rev. 2: corrected inventory)**

**Recommended: defer.** Murmur produces the whole pre-sync burst synchronously (§2), so only `CodecVersion`, the
entry channel's `PermissionQuery`, and a codec warning `TextMessage` sent only by servers with Opus disabled
(`Messages.cpp:404-409`) are lost; root permissions already arrive in `ServerSync.permissions`
(`src/handshake.rs:187`), and the bot can re-query channel permissions. If accepted: opt-in through
`ConnectionOptions::with_presync_log(true)`, never through `HandshakeOutcome` (rumble builds it by struct literal).

### D14 — rumble verification tooling (R1)

| Option | Notes |
| --- | --- |
| **A (recommended)** `apt-get install libasound2-dev` in the work container | container-level only, nothing committed; download verified here |
| B stub `alsa.pc` on `PKG_CONFIG_PATH` | no install; enough for `cargo check`/`clippy`, which never link |

### ADR

The accepted items are recorded in **ADR-0012 "librumble bot-readiness changes"**
(`docs/decisions/0012-librumble-bot-readiness.md`, drafted, Accepted); it also amends ADR-0007 (D4) and closes Q-C.

---

## 10. Response to review

All 16 points are accepted; none is rejected. Where the plan adopts a different fix from the one the review
suggested, the reason is given.

| Point | Response | Where |
| --- | --- | --- |
| M1 AWS-LC upgrade hidden in L4 | Accepted and measured: the exact lock delta (`aws-lc-rs 1.19.0`, `aws-lc-sys 0.47.0`, …) and a green musl run of all 87 lib tests (CC builder, static-pie) are in §2. `-p aws-lc-rs -p tokio-rustls` added to the update command, musl re-verification is L4's proof, R1's allowed lock delta includes L4's transitive crates listed in the commit body, D6 states the native upgrade. | §2, §5.2 L4/R1, D6 |
| M2 secrets in derived `Debug` | Accepted and widened: besides `Credentials`, `HandshakeOutcome` and the connection types, `Message` (`CryptSetup`, `Authenticate`) and `CryptSetupUpdate` also print key material. New mandatory task LS before the lanes split; connection types get length-only `Debug`; `Authenticate` is encoded in a `Zeroizing` buffer, not the reused `out`. Residual copies in prost fields are documented. | §1 item 5, §3.4, §3.7, §5.2 LS |
| M3 TLS path untested, close semantics wrong | Accepted. `FrameReader` passes transport `UnexpectedEof` through; `next_event` maps it and `Ok(None)` to `Closed`; §3.5 states that both halves must be dropped; `shutdown()` writes the pending tail before `close_notify`. Three TLS tests added (abrupt close in L1+L5, concurrent split with >16 KiB records and shutdown in L7). | §2, §3.3, §3.5, §5.2 |
| m1 2× buffer bound, pinning | Accepted with a combined fix: exact reserve once the header is validated, copy-out of payloads up to 64 KiB, buffer replacement after a zero-copy large payload. Peak ≈ limit + 64 KiB; test `frame_reader_reserves_at_most_one_frame`. | §3.3 |
| m2 exact path pre-allocates | Accepted: incremental `take(size).read_to_end`; test `read_frame_does_not_preallocate_the_announced_size`. | §3.2, §5.2 |
| m3 writer backlog, "cancelled" sends execute | Accepted: documented on every `send_*`, `pending_len()` added. Refusing to append was not chosen: it would add an error a valid message can trigger, which rumble treats as fatal. | §3.4, §4 |
| m4 pre-sync `TextMessage` | Accepted: inventory corrected (`Messages.cpp:404-409`); D13 recommendation unchanged. | §2, D13 |
| m5 L0 vs non-goals | Accepted: formatting-only exception stated; D5 lists the 130-column and `style_edition` alternatives. The workspace-wide gate is kept, because near's gate is workspace-wide. | §1, D5 |
| m6 no integration step | Accepted: branch per lane, fixed merge order B, C, D, E, A, `lib.rs` owned by lane C, module-local test doubles, task L13 runs the full gate after the merges. | §5.1, §5.2 L13 |
| m7 `Copy` on `ConnectionOptions`, limit 0 | Accepted: `Copy` dropped; `FrameLimit::MIN = 64 KiB` (D1 range changed). | §4 L1, D1 |
| m8 API surface | Accepted: no `read_frame_limited`/`read_message_limited`/`perform_handshake_with`; `FrameReader`, `decode_frame`, `encode_frame_into`, `from_legacy_version` are `pub(crate)`; the verifier stays private (no provider knob). The rustls exposure point is noted: `ClientConfig`/`TlsStream` were already in the API at `d3769ce`, so L8 adds no new rustls-major dependency. | §3.6, §4, D10 |
| m9 missing tests | Accepted: stereo decoder fed mono packets (with the `[..samples * channels]` fix), raw path crypt counters, raw legacy path, EOF before `ServerSync`, lowering the limit mid-frame, shutdown tail, fixture subject `CN=example.org`. | §5.2 |
| m10 `VoiceSession` single owner | Accepted as a documented WP-B01 constraint; allocation-free encode listed as a follow-up non-goal. | §1, §3.5 |
| m11 `PingStats` escape hatch | Accepted: the non-goal names `send_raw(MessageType::Ping, &full_ping)`. | §1 |
| m12 opusic-sys pinning, cargo-deny | Accepted: exact pin and licence allow-list belong to the consumers (WP-N01); `cargo deny check advisories` runs in L4 if installed (it is not in this container). | §1, §5.2 L4 |
| m13 L1 then L5 rewrite the same path | Accepted: L1 and L5 are one task when D7-A is accepted; L1 alone only if D7 is rejected. | §5.1, D7 |

---

## 11. Owner decisions (answers to rev. 2)

| ID | Answer | Effect on the plan |
| --- | --- | --- |
| D1 | Accepted (A). Owner reminder: the server always announces its limits, so `ServerConfig` handling must cover them. | Frame limit as designed; `ServerConfig` is tracked inside the library (§3.2.1), including live partial updates; the incoming frame limit stays application-chosen and is not derived from `ServerConfig` (§3.2). |
| D2 | **Changed**: the library must handle limits itself, not ask callers to pre-check. Track the announced limits (client defaults before `ServerConfig`, live partial updates, shared between split halves); `send_text_message` and every other limited send reject an over-limit message with a distinct recoverable error, nothing written, connection usable, documented as non-fatal; the error type may change; R1 adapts rumble to show or log it instead of disconnecting; check functions public only if useful. | §1 item 2, §3.2.1, §3.5, §3.8, §4 (L2, L5-L7), tasks L2 and L2b (added), R1, D2 rewritten. `check_text`/`check_texture` stay public (sizing before a send); the per-message checks moved into `OutgoingMessage`. |
| D3 | Accepted (B). | L3 as planned. |
| D4 | Accepted: amend ADR-0007 (opusic-sys is at least as reliable as the unmaintained audiopus_sys). | Recorded in ADR-0012; WP-N01 drops `LIBOPUS_STATIC`/`CMAKE_POLICY_VERSION_MINIMUM`. |
| D5 | Accepted (A: `max_width = 120`, `use_small_heuristics = "Max"`). | L0. |
| D6 | Accepted (floors, AWS-LC 0.47). | L4. |
| D7 | Accepted (A). | L1+L5 merged. |
| D8 | Accepted (A). | L7. |
| D9 | Accepted. | L6. |
| D10 | Accepted (A): lets the bot present its registered identity certificate. | L8. |
| D11 | Accepted (A). | L9. |
| D12 | As recommended: (a) yes, (b) low priority, (c) yes. | L10 ordered a, c, b. |
| D13 | Deferred: pymumble-typed processes pre-sync messages in its normal dispatch loop, but librumble loses only `CodecVersion`, one `PermissionQuery` and the codec warning, so it is not urgent. | L11 not scheduled. |
| D14 | Accepted: install `libasound2-dev` for R1 if apt works, stub `alsa.pc` otherwise. | R1 step 1. |
