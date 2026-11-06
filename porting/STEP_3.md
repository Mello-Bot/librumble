# STEP_3: Handshake / connection state machine

## Status
DONE

## Goal
Port §6's client-initiated handshake sequence (Version → Authenticate → Reject-or-[CryptSetup,
ChannelState*, UserState*] → ServerSync) as an explicit driver over STEP_2's plain (not-yet-TLS)
framing, plus the building blocks for §6.1 point 6's periodic TCP ping — per the master roadmap's
step 3 (`libmumble/porting/PORTING.md` §12).

## Master spec
See STEP_1.md's "Master spec" note — `libmumble/porting/PORTING.md` stays read-only; this repo owns
only its own execution logs. Relevant sections: §6 (connection state machine, in full), §4.3 (message
catalog — field names for `Version`/`Authenticate`/`Reject`/`ServerSync`/`CryptSetup`/`ChannelState`/
`UserState`/`Ping`), §10 (no timeout callbacks — wrap with `tokio::time::timeout` at the call site).

## Prerequisites
STEP_2 (`tcp::{read_frame, write_frame, MessageType, Frame}`).

## Scope

### Included
- `message.rs`: a typed `Message` enum bridging `tcp::Frame` into decoded protobuf messages
  (`Version`, `Authenticate`, `Ping`, `Reject`, `ServerSync`, `CryptSetup`, `ChannelState`,
  `UserState`, plus `Other(Frame)` for the remaining §4.3 catalog entries this step doesn't need
  yet), `read_message`/`write_message`, `MessageError`.
- `handshake.rs`: `ClientInfo`, `Credentials`, `HandshakeOutcome`, `HandshakeError`,
  `perform_handshake()` — sends `Version`+`Authenticate` immediately (§6.1 point 2), loops until
  `Reject` (→ `Err`) or `ServerSync` (→ `Ok`), accumulating `CryptSetup`/`ChannelState`/`UserState`
  seen along the way (§6.1 points 3-5).
- `ping.rs`: `PING_INTERVAL` (5000ms default, §6.1 point 6), `PingStats` (`good`/`late`/`lost`/
  `resync`, all-zero until STEP 6 wires real OCB2 bookkeeping), `build_ping_message`, `send_ping`.

### Excluded (deferred)
- TLS (STEP 4) — `perform_handshake` is generic over `AsyncRead + AsyncWrite`, so a TLS stream will
  satisfy it unchanged once STEP 4 exists.
- A concurrent, timer-driven ping loop (`tokio::select!` between reading and a `tokio::time::Interval`
  tick) — §6.1 point 6 requires firing **both** a UDP-protobuf `Ping` and the TCP `Ping` on every
  tick; building only the TCP half now and wiring a loop around it would misrepresent that dual-ping
  semantics as complete. `ping.rs` ships the parts that don't depend on UDP existing (the interval
  constant, the stats shape, the message builder); the actual driver is deferred to STEP 5 (UDP
  exists) or STEP 8 (final API assembly).
- Internal handshake timeout (`iConnectionTimeoutDurationMsec`, §6.3, value still ⚠️ TO VERIFY in the
  master doc) — per §10, the async model doesn't need a timeout-callback mechanism; documented as the
  caller's responsibility via `tokio::time::timeout(...)`.
- `ChannelState`/`UserState` as a *standing* update stream for the connection's lifetime (§6.1 point
  3) — `HandshakeOutcome` only accumulates what arrives before `ServerSync`; ongoing handling belongs
  to the final connection/event API (STEP 8).
- TCP-ping-timeout / in-flight-ping-cap enforcement (§6.1 point 7, `iMaxInFlightTCPPings`) — no
  concurrent ping loop exists yet to time out.

## Original-source references
- `mumble/src/mumble/ServerHandler.cpp:186-268` (TLS-connected → Version/Authenticate send, UDP
  socket open — UDP part not ported, see Excluded).
- `mumble/src/mumble/Messages.cpp:86-112` (`Reject` handling), `:122-156` (`msgServerSync`),
  `:1075-1099` (`msgCryptSetup`, three-shape distinction — this step stores whatever `CryptSetup`
  arrives without yet distinguishing the three shapes, since nothing consumes it until STEP 6).
- `mumble/src/mumble/ServerHandler.cpp:597-650` (`sendPingInternal`, dual TCP+UDP ping per tick).
- `mumble/src/mumble/Settings.h:487` (`iPingIntervalMsec` default, 5000ms).

## C++ → Rust mapping
| C++ element | Rust counterpart | Crate/module |
|---|---|---|
| `ServerHandler::serverConnectionConnected` (Version/Authenticate send) | `perform_handshake` (send half) | `mumble-client::handshake` |
| `Messages::msgReject`/`msgServerSync`/`msgCryptSetup`/`msgChannelState`/`msgUserState` dispatch | `perform_handshake`'s read loop, matching on `message::Message` | `mumble-client::handshake` |
| Fork's absent `Pack`↔`Message.hpp` mirror (§3) for these specific types | `message::Message` enum decoding straight into `mumble-proto` types | `mumble-client::message` |
| `ServerHandler::sendPingInternal` (TCP half only) | `ping::build_ping_message`/`send_ping` | `mumble-client::ping` |
| `iPingIntervalMsec` | `ping::PING_INTERVAL` | `mumble-client::ping` |
| `Connection::Feedback::timeout` callback (§10, mechanism-not-policy) | *(nothing — caller uses `tokio::time::timeout`)* | — |

## Tasks
- [x] `message.rs`: `Message` enum, `read_message`/`write_message`, `MessageError`.
- [x] `handshake.rs`: `ClientInfo`/`Credentials`/`HandshakeOutcome`/`HandshakeError`,
      `perform_handshake`.
- [x] `ping.rs`: `PING_INTERVAL`, `PingStats`, `build_ping_message`, `send_ping`.
- [x] Add `prost` as a direct `mumble-client` dependency (user sign-off obtained — already-approved
      version 0.14.4, zero new crates in the dependency graph, needed directly for the
      `prost::Message`/`prost::DecodeError` bounds in `message.rs`).
- [x] Wire `pub mod message; pub mod handshake; pub mod ping;` into `mumble-client`'s `src/lib.rs`.
- [x] Unit tests: message round-trip, unrecognized-type passthrough, decode-error surfacing,
      full handshake happy path (including asserting the client sends `Version` then `Authenticate`,
      in order, unprompted) using `tokio::io::duplex`, handshake-rejected path, ping message
      round-trip, ping interval value.
- [x] `cargo build --workspace`, `cargo test --workspace` (15 passing tests in `mumble-client`),
      `cargo clippy --workspace --all-targets` all clean.

## Deviations from the spec
- **[DEV-8] `perform_handshake` takes any `AsyncRead + AsyncWrite`, not a `TcpStream` specifically.**
  Same rationale as STEP_2's DEV-6: testable without sockets now, and exactly what STEP 4's TLS stream
  needs to slot into unchanged later.
- **[DEV-9] No internal timeout inside `perform_handshake`.** A deliberate reading of §10's guidance
  ("no need for [timeout] callbacks... `tokio::time::timeout(...)` wraps the awaited operation
  directly"), applied here for the first time. Also sidesteps needing to resolve §6.3's outstanding
  ⚠️ TO VERIFY default for `iConnectionTimeoutDurationMsec` — that value only matters to whatever
  code chooses to wrap the call with a timeout, not to this function.
- **[DEV-10] `HandshakeOutcome` accumulates only handshake-phase `ChannelState`/`UserState`, not a
  standing subscription.** PORTING.md §6.1 point 3 is explicit these keep arriving for the
  connection's whole lifetime; modeling that properly needs the event-stream API design that's
  explicitly STEP 8's job (§10). Building a partial, throwaway version of it here would likely need
  redoing. Flagged so STEP 8 doesn't miss that `handshake.rs`'s accumulation was always meant to be
  provisional.
- **[DEV-11] No concurrent per-tick ping driver.** See "Excluded" above — `ping.rs` intentionally
  stops short of a `tokio::select!` loop because a faithful one needs UDP (STEP 5) to exist, and a
  TCP-only "periodic ping" would contradict §6.1 point 6's explicit both-transports-every-tick
  semantics.
- **[DEV-29] (post-hoc correctness fix, added after STEP 8) `ClientInfo::version_v2` now defaults to
  a real Mumble protocol-compatibility version (`handshake::PROTOCOL_VERSION = (1, 5, 0)`), not `0`,
  and gained a `pack_version_v2(major, minor, patch)` helper.** Originally `ClientInfo` derived
  `Default`, which silently zeroed `version_v2`; the `live_compat` example then hand-packed
  `1u64 << 32` (major=0, minor=1, patch=0) intending to report *this crate's own* `0.1.0` package
  version. Both are the same underlying mistake: `version_v2` is not a place to put this port's own
  release number — it is the one field upstream servers actually branch on for legacy-compatibility
  behavior. Confirmed directly against source (not assumed): upstream `MumbleProtocol.h`'s
  `PROTOBUF_INTRODUCTION_VERSION = Version::fromComponents(1, 5, 0)` gates the protobuf-vs-legacy TCP
  framing choice, and `murmur/Messages.cpp` has further `m_version <`/`>=` gates against real
  historical release numbers (`1.2.1`, `1.2.2`, `1.4.0`). Reporting `0.0.0` (the old `Default`) or
  `0.1.0` (the example's hand-rolled value) would make a real server believe this is a genuinely
  ancient, pre-protobuf client and apply legacy fallbacks this port neither needs nor correctly
  implements, since it only ever speaks the current protobuf-era wire format (§4, §5). `1.5.0` mirrors
  exactly what `libmumble` itself reports (`libmumble/src/Lib.cpp:20-22`'s hardcoded `{1, 5, 0}`).
  `ClientInfo` now hand-implements `Default` instead of deriving it, and the `live_compat` example
  was updated to pick up `version_v2` from `..Default::default()` instead of hand-packing a bit
  pattern encoding the wrong concept. Two regression tests added
  (`pack_version_v2_matches_the_confirmed_bit_layout`, `client_info_default_reports_protocol_version_not_zero`).
- **[DEV-30] (post-hoc completeness fix, added after STEP 8) `message.rs` now decodes the full
  0..=26 wire-type catalog into named `Message` variants, not just the subset the handshake/ping/
  STEP_8 event stream originally needed.** This module's original policy — decode only what's
  currently called, leave the rest as `Message::Other` — meant each not-yet-decoded type was only
  discovered missing when a downstream consumer (`rumble`) hit it live: first `PermissionDenied`,
  then `ServerConfig`, reported one at a time as real gaps. Since every remaining catalog entry is a
  plain `prost::Message` impl with no special handling needed, decoding all of them up front is purely
  mechanical (no design cost) and removes the "reactive one-at-a-time discovery" failure mode entirely
  — `read_message`'s match is now exhaustive over `Ok(MessageType::_)` by construction, so a
  hypothetical future 28th message type without a matching arm would fail to *compile*, not silently
  decode to `Other` in production. One entry needed special handling rather than a plain
  `prost::Message::decode`: **`UdpTunnel`** (wire ID 1) does have a generated
  `mumble_proto::tcp::UdpTunnel { packet: Vec<u8> }` struct, but decoding the frame payload through it
  would be wrong — confirmed directly from the proto source, whose own doc comment on `UDPTunnel`
  reads "Not used. Not even for tunneling UDP through TCP," matching PORTING.md §5.1's analysis that a
  real server puts the *raw* UDP-format bytes (§5's `NetHeader`-tagged `Audio`/`Ping`, or the legacy
  varint format) directly as this TCP frame's payload, not wrapped in that protobuf message. `Message::
  UdpTunnel` now carries the raw `Bytes` straight through instead, with a dedicated test proving
  genuinely-non-protobuf bytes survive unmodified rather than being fed into (and potentially silently
  mis-parsed by) `UdpTunnel::decode`. Added a completeness-guard test
  (`every_known_message_type_id_decodes_to_a_named_variant_never_other`) iterating all 27 known IDs so
  this property is enforced going forward, not just true at the moment this was written.

## Acceptance criteria
- [x] `perform_handshake` against a scripted `CryptSetup` → `ChannelState` → `UserState` →
      `ServerSync` sequence returns an `Ok(HandshakeOutcome)` with `session`/`max_bandwidth`/
      `welcome_text`/`permissions` correctly extracted and the three accumulated messages present.
- [x] The client's own outgoing `Version` then `Authenticate` (in that order, with `opus = true`) are
      verified by reading them back off the other end of an in-memory duplex stream — not just
      asserted by inspection of the code.
- [x] `perform_handshake` against a scripted `Reject` returns `Err(HandshakeError::Rejected(_))`
      carrying the server's reason.
- [x] `ping::PING_INTERVAL` equals 5000ms; `build_ping_message`/`send_ping` round-trip through
      `message::read_message` with the right `good`/`late`/`lost`/`resync`/`timestamp` fields.
- [x] `read_message` correctly falls back to `Message::Other` for a wire type ID outside the 8 typed
      variants (and outside the known 0..=26 range), and surfaces a genuine decode failure
      (truncated varint) as `MessageError::Decode`, not a panic or a silently-wrong default value.

## Notes / open questions carried forward
- §6.1 point 4's three `CryptSetup` shapes (initial key exchange vs. decrypt-IV resync vs.
  client-initiated resync request) are not yet distinguished — `HandshakeOutcome.crypt_setup` just
  holds whatever arrived. STEP 6 (`CryptOCB2`) is where that distinction actually matters; revisit
  there.
- §6.1 point 7's `iMaxInFlightTCPPings` cap and §6.3's `iConnectionTimeoutDurationMsec` default remain
  ⚠️ TO VERIFY in the master doc itself — neither blocks this step (see DEV-9 and the ping-driver
  deferral), but whoever builds the real concurrent driver (STEP 5/8) will need those values.
