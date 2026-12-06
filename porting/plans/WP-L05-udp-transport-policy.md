# WP-L05 — librumble: the voice transport policy (UDP or TCP tunnel) and the crypt-resync rule

**Status:** Draft rev. 1 (2026-12-06), for adversarial review and owner decisions. The answers to §9 are to be recorded in
ADR-0052 (number reserved, file not written until the owner has answered). Planning only: nothing is built or changed
by this document.
**Target repository:** `librumble`, base `main` at `6132f2e` (WP-L03 and WP-L04 merged), crate `mumble-client`.
**Consumers that align afterwards:** `rumble` (`origin/main` `32e10d7`, pins librumble `188f1da`; its STEP 9.6, which
moves the pin to `6132f2e` and adopts WP-L03/WP-L04, is in progress on `wip/step-9.6` and must merge first) in
`rumble/planning/WP-R02-rumble-tunnel-and-udp.md` part 2; `librumble-bot` (`origin/main`, code at `dbd1b79`) only when
the owner says so (§7.2). `near` builds on `librumble-bot` and changes nothing.
**Compatibility bar:** every change is additive. `rumble` and `librumble-bot` compile and behave unchanged after a pin
move to this WP's last commit without any code change (the one deprecation, `udp::UdpFallbackPolicy`, is used by
neither consumer, §4). A scratch prototype of the bot's alignment passes the bot's unit tests before the API is fixed
(task T7).
**Origin:**
- CLAUDE.md of both repositories: behaviour that both `rumble` and `librumble-bot` need belongs to the lowest common
  layer. Both implement a UDP/tunnel policy and a resync rule today, differently (§2.3, §2.4), and neither is the
  official client's.
- `rumble/planning/WP-R02-rumble-tunnel-and-udp.md` part 2 ("confirm-first UDP policy" is wrong) and its review of
  `ResyncPolicy`.
- WP-L03 §1 non-goals listed "no UDP liveness or UDP/tunnel switching rule" as out of scope; this WP takes it up.

## Owner decisions already taken (2026-12-06, recorded as given)

| Id | Decision |
| --- | --- |
| O-1 | **Align to the official client.** A connection starts on UDP and falls back to the TCP tunnel when UDP stops working. While on the tunnel the client **keeps sending UDP pings**, so that voice returns to UDP when UDP works again. |
| O-2 | **Force TCP.** The user can force the tunnel (rumble: a "Force TCP" setting, upstream's "TCP compatibility mode", rumble `MISSING_FEATURES.md`, upstream PR #7302). Forced, voice goes through the tunnel **and no UDP ping is sent**. |
| O-3 | **"UDP broken" is remembered per server**, as upstream does. rumble persists it in its settings; the library only exposes the state and a hint of what to remember, and persists nothing. |
| O-4 | **UI (rumble):** an icon with a tooltip describing the state (UDP / TCP fallback / TCP forced), not in the status bar. Placement is decided in WP-R02 (R-D1). |
| O-5 | **Verification:** automated tests only (sans-IO state-machine tests and Tokio paused-clock tests). No live firewall test, no real-Murmur step in this WP. |

**Finding on O-1 (for the owner's information, not a new decision).** Upstream changed in this very area recently.
Up to v1.5.915 and in v1.6.870 the client sent a UDP ping with **every** TCP ping, whatever the transport. PR #7302
(`aeb7b719`, merged as `d0f5914b` on 2026-08-29, back-ported to v1.5.939) skips it when `TcpModeEnabled() || !bUdp`
(`mumble@ca092bfa:src/mumble/ServerHandler.cpp:635-648`). Its commit message gives Force TCP as the only reason
(#4881), but the `|| !bUdp` half also stops the pings after an automatic fallback, and for a server remembered as
broken from the start of the connection. Since then the official client cannot return to UDP within a connection, and
a server once remembered as broken stays on TCP on every later connection (§2.1). O-1 follows the pre-#7302 behaviour
for the fallback and the post-#7302 behaviour for Force TCP, which is what #7302 says it wants. This plan implements
O-1 as given.

**Correction to the brief.** The brief said librumble-bot "already implements the upstream rule". It does not: since
ADR-0014 D11 rev. 6 the bot decides on recent UDP pongs after pymumble-typed (15 s without a pong → tunnel; two
consecutive pongs → UDP), not on upstream's good-packet counters (§2.3). Which rule the library adopts is therefore an
open decision (D-1), not a port of the bot's code.

## Citation conventions

| Prefix | Revision |
| --- | --- |
| `src/…` | librumble `6132f2e`, `crates/mumble-client/src/` |
| `bot/…` | `librumble-bot` code at `dbd1b79` (= `origin/main` `a299bd6`, which adds documentation only); `bot/src/` = `crates/mumble-bot/src/`; ADR-0014 at `bot@a299bd6:docs/decisions/ADR-0014-librumble-bot.md` |
| `rumble/…` | `rumble@32e10d7`; `net/` = `crates/rumble/src/net/` |
| `mumble@ca092bfa:…` | upstream `mumble-voip/mumble` at `ca092bfa` (blobless clone, read with `git show`; the same clone WP-L03 used). Older tags read the same way (`v1.5.915`, `v1.5.939`, `v1.6.870`) |

---

## 1. Goal, scope and non-goals

### Goal

One implementation, in `mumble-client`, of the two voice-transport rules a Mumble client needs, without I/O and
without a clock of its own:

| Id | Rule |
| --- | --- |
| L05-1 | **Transport policy:** which transport outgoing voice uses (UDP or the TCP tunnel), when to send a UDP ping, when to fall back and when to return, with the user's Force TCP mode and the per-server "UDP broken" memory as inputs, and state changes as outputs |
| L05-2 | **Resync rule:** when a UDP datagram that does not decrypt asks the server for a crypt resync (an empty `CryptSetup`) |

### In scope

| Id | Change | Kind |
| --- | --- | --- |
| L05-1a | New module `transport`: `TransportMode`, `VoiceRoute`, `TransportState`, `FallbackCause`, `TransportChange`, `TransportPolicy` (sans-IO state machine), constants `UDP_LOSS_AFTER`, `UDP_RECOVERY_PACKETS` | additive |
| L05-1b | `TransportPolicy::observe(&Message, &VoiceCryptState, now)` convenience: reads the server's `good` from a TCP `Ping` and the local `good` from the crypt state | additive |
| L05-2 | `voice::ResyncRule` and `voice::RESYNC_AFTER` | additive |
| L05-3 | `udp::UdpFallbackPolicy` marked `#[deprecated]`, pointing to `transport::TransportPolicy` (D-5) | additive (warning only) |
| L05-4 | Docs: module docs of `transport` with a `no_run` `select!` example (`next_event`, `KeepAlive::tick`, the UDP socket), `voice` and `udp` doc fixes, README "Status" bullet, work log `porting/WP-L05.md` | docs |

### Non-goals

- **No socket and no task in librumble.** The library opens no UDP socket, sends nothing, spawns nothing; the policy
  returns decisions and the consumer acts on them (as `ping::Liveness`). Sending the UDP ping, encoding and
  decryption stay with `VoiceSession` and the consumer (WP-L02, WP-L04 APIs).
- **No persistence.** O-3: the library says what to remember; the consumer stores it.
- **No change to `ping::KeepAlive`, `ping::Tick` or `Connection`.** `Tick` is exhaustive on purpose (ADR-0050 D-11);
  the transport policy is fed at `Tick::Ping` by the consumer, not through a new `Tick` variant (D-3).
- **No UDP round-trip statistics** (upstream's `accUDP`, the bot's `udp_rtt`). The policy needs no ping timestamps
  (§3.3); a consumer that measures RTT keeps its own matcher.
- **No proxy support.** Upstream also forces TCP when a proxy is configured (`NetworkConfig.cpp:119-136`); neither
  consumer has a proxy setting. A consumer with one passes `TransportMode::ForceTcp`.
- No application wording (rumble's chat texts and tooltip stay in rumble; the library only names the cause).
- No new crate and no new feature: the module uses `tokio::time::Instant` (feature `time`, always on since WP-L03).

---

## 2. Evidence

### 2.1 The official client (`mumble@ca092bfa`, the client unless marked "Murmur")

**State.** `bool bUdp` per `ServerHandler`, `true` at construction (`ServerHandler.cpp:120`), set to `false` when a
connection starts (`:487`) and, once TLS is up, to the remembered value for the server
(`bUdp = database->getUdp(qbaDigest)`, `:834`). `qbaDigest` is the SHA-1 of the server certificate's **public key**
DER (`:833`), not of the certificate. `Database::getUdp` returns `true` unless the digest is in the `udp` table;
`setUdp(digest, false)` inserts it, `setUdp(digest, true)` deletes it (`Database.cpp:775-793`).

**Force TCP.** `NetworkConfig::TcpModeEnabled()` is `bTCPCompat` ("Force TCP mode" in the Network settings,
`Settings.h:470`, `NetworkConfig.ui`) or any configured proxy (`NetworkConfig.cpp:119-136`). It is read on every
packet, so changing it applies at once to the running connection.

**Outgoing voice.** `sendMessage(data, len, force)`: unless `force`, voice goes through the tunnel when
`TcpModeEnabled() || !bUdp` (plaintext `UDPTunnel` message), else over UDP, encrypted (`:335-358`).

**Ping cadence.** One ticker, `iPingIntervalMsec` = 5 000 ms (`Settings.h:486`), started at `connectToHost`
(`:497-502`; `tTimestamp` restarts at the same point). Each tick (`sendPingInternal`, `:614-674`), once TLS is up:
the liveness check of WP-L03, then **one UDP ping** (with `force = true`, so always over UDP, never tunnelled), then
one TCP `Ping` carrying the client's crypt counters `good/late/lost/resync` (`:650-656`). The UDP ping is skipped
when there is no UDP socket or no valid crypt state (`:326-333`) and, since #7302, when `TcpModeEnabled() || !bUdp`
(`:635-648`). Up to v1.5.915 and in v1.6.870 it is unconditional (`git show v1.5.915:src/mumble/ServerHandler.cpp`,
`if (qusUdp) {` at `:585`).

**Fallback and return** are decided only when a TCP `Ping` arrives (`message()`, `:689-733`):
1. `m_statsRemote.good = msg.good()` (the server's count of the client's datagrams it decrypted), `iInFlightTCPPings =
   0`.
2. **Fallback** if `(remote.good == 0 || local.good == 0) && bUdp && tTimestamp.elapsed() > 20 s` (`:708-709`):
   `bUdp = false`; unless Force TCP, a message box names the cause — remote and local 0: "UDP packets cannot be sent
   to or received from the server"; remote 0: "cannot be sent to the server"; local 0: "cannot be received from the
   server" (`:711-720`) — and `database->setUdp(digest, false)` (`:722`).
3. **Return** else if `!bUdp && remote.good > 3 && local.good > 3` (`:724`): `bUdp = true`; unless Force TCP, "UDP
   packets can be sent to and received from the server. Switching back to UDP mode." and
   `database->setUdp(digest, true)` (`:725-731`).

**The counters are cumulative for the connection.** `m_statsLocal.good` is incremented on every datagram that
decrypts (`CryptStateOCB2.cpp:209`), ping echoes and voice alike, and is never reset (`setKey` does not touch it;
`CryptState.h:43-46`). Consequences:
- The fallback condition can only hold while one counter is still **0**: once UDP has worked in both directions, a
  break later in the connection is never detected; voice keeps going to a dead UDP path until the connection ends.
- The return condition (`> 3`, i.e. at least 4 good datagrams each way) is reached about 15-20 s after UDP starts
  working, with one UDP ping (and its echo) per 5 s tick — but only if UDP pings are sent (pre-#7302, or O-1).
- With #7302, after a fallback or with a remembered-broken server, no UDP datagram is ever sent again: `remote.good`
  stays where it was and the server never learns the client's UDP address, so it never sends to it. A server
  remembered as broken stays on TCP for good, unless the user deletes the database row.

**Resync rule** (`udpReady`, `:275-283`): when a datagram does not decrypt, send an empty `CryptSetup` if
`tLastGood.elapsed() > 5 s` **and** `tLastRequest.elapsed() > 5 s`, then restart `tLastRequest`. `tLastGood` restarts
on every datagram that decrypts (`CryptStateOCB2.cpp:224`), whether or not it then decodes. Both timers start when the
crypt state is created (`Timer(bool start = true)`, `Timer.h:15`; `CryptState.h:52-53`), so no request goes out in
the first 5 s of a connection. Tunnelled packets are never decrypted and never count.

**Murmur's side** (`src/murmur/Server.cpp`, `Messages.cpp`):
- The reply to a TCP `Ping` carries the server's counters of that client (`Messages.cpp:2173-2177`): the client's
  `remote.good`.
- A UDP ping from the client is echoed over UDP, always (`Server.cpp:1046-1056`, `sendMessage(..., force = true)`).
  The server learns the client's UDP address from its first datagram (`:1000-1012`).
- Voice to the client goes over UDP when `aiUdpFlag == 1` and the address is known (`:1099`). `aiUdpFlag` starts at 1
  (`ServerUser.cpp:34`), is set to 0 by every tunnelled voice packet from the client (`:1795`) and back to 1 by UDP
  voice from it (`:1038`). So the server's choice follows the client's: a client on the tunnel receives on the
  tunnel once it has talked, and the UDP ping echoes reach it over UDP all the same, which is what lets
  `local.good` grow during a fallback.

### 2.2 librumble today (`6132f2e`)

- `udp::UdpFallbackPolicy { tcp_mode_forced, udp_confirmed }` with `should_tunnel_over_tcp()`
  (`src/udp.rs:152-178`): a two-boolean truth table with "updating this flag is the caller's responsibility"; no rule,
  no clock. Neither consumer uses it (`git grep UdpFallbackPolicy` is empty in both).
- `VoiceCryptState::good()/late()/lost()/resync()` (`src/voice_crypto.rs:163-173`): `good` is incremented on every
  successful decrypt (`:382`), as upstream's. Tunnel decoding never touches the crypt state (WP-L02).
- `voice::build_resync_request()` (`src/voice.rs:258`), the message only; no rule.
- `ping::KeepAlive` (`src/ping.rs:146-186`): the 5 s keep-alive tick both consumers will use after WP-L03 alignment;
  first tick one interval after creation, `Delay` on missed ticks.
- `ping::PingStats` / `build_ping_message` carry the local counters in the TCP `Ping` (`src/ping.rs:191-209`).

### 2.3 librumble-bot (`bot@dbd1b79`, ADR-0014 D11 amended twice)

- `voice/udp.rs` (crate-private): `UdpPolicy` and `ResyncRule`.
  - Starts on UDP unless `known_broken` (an `Arc<AtomicBool>`, in memory for the bot's runtime, never persisted).
  - Every keep-alive tick sends one UDP ping on either transport (`task.rs:416-434`, fed by `VoiceCommand::PingTick`
    from the actor, `actor/live.rs:354`).
  - **Loss:** on UDP, a tick that finds no good pong for more than 15 s (`LOSS_AFTER`) → tunnel. Detects a break in
    mid-connection; up to 20 s with 5 s ticks.
  - **Recovery:** on the tunnel, 2 consecutive good pongs (`RECOVERY_PONGS`) → UDP; an unanswered ping or an unknown
    pong resets the run. A path whose RTT exceeds the tick never recovers.
  - Pong matching keeps the last 4 timestamps (also used for the `udp_rtt` statistics, `task.rs:503-508`).
  - `ResyncRule`: `on_good`, `on_failure` → request when no good datagram for more than 5 s and the last request more
    than 5 s ago; `last_request` starts as `None`, but `last_good` starts at creation, so the first possible request is
    also 5 s in — equivalent to upstream. `on_good` is also called for a datagram that decrypts but does not decode
    (`task.rs:497`), as upstream.
  - 13 unit tests (`udp.rs:204-376`); conformance tests against Murmur through a UDP relay with an outage
    (`tests/conformance.rs:713-816`: `udp_outage_is_repaired`, run with an 8 s outage, below the 15 s grace, and a
    22 s one, beyond it).
- `UdpMode { Auto (default), TunnelOnly }` (`config.rs:96-114`), public, `#[non_exhaustive]`: `TunnelOnly` binds no
  UDP socket at all (`voice/mod.rs:192-200`).
- The local counters reach the actor through `CryptCounters` (`voice/mod.rs:190`) for its TCP pings; the server's
  `Ping` reply is consumed by the actor (`actor/live.rs:377-380`) and **not** forwarded to the voice task today.
- ADR-0014 D11 states the deviation from upstream on purpose: upstream "neither notices a mid-connection break nor
  recovers".

### 2.4 rumble (`rumble@32e10d7`)

- `UdpPolicy` (`net/voice.rs:343-399`): **confirm-first.** Starts unconfirmed, so voice starts on the tunnel; UDP
  pings every 1 s until a UDP pong confirms, then every 5 s; unconfirms after 10 s without a UDP pong. Its own 1 s
  timer (`net/bridge.rs:985-988, 1146-1157`), separate from the TCP keep-alive.
- `ResyncPolicy` (`net/voice.rs:404-445`): a request at every 5th decrypt failure, at most one per 5 s; resets on a
  server-initiated resync. Not upstream's rule: it can ask while good datagrams still arrive (5 corrupted ones among
  good ones), and does not wait for 5 s of silence.
- Tunnel voice is plaintext since STEP 9.3 (WP-R02 part 1 done; `rumble/planning/STEP_9.3_dependency_refresh.md`).
- `NetEvent::UdpStateChanged { confirmed }` (`net/bridge.rs:245`): a chat line on loss only (`main.rs:773-786`);
  nothing in the roster.
- No Force TCP setting, no per-server memory.

### 2.5 Three rules side by side

| Aspect | Upstream (`ca092bfa`) | Owner (O-1..O-3) | bot | rumble |
| --- | --- | --- | --- | --- |
| Start | UDP, unless remembered broken | same | same (memory: runtime only) | tunnel until confirmed |
| UDP ping | each 5 s tick; not when forced or `!bUdp` (#7302) | each 5 s tick; not when forced | each 5 s tick | 1 s unconfirmed, 5 s confirmed |
| Signal | cumulative `good` counters, local and server-reported | — (D-1) | UDP pongs (timestamp match) | UDP pongs |
| Fallback | at a TCP pong > 20 s after connect, a counter still 0 | "when UDP stops working" | no good pong > 15 s, at a tick | no UDP pong > 10 s |
| Mid-connection break | never detected | wanted ("stops working") | detected (≤ 20 s) | detected (≤ 11 s) |
| Return | both counters > 3 (only reachable before #7302) | "when UDP works again" | 2 consecutive pongs | 1 pong |
| Memory | public-key digest, database | per server, consumer persists | in memory | none |
| Force TCP | tunnel, no UDP ping (#7302) | same | `TunnelOnly`: no socket | none |
| Resync | > 5 s no good decrypt and > 5 s since request | — | same as upstream | 5th failure, 5 s cooldown |

---

## 3. Design

### 3.1 Files touched

```
crates/mumble-client/src/lib.rs        + pub mod transport
crates/mumble-client/src/transport.rs  new: the policy, its types and constants, unit tests, module docs + example
crates/mumble-client/src/voice.rs      + ResyncRule, RESYNC_AFTER (next to build_resync_request), unit tests
crates/mumble-client/src/udp.rs        #[deprecated] on UdpFallbackPolicy; module doc line 1-3 fixed
crates/mumble-client/tests/transport_timeline.rs  new: paused-clock scenarios with KeepAlive (§5.2)
README.md, porting/WP-L05.md
```

### 3.2 The rule (L05-1), under D-1 (B), recommended

Inputs, all supplied by the consumer:
- `mode`: `Auto` or `ForceTcp` (O-2), changeable at any time;
- `udp_known_broken`: the remembered hint for this server (O-3), at creation;
- at each keep-alive `Tick::Ping`: nothing (the policy only answers whether a UDP ping is due);
- at each received TCP `Ping`: the server's `good` (field absent = 0, as `msg.good()` upstream) and the local
  `VoiceCryptState::good()`, and `now`.

State: the route (`Udp` or `Tunnel`), the mode, the last counters seen, and two instants, `local_rose_at` and
`remote_rose_at`, the time of the TCP pong at which each counter was last seen higher than before (both start at the
creation instant), plus the counters at the last fallback (`baseline`).

Rule, with `UDP_LOSS_AFTER` = 20 s and `UDP_RECOVERY_PACKETS` = 3:
1. **Start.** `ForceTcp` → state `Forced`, route `Tunnel`. Else `udp_known_broken` → `Fallback { RememberedBroken }`,
   route `Tunnel`, `baseline` = (0, 0). Else `Udp`.
2. **UDP ping.** `udp_ping_due()` is `true` unless the mode is `ForceTcp` (O-1, O-2). The consumer asks at each
   `Tick::Ping` and sends the UDP ping just before the TCP one, as upstream (it skips it itself when it has no socket
   or no crypt state).
3. **At each TCP pong** (`on_tcp_pong(remote_good, local_good, now)`), while `Auto`:
   - each counter that is higher than last time moves its `*_rose_at` to `now`; a counter that is **lower** than last
     time (a server that reset its counters) is taken as the new reference, with `*_rose_at = now`, never as a loss;
   - on UDP: **fall back** if `now − remote_rose_at > UDP_LOSS_AFTER` or `now − local_rose_at > UDP_LOSS_AFTER`. Cause:
     both stale → `CannotSendOrReceive`; remote stale → `CannotSend`; local stale → `CannotReceive` (upstream's three
     messages). Route `Tunnel`, `baseline` = the counters now. Returns `TransportChange::FellBack { cause }`;
   - on the tunnel (fallback): **return** when `remote − baseline.remote > 3` **and** `local − baseline.local > 3`.
     Route `Udp`, both `*_rose_at = now`. Returns `TransportChange::Recovered`.
4. **While `ForceTcp`**, a TCP pong only updates the counters; no state change, no event, nothing to remember
   (upstream writes the database only when not forced, `:711, 726`).
5. **Mode change** (`set_mode(mode, now)`, D-6 A): to `ForceTcp` → `Forced`. Back to `Auto` → the start rule again at
   `now`, with the memory as updated during the connection: `Udp` with both `*_rose_at = now`, or
   `Fallback { RememberedBroken }` with `baseline` = the counters now.

What this gives, with 5 s ticks:

| Case | Upstream literal | This rule (D-1 B) |
| --- | --- | --- |
| UDP blocked from the start, nothing remembered | fallback at the first TCP pong > 20 s (≈ 20 s + RTT) | **identical**: the counters are 0, `*_rose_at` = start |
| One direction blocked from the start | fallback, cause names the direction | identical |
| Remembered broken, UDP works now | pre-#7302: return when both > 3 (≈ 15-20 s); post-#7302: never | return when both > 3 since the baseline (0): **identical to pre-#7302** |
| UDP worked, then breaks mid-connection | never detected; voice lost until reconnect | fallback 15-30 s after the break (the last pong that saw a rise, + 20 s, at pong granularity) |
| Recovery after a mid-connection fallback | — | ≥ 4 fresh good datagrams each way: ≈ 15-20 s after UDP works again |
| Lossy path (some pings lost) | no fallback once counters > 0 | no fallback while any datagram per 20 s gets through each way; return needs 4 per direction, so no flapping faster than ≈ 20 s |
| Server not reporting `good` (a non-Murmur server answering `Ping` without counters) | falls back at 20 s, returns never | same as upstream (falls back, stays): documented (§8) |

The difference from upstream is only in what "0" is measured against: upstream compares with the start of the
connection, this rule with the last rise and the last fallback. At the start of a connection, where upstream's rule
applies at all, both give the same result.

### 3.3 API (L05-1a, L05-1b)

```rust
// transport.rs
/// Voice falls back to the tunnel when no good datagram was counted in one direction for longer than this
/// (upstream: 20 s since the connection started, `ServerHandler.cpp:708-709`).
pub const UDP_LOSS_AFTER: Duration = Duration::from_secs(20);
/// Voice returns to UDP when both directions counted more than this many good datagrams since the fallback
/// (upstream: `good > 3`, `ServerHandler.cpp:724`).
pub const UDP_RECOVERY_PACKETS: u32 = 3;

/// The user's choice (upstream's "Force TCP mode", `bTCPCompat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportMode { #[default] Auto, ForceTcp }

/// Where the next outgoing voice packet goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceRoute {
    /// Encrypted, over the UDP socket (`VoiceSession::encode_audio_frame_into`).
    Udp,
    /// Plaintext, in a TCP `UDPTunnel` message (`VoiceSession::encode_tunnel_audio_frame_into`).
    Tunnel,
}

/// The state a UI shows (O-4). Exhaustive (D-8): a new state is a deliberate breaking change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportState {
    Udp,
    Fallback { cause: FallbackCause },
    Forced,
}

/// Why voice is on the tunnel without Force TCP. Non-exhaustive: a UI shows a generic text for an unknown cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FallbackCause {
    /// The server is remembered as having no working UDP (O-3); UDP is being probed.
    RememberedBroken,
    /// The server counted no datagram from us (upstream: "cannot be sent to the server").
    CannotSend,
    /// We counted no datagram from the server ("cannot be received from the server").
    CannotReceive,
    /// Neither ("cannot be sent to or received from the server").
    CannotSendOrReceive,
}

/// A transition the consumer acts on (and persists, O-3). Exhaustive (D-8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportChange {
    /// Voice moved to the tunnel. Remember UDP as broken for this server.
    FellBack { cause: FallbackCause },
    /// Voice moved back to UDP. Forget the broken mark.
    Recovered,
}
impl TransportChange {
    /// What to store for the server: `true` = UDP broken.
    pub fn udp_known_broken(&self) -> bool;
}

/// The official client's voice transport rule, without I/O and without a clock (§3.2).
#[derive(Debug, Clone)]
pub struct TransportPolicy { /* route, mode, known_broken, counters, rose_at ×2, baseline */ }

impl TransportPolicy {
    /// `now`: when the voice session starts (D-4). `udp_known_broken`: the remembered hint for this server.
    pub fn new(mode: TransportMode, udp_known_broken: bool, now: Instant) -> Self;
    pub fn route(&self) -> VoiceRoute;
    pub fn state(&self) -> TransportState;
    pub fn mode(&self) -> TransportMode;
    /// Whether to send a UDP ping with this keep-alive tick: always, except under `ForceTcp` (O-1, O-2).
    pub fn udp_ping_due(&self) -> bool;
    /// Whether UDP has carried at least one good datagram each way since the start, the last return or the last
    /// mode change (for a "UDP, not yet confirmed" tooltip; no effect on the rule).
    pub fn udp_confirmed(&self) -> bool;
    /// A TCP `Ping` arrived: `remote_good` from it (absent = 0), `local_good` = `VoiceCryptState::good()`.
    pub fn on_tcp_pong(&mut self, remote_good: u32, local_good: u32, now: Instant) -> Option<TransportChange>;
    /// `on_tcp_pong` for a `Message::Ping`; any other message changes nothing.
    pub fn observe(&mut self, message: &Message, crypt: &VoiceCryptState, now: Instant) -> Option<TransportChange>;
    /// Force TCP switched on or off during the connection (§3.2 step 5). Returns no change event: entering or
    /// leaving `Forced` is not something to remember; the consumer reads `state()`.
    pub fn set_mode(&mut self, mode: TransportMode, now: Instant);
}
```

- `Instant` is `tokio::time::Instant` (D-4 A): the bot uses it already, paused-clock tests work, and rumble's loop
  calls `Instant::now()` from the same `tokio::time`.
- **No timestamps.** The policy never matches pongs to pings: the counters carry the information (§3.2). Each
  consumer keeps its UDP ping timestamps (upstream sends milliseconds since the connection; the bot's
  strictly-increasing rule, `udp.rs:126-130`, is fine) and its RTT statistics.
- **No secret** in any type: derived `Debug` is fine (CLAUDE.md secret rule checked).
- **Split connections (bot).** The policy is a plain value owned by one task. In the bot, the voice task owns it; the
  actor, which receives the server's `Ping`, forwards its `good` to the voice task with the existing `PingTick`
  path (§7.2). Nothing is shared.

### 3.4 Resync rule (L05-2)

```rust
// voice.rs, next to build_resync_request
/// Upstream's spacing of crypt-resync requests (`ServerHandler.cpp:276-277`).
pub const RESYNC_AFTER: Duration = Duration::from_secs(5);

/// When a UDP datagram that does not decrypt asks the server to resynchronise (upstream `udpReady`):
/// no datagram decrypted for more than [`RESYNC_AFTER`] and no request for more than [`RESYNC_AFTER`].
/// Both clocks start at `new`, so nothing is requested in the first 5 s. Tunnelled packets never count.
#[derive(Debug, Clone)]
pub struct ResyncRule { last_good: Instant, last_request: Instant }

impl ResyncRule {
    pub fn new(now: Instant) -> Self;
    /// A datagram decrypted (whether or not it then decoded).
    pub fn on_decrypted(&mut self, now: Instant);
    /// A datagram did not decrypt. `true`: send `build_resync_request()` now (counted as sent).
    pub fn on_decrypt_failure(&mut self, now: Instant) -> bool;
}
```

`VoiceSessionError::Decrypt(_)` from `decode_packet*` is the failure; any other result of a UDP decode, `Ok` or a
decode error after a successful decrypt, is `on_decrypted` (the bot's `task.rs:479-497` already does exactly this).
The rule does not reset on a server-initiated resync (upstream does not either).

### 3.5 How it plugs into WP-L03's keep-alive

One `select!` loop per connection, as in the `ping` module example (`src/ping.rs:15-50`), with three arms; the
module docs carry this as a `no_run` example:

```rust
tokio::select! {
    biased;
    event = connection.next_event() => {             // TCP
        let Event::Message(message) = event? else { break };
        keepalive.observe(&message);
        if let Some(change) = policy.observe(&message, session.crypt_state(), Instant::now()) {
            report(change);                              // UI event; persist change.udp_known_broken()
        }
        if let Message::UdpTunnel(payload) = &message { /* decode_tunnel_packet_into */ }
    }
    n = udp.recv(&mut buffer) => {                      // UDP
        match session.decode_packet_into(&buffer[..n?], &mut pcm) {
            Err(VoiceSessionError::Decrypt(_)) => if resync.on_decrypt_failure(Instant::now()) {
                connection.send_raw(MessageType::CryptSetup, &build_resync_request()).await?;
            },
            _ => resync.on_decrypted(Instant::now()),
        }
    }
    tick = keepalive.tick() => match tick {
        Tick::Ping => {
            if policy.udp_ping_due() { session.encode_ping_into(ts, &mut out)?; udp.send(&out).await.ok(); }
            connection.send_ping(ts, &stats_from(session.crypt_state())).await?;
        }
        Tick::Dead { .. } => break,
    },
}
// voice out: match policy.route() { VoiceRoute::Udp => encode_audio_frame_into + udp.send,
//                                   VoiceRoute::Tunnel => encode_tunnel_audio_frame_into + send_udp_tunnel }
```

- The policy needs no timer: it is evaluated at TCP pongs (upstream's point) and asked at keep-alive ticks.
- The UDP ping goes **before** the TCP ping in the same tick, as upstream, so the server's count in the reply to that
  TCP ping usually includes it.
- WP-L03's liveness rule is untouched; a dead TCP connection ends everything, transport included.

### 3.6 Cancel-safety, concurrency, runtime

Pure values, `&mut self` methods, no `.await`, nothing spawned or shared; they need no runtime (`Instant` arithmetic
only). Cancel-safety is not a question for them.

---

## 4. Public API changes (all additive)

| Item | After |
| --- | --- |
| `mumble_client::transport` | new module: `TransportMode`, `VoiceRoute`, `TransportState`, `FallbackCause` (`#[non_exhaustive]`), `TransportChange`, `TransportPolicy`, `UDP_LOSS_AFTER`, `UDP_RECOVERY_PACKETS` |
| `voice` | `+ ResyncRule`, `+ RESYNC_AFTER` |
| `udp::UdpFallbackPolicy` | `#[deprecated(note = "use transport::TransportPolicy")]`, otherwise unchanged; removal left to a later breaking release |
| Cargo features | none |
| Behaviour | none for existing items |

Breaking-change check: no existing signature, enum or behaviour changes; `Tick`, `Event`, `HandshakeError` untouched.
The deprecation warns only where `UdpFallbackPolicy` is named, and neither consumer names it. Name clashes: the bot has
crate-private `UdpPolicy`, `ResyncRule` and `VoiceTransport`; it would import the library's under its own names or
replace its own (§7.2). rumble has `UdpPolicy`, `ResyncPolicy` and `Transport` in `net/voice.rs`, removed when it
aligns.

---

## 5. Tests

All in-process; no socket, no Murmur (O-5).

### 5.1 Unit tests (sans-IO; instants built as `start + Duration`)

| Test | Module | Proves |
| --- | --- | --- |
| `starts_on_udp_without_a_hint` | `transport` | `Udp`, route `Udp`, `udp_ping_due` |
| `starts_on_the_tunnel_when_remembered_broken` | `transport` | `Fallback { RememberedBroken }`, route `Tunnel`, `udp_ping_due` (O-1) |
| `force_tcp_tunnels_and_sends_no_udp_ping` | `transport` | `Forced`, route `Tunnel`, `!udp_ping_due` (O-2), with and without the hint |
| `falls_back_when_the_server_counts_nothing` | `transport` | pongs at 5…20 s with remote 0, local rising: no change at 20 s (not > 20 s), `FellBack { CannotSend }` at 25 s, `udp_known_broken()` |
| `falls_back_when_nothing_is_received` | `transport` | local 0, remote rising → `CannotReceive` |
| `falls_back_when_neither_direction_works` | `transport` | both 0 → `CannotSendOrReceive`; the event is returned once |
| `exactly_twenty_seconds_is_not_a_loss` | `transport` | a pong at start + 20 s with both 0 → no change; at 20 s + 1 ms → fallback |
| `stays_on_udp_while_both_counters_rise` | `transport` | 10 min of pongs, +1 each way per pong → never a change |
| `detects_a_break_in_mid_connection` | `transport` | counters rise until 60 s, then freeze → fallback at the first pong > 20 s after the last rise; cause from the frozen side |
| `returns_after_more_than_three_each_way` | `transport` | after a fallback: +3/+3 → no change; +4/+3 → no change; +4/+4 → `Recovered`, route `Udp`, `!udp_known_broken()` |
| `remembered_broken_returns_like_upstream_before_7302` | `transport` | hint set, counters 0 → 4/4 → `Recovered` at the pong that shows both > 3 |
| `a_lossy_path_does_not_flap` | `transport` | one datagram each way every 15 s: no fallback; after a fallback, return only once 4 each way have arrived |
| `a_counter_that_goes_down_is_a_new_reference_not_a_loss` | `transport` | remote 50 → 2 → 3: no fallback, no panic, `rose_at` moves |
| `force_tcp_suspends_the_rule` | `transport` | under `ForceTcp`, 60 s of zero counters → no event, no remembered change |
| `leaving_force_tcp_restarts_the_probe` | `transport` | `set_mode(Auto)` at t → `Udp` (or `Fallback { RememberedBroken }` if the connection had fallen back before forcing), loss counted from t |
| `observe_reads_ping_and_crypt_counters` | `transport` | `Message::Ping { good: Some(7) }` with a crypt state that decrypted 5 → same as `on_tcp_pong(7, 5)`; `good: None` → 0; other messages → `None` |
| `udp_confirmed_after_one_each_way` | `transport` | `false` at start, `true` once both rose, `false` again after `set_mode(Auto)` |
| `resync_waits_for_five_quiet_seconds` | `voice` | failure at 1 s and at 5 s → `false`; at 5 s + 1 ms → `true` |
| `resync_requests_are_more_than_five_seconds_apart` | `voice` | `true` at 10 s; `false` at 12 s and 15 s; `true` at 15 s + 1 ms |
| `a_decrypted_datagram_postpones_the_resync` | `voice` | `on_decrypted` at 9 s → `false` until 14 s + 1 ms |
| `deprecated_fallback_policy_still_works` | `udp` | the existing three tests, with `#[allow(deprecated)]` |

### 5.2 Timeline tests (`tests/transport_timeline.rs`, `#[tokio::test(start_paused = true)]`)

Drive the real `ping::KeepAlive` and the policy together with a scripted "server" that decides, per scenario, whether
each UDP ping is counted (remote) and echoed (local); `Instant` from `tokio::time` under the paused clock. Each test
asserts the instant (on the paused clock) of every `TransportChange` and the number of UDP pings sent.

| Test | Scenario | Expected |
| --- | --- | --- |
| `udp_works_all_along` | every ping counted and echoed, 5 min | no change; 60 UDP pings |
| `udp_blocked_from_the_start` | nothing counted | `FellBack { CannotSendOrReceive }` at 25 s (the pong of the 25 s tick; KeepAlive's first tick is at 5 s); UDP pings continue every 5 s |
| `udp_blocked_then_unblocked` | blocked up to and including the 60 s tick | fallback at 25 s; `Recovered` at 80 s (the pings of 65, 70, 75 and 80 s counted) |
| `udp_breaks_mid_connection` | works up to and including the 40 s tick | fallback at 65 s (last rise seen at 40 s; 60 s is not more than 20 s later) |
| `force_tcp_whole_connection` | — | `Forced`; zero UDP pings in 5 min; no change |
| `force_tcp_toggled` | UDP works; `set_mode(ForceTcp)` at 31 s, `set_mode(Auto)` at 92 s | state `Forced` from 31 s, `Udp` from 92 s; no UDP ping at the 35-90 s ticks, pings again from 95 s; no change event (the frozen counters during `Forced` do not count as a loss) |
| `remembered_broken_and_still_broken` | hint, nothing counted | no event in 5 min (already on the tunnel); pings every 5 s |

### 5.3 Gate (every task)

`cargo fmt --check`; `cargo clippy -p mumble-client --all-targets -- -D warnings` (MSRV 1.85 via
`clippy::incompatible_msrv`); the whole suite with default features, `--no-default-features --features legacy-udp`
and `--no-default-features`; `cargo doc -p mumble-client --no-deps` with `RUSTDOCFLAGS=-D warnings` for T5;
`CARGO_BUILD_JOBS=2`.

---

## 6. Tasks

One worktree from `main` at `6132f2e` (e.g. `/home/user/wt-librumble-l05`, branch `wp-l05-transport-policy`), one
compile slot, tasks in order. Conventional Commits, staging by explicit path. Free disk checked with `df -h` before
T7 (rumble build, ≥ 15 GB); the worktree and its `target/` are removed when the WP merges.

| # | Task | Files | Tests | Depends |
| --- | --- | --- | --- | --- |
| T0 | Adversarial review of this plan (`WP-L05-udp-transport-policy.review.md`); owner decisions (§9) recorded in ADR-0052; plan revised | `porting/decisions/ADR-0052-*.md`, this plan | — | owner |
| T1 | `transport` module: types, constants, `new`, `route`, `state`, `mode`, `udp_ping_due` | `src/transport.rs`, `src/lib.rs` | start and Force TCP rows of §5.1 | T0 |
| T2 | The loss and return rule: `on_tcp_pong`, `observe`, `udp_confirmed` | `src/transport.rs` | loss, return, lossy, counter-reset, observe rows | T1 |
| T3 | `set_mode` | `src/transport.rs` | `force_tcp_suspends_the_rule`, `leaving_force_tcp_restarts_the_probe` | T2 |
| T4 | `voice::ResyncRule`, `RESYNC_AFTER` | `src/voice.rs` | resync rows | T0 |
| T5 | `#[deprecated]` on `UdpFallbackPolicy` (its tests `#[allow(deprecated)]`); module docs of `transport` with the `no_run` loop of §3.5; `udp` and `voice` module doc fixes; README "Status" bullet | `src/udp.rs`, `src/transport.rs`, `src/voice.rs`, `README.md` | `cargo doc` gate | T3, T4 |
| T6 | Timeline tests | `tests/transport_timeline.rs` | §5.2 | T3 |
| T7 | **Consumer checks**, in scratch copies with an uncommitted `[patch."https://github.com/Mello-Bot/librumble"]`, nothing committed in either consumer: (a) bot `dbd1b79` unchanged: `cargo check --all-targets`, `cargo test -p mumble-bot --lib`; (b) **prototype alignment of the bot** as in §7.2, unit suite green, diff size and the tests that changed recorded; (c) rumble after STEP 9.6 (or `32e10d7` if 9.6 has not merged) unchanged: `cargo check -p rumble --all-targets`, ≥ 15 GB free, `CARGO_BUILD_JOBS=2`, shared rumble `CARGO_TARGET_DIR` if one exists. A failure in (b) that needs an API change goes back into T1-T4 | `porting/WP-L05.md` | the bot's unit suite | T6 |
| T8 | Work log `porting/WP-L05.md` (what changed, test table, the consumer steps of §7, the #7302 finding) | `porting/WP-L05.md` | — | T7 |

Commit types: T1-T4 `feat(transport)` / `feat(voice)`, T5 `docs` (the deprecation in its own `refactor(udp)` commit),
T6 `test(transport)`, T8 `docs(porting)`.

---

## 7. Alignment of the consumers (after this WP)

### 7.1 rumble — `rumble/planning/WP-R02-rumble-tunnel-and-udp.md` part 2

Planned in detail there; after STEP 9.6 (which brings `KeepAlive` into `drive_connection`) and a pin move to this
WP's last commit. In short:
- `UdpPolicy`, its 1 s `udp_ping_timer`, `ResyncPolicy`, `Transport`-tagged ping confirmation: removed; replaced by
  `TransportPolicy` (UDP ping at `Tick::Ping`, route per frame, `observe` on every TCP message) and `ResyncRule`.
- Force TCP setting (persisted, applied live with `set_mode`), the per-server memory in rumble's settings, an icon
  with tooltip (`TransportState`), chat notices with upstream's wording (`FallbackCause`).
- Behaviour changes for rumble users: voice starts on UDP (no tunnel phase while unconfirmed); UDP pings every 5 s
  instead of 1 s; loss detected after 20 s without a good datagram instead of 10 s without a pong; return after 4
  good datagrams each way instead of one pong; resync asked after 5 s without a good datagram instead of at every
  5th failure.

### 7.2 librumble-bot (a bot WP; only when the owner says so)

Public API of `mumble-bot`: **unchanged** in shape. `UdpMode::{Auto, TunnelOnly}` stay; `Auto`'s rustdoc changes
(numbers and signal, below). `near` changes nothing.

Removes: `voice/udp.rs`'s `UdpPolicy`, `PingPlan`, `PongOutcome`, `LOSS_AFTER`, `RECOVERY_PONGS`, `ResyncRule`,
`RESYNC_AFTER` and their 13 tests (the rules move to the library and are tested there; §5).

Changes:
- The actor forwards the server's `good` with the pong: `VoiceCommand::TcpPong { remote_good }` sent where the actor
  consumes `Message::Ping` (`actor/live.rs:377-380`); the voice task calls
  `policy.on_tcp_pong(remote_good, session.crypt_state().good(), now)`.
- `ping_tick`: `if policy.udp_ping_due()` encode and send the ping; the timestamp rule stays in the task; RTT
  matching keeps a 4-slot timestamp ring of its own (the `udp_rtt` statistic is public, `stats().udp_rtt`).
- `switched(to)` is driven by `TransportChange`; `known_broken.store(change.udp_known_broken())`; log texts take the
  cause.
- `datagram`: `resync.on_decrypt_failure` / `on_decrypted` from the library's `ResyncRule`.
- `TunnelOnly` keeps binding no socket (the bot's choice; `TransportMode::ForceTcp` is passed so the state reads
  `Forced`).

Behaviour changes (an amendment of ADR-0014 D11, owner's go needed): loss after 20 s without a good datagram counted
in one direction (server-reported or local), checked at TCP pongs, instead of 15 s without a UDP pong checked at
ticks — up to 30 s instead of 20 s after a break; return after 4 good datagrams each way since the fallback (≈ 15-20 s)
instead of 2 consecutive pongs (≈ 5-10 s); a path whose RTT exceeds 5 s can now return (counters do not need
matching pongs). Conformance tests (`tests/conformance.rs:713-816`): the 8 s outage stays below the loss rule; the 22 s outage of
`udp_outage_beyond_the_grace_period_is_repaired` no longer surely triggers a fallback (15-30 s after the break) and
must grow to about 35 s; the recovery wait inside `udp_outage_is_repaired` grows to about 25 s.

Under D-1 (C) instead, none of these behaviour changes happen and the bot only swaps its code for the library's.

---

## 8. Risks

| Risk | Mitigation |
| --- | --- |
| D-1 (B) deviates from upstream's literal counters | Identical at the start of a connection and for a remembered server (§3.2 table); the deviation is only where upstream has no answer (a break in mid-connection), and is what O-1 asks for |
| A server reports no `good` in its `Ping` (non-Murmur) | Falls back after 20 s and stays on the tunnel, exactly as the official client; voice keeps working. Documented on `on_tcp_pong` |
| The server resets its counters (a new `CryptSetup` key on the server side) | A lower counter is a new reference, never a loss (test `a_counter_that_goes_down_…`) |
| First 20 s of voice lost on a UDP-blocked network without memory | Upstream's cost, accepted by O-1; the memory (O-3) removes it from the second connection on |
| Force TCP switched on mid-connection: incoming voice keeps arriving over UDP until the user talks | Murmur moves a client to the tunnel when it receives tunnelled voice from it (`Server.cpp:1795`); consumers keep reading the UDP socket while forced (rumble WP-R02). A reconnect gives a pure TCP session |
| Policy evaluated only at TCP pongs: a slow TCP path delays the decision | Upstream does the same; the keep-alive kills a TCP path that does not answer 4 pings |
| Bot alignment changes D11's numbers | Only with the owner's go and an ADR-0014 amendment; D-1 (C) avoids it |
| MSRV 1.85 | §5.3 |

---

## 9. Decisions for the owner

### D-1 — Loss and return signal
- (A) **Upstream literally:** cumulative counters since the start of the connection; fall back at a TCP pong more
  than 20 s after the start while a counter is 0; return when both are > 3. With O-1's pings, return works; a break
  after UDP has worked is never detected (voice lost until reconnect), which contradicts "falls back when UDP stops
  working".
- (B) **Recommended:** upstream's signals and thresholds (the server-reported and local `good` counters, 20 s, > 3),
  measured since the last rise of each counter and since the fallback (§3.2). Identical to upstream at the start of a
  connection and for a remembered server; also detects a break in mid-connection (15-30 s). The bot's numbers change
  when it aligns (§7.2).
- (C) The bot's rule moved into the library: recent UDP pongs, 15 s, two consecutive pongs (ADR-0014 D11, after
  pymumble-typed). No behaviour change for the bot; faster recovery; but not upstream's signal or numbers, and a path
  with RTT > 5 s never returns.

### D-2 — Scope
- (A) **Recommended:** the transport policy and the resync rule (both are implemented twice today, differently;
  rumble's resync rule is not upstream's).
- (B) The transport policy only; each consumer keeps its resync rule.

### D-3 — How the policy meets the keep-alive
- (A) **Recommended:** a separate sans-IO `TransportPolicy`, asked at `Tick::Ping` (`udp_ping_due`) and fed at TCP
  pongs (`observe`); `KeepAlive` and `Tick` unchanged.
- (B) A new wrapper type (`VoiceKeepAlive`) that owns a `KeepAlive` and the policy and returns a richer tick (`Ping {
  udp: bool }`). Additive, but a second keep-alive type for the same timer, and the bot's actor/voice-task split
  would have to break it apart again.
- (C) A `udp` field in `Tick::Ping`: breaking for both consumers (`Tick` is exhaustive, ADR-0050 D-11).

### D-4 — Clock and start instant
- (A) **Recommended:** `tokio::time::Instant` arguments; `new(…, now)` is called when the voice session starts (after
  the handshake). Upstream counts from `connectToHost`; the difference is the TCP + TLS + handshake time, normally
  under a second.
- (B) `std::time::Instant` (rumble's current type; no paused-clock timeline tests).
- (C) No clock: count TCP pongs instead of seconds (20 s = 4 pongs at the default interval). Ties the rule to the
  ping interval.

### D-5 — Module and the existing `UdpFallbackPolicy`
- (A) **Recommended:** new module `transport`; `udp::UdpFallbackPolicy` deprecated now, removed in a later breaking
  release.
- (B) New module; `UdpFallbackPolicy` kept as is (two answers to one question in the crate).
- (C) Remove `UdpFallbackPolicy` now: breaking in principle, though neither consumer uses it.

### D-6 — Force TCP changed during a connection
- (A) **Recommended:** applied at once (upstream reads the mode per packet). Entering suspends the rule and the
  pings; leaving restarts the probe at that instant (UDP, or the tunnel with probing if the server is remembered or
  fell back earlier in the connection).
- (B) Leaving resumes the state from before forcing (stale counters decide; can fall back at once).
- (C) The mode is fixed per connection; a change applies at the next connection.

### D-7 — Thresholds
- (A) **Recommended:** fixed upstream constants (`UDP_LOSS_AFTER` 20 s, `UDP_RECOVERY_PACKETS` 3), public for
  documentation and tests.
- (B) A `TransportRules` struct (`#[non_exhaustive]`, `Default` = upstream) passed to `new`, so a consumer could keep
  other numbers.

### D-8 — Exhaustiveness
- (A) **Recommended:** `TransportState`, `TransportChange`, `VoiceRoute`, `TransportMode` exhaustive (a new state or
  transition must be handled, as `Tick`); `FallbackCause` `#[non_exhaustive]` (a generic text is a safe default).
- (B) All `#[non_exhaustive]`.

### D-9 — Order and alignment
- (A) **Recommended:** WP-L05 lands alone, with the bot's alignment prototyped in a scratch copy (T7 b); rumble aligns
  in WP-R02 part 2 after STEP 9.6 has merged; the bot aligns only when the owner says so (with an ADR-0014 D11
  amendment under D-1 B).
- (B) WP-L05 and WP-R02 part 2 together, in one session.
