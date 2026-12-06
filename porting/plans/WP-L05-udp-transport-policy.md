# WP-L05 — librumble: the voice transport policy (UDP or TCP tunnel) and the crypt-resync rule

**Status:** Draft rev. 2 (2026-12-06), awaiting owner decisions. Rev. 2 answers the adversarial review
`WP-L05-udp-transport-policy.review.md` (0 blocking, 4 major, 8 minor, 3 nits; §10). The answers to §9 are to be
recorded in ADR-0052 (number reserved, file not written until the owner has answered). Planning only: nothing is built
or changed by this document.
**Target repository:** `librumble`, base `main` at `6132f2e` (WP-L03 and WP-L04 merged), crate `mumble-client`.
**Consumers that align afterwards:** `rumble` (`origin/main` `409895e`: STEP 9.6 has merged, pin `6132f2e`, WP-L03
and WP-L04 adopted) in `rumble/planning/WP-R02-rumble-tunnel-and-udp.md` part 2; `librumble-bot` (`origin/main`, code at `dbd1b79`) only when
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
Up to v1.5.915 and in the tag v1.6.870 the client sent a UDP ping with **every** TCP ping, whatever the transport.
PR #7302 (`87bb9bcd` on master, merged as `d0f5914b`; back-ported to 1.5.x as #7317, `aeb7b719`, in v1.5.939, and to
1.6.x as #7306, `3edc99e1`/`0fa06f0b`, after v1.6.870) skips it when `TcpModeEnabled() || !bUdp`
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
| `rumble/…` | `rumble@409895e` (STEP 9.6 merged) unless marked `@32e10d7`; `net/` = `crates/rumble/src/net/` |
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
| L05-1a | New module `transport`: `TransportMode`, `VoiceRoute`, `TransportState`, `FallbackCause`, `TransportChange`, `PingPlan`, `TransportPolicy` (sans-IO state machine), constants `UDP_LOSS_AFTER`, `UDP_LOSS_PINGS`, `UDP_RECOVERY_PACKETS` | additive |
| L05-1c | `VoiceSession::encode_tunnel_ping_into` (plaintext ping for the tunnel, in the session's wire format), only under D-10 (A) or (B) | additive |
| L05-1b | `TransportPolicy::observe(&Message, &VoiceCryptState, now)` convenience: reads the server's `good` from a TCP `Ping` and the local `good` from the crypt state | additive |
| L05-2 | `voice::ResyncRule` and `voice::RESYNC_AFTER` | additive |
| L05-3 | `udp::UdpFallbackPolicy` marked `#[deprecated]`, pointing to `transport::TransportPolicy` (D-5) | additive (warning only) |
| L05-4 | Docs: module docs of `transport` with a `no_run` `select!` example (`next_event`, `KeepAlive::tick`, the UDP socket), `voice` and `udp` doc fixes (including `build_resync_request`'s wrong statement of upstream's rule, `src/voice.rs:251-257`, and `send_udp_tunnel`'s pointer to `UdpFallbackPolicy`, `src/connection.rs:604`), README "Status" bullet, work log `porting/WP-L05.md` | docs |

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
decrypts (`CryptStateOCB2.cpp:209`), ping echoes and voice alike, and is never reset (`setKey` does not touch it,
`CryptStateOCB2.cpp:59-68`; Murmur's `msgCryptSetup` neither, `Messages.cpp:2182-2199`). Consequences:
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
crypt state is created (`Timer(bool start = true)`, `Timer.h:15`; `CryptState.h:52-53`; the crypt state is set up in
`serverConnectionConnected`, `ServerHandler.cpp:957`), so no request goes out in the first 5 s of a connection.
Datagrams shorter than 5 bytes and datagrams arriving without a valid crypt state are dropped **before** decryption
(`:261-273`) and never reach the rule. Tunnelled packets are never decrypted and never count.
**Both sides count pings.** Murmur decrypts every datagram before it looks at its type (`Server.cpp:986-990`, then the
`Ping` case at `:1044-1056`), so every UDP ping raises the server's `good` for that client; the client decrypts the
echo before decoding it (`ServerHandler.cpp:275-286`), so the echo raises the local `good`. As long as pings go out,
silence on the voice channel cannot look like a loss.

**Murmur's side** (`src/murmur/Server.cpp`, `Messages.cpp`):
- The reply to a TCP `Ping` carries the server's counters of that client (`Messages.cpp:2173-2177`): the client's
  `remote.good`.
- A UDP ping from the client is echoed over UDP, always (`Server.cpp:1046-1056`, `sendMessage(..., force = true)`).
  The server learns the client's UDP address from its first datagram (`:1000-1012`).
- Voice to the client goes over UDP when `aiUdpFlag == 1` and the address is known (`:1099`). `aiUdpFlag` starts at 1
  (`ServerUser.cpp:34`), is set to 0 by **any** `UDPTunnel` message from the client, before its payload is decoded
  (`:1785-1795`), and back to 1 only by UDP **audio** from it (`:1038`); UDP pings do not touch it. A tunnelled ping is
  decoded and dropped (only `Audio` is handled, `:1798-1816`): not answered, not counted, but it flips the flag.
- So the server's downstream choice follows the client's **upstream voice**, not its pings. A client on the tunnel
  receives on the tunnel only once it has talked. A silent client (listen-only users, recording bots) that falls back
  because the server's packets do not reach it (`CannotReceive`), or because UDP broke in mid-connection, keeps being
  sent everyone's voice on the dead UDP path for the whole connection; the same holds right after Force TCP is
  switched on in mid-connection. Upstream has the same gap (it is what #4881/#7302 complained about for Force TCP).
  This is D-10.
- The UDP ping echoes reach the client over UDP whatever the flag (forced send), which is what lets `local.good` grow
  during a fallback.

### 2.2 librumble today (`6132f2e`)

- `udp::UdpFallbackPolicy { tcp_mode_forced, udp_confirmed }` with `should_tunnel_over_tcp()`
  (`src/udp.rs:152-178`): a two-boolean truth table with "updating this flag is the caller's responsibility"; no rule,
  no clock. Neither consumer uses it (`git grep UdpFallbackPolicy` is empty in both).
- `VoiceCryptState::good()/late()/lost()/resync()` (`src/voice_crypto.rs:163-173`): `good` is incremented on every
  successful decrypt (`:382`), as upstream's. Tunnel decoding never touches the crypt state (WP-L02).
- **Unlike upstream, the local counter can restart at 0:** `VoiceSession::apply_crypt_setup_update` replaces the whole
  crypt state on a full `CryptSetup` (`src/voice.rs:627-640`, `VoiceCryptState::new`, `src/voice_crypto.rs:154`),
  where upstream's `setKey` keeps the counters. Murmur sends the key once per connection; other servers may re-key.
- `DecryptError::{TooShort, Rejected}` (`src/voice_crypto.rs:60-68`): `TooShort` is below the 4-byte header, the case
  upstream drops before decrypting.
- On a legacy-format server (< 1.5) neither voice nor the UDP ping can be encoded (`LegacySendingNotSupported`,
  `src/voice.rs:273-300, 819-834`).
- Plaintext UDP messages for the tunnel: `udp::encode_into(&UdpMessage::Ping(..))` (`src/udp.rs:106`), sent with
  `send_udp_tunnel` (`src/connection.rs:615`).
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

### 2.4 rumble (`rumble@409895e`, after STEP 9.6; the policies are unchanged from `32e10d7`)

- `UdpPolicy` (`net/voice.rs:349-405`): **confirm-first.** Starts unconfirmed, so voice starts on the tunnel; UDP
  pings every 1 s until a UDP pong confirms, then every 5 s; unconfirms after 10 s without a UDP pong. Its own 1 s
  timer (`net/bridge.rs:966-967, 1122-1135`), separate from the `KeepAlive` that STEP 9.6 introduced (`:954`).
- `ResyncPolicy` (`net/voice.rs:410-455`): a request at every 5th decrypt failure, at most one per 5 s; resets on a
  server-initiated resync. Not upstream's rule: it can ask while good datagrams still arrive (5 corrupted ones among
  good ones), and does not wait for 5 s of silence.
- Tunnel voice is plaintext since STEP 9.3 (WP-R02 part 1 done; `rumble/planning/STEP_9.3_dependency_refresh.md`).
- `NetEvent::UdpStateChanged { confirmed }` (`net/bridge.rs:245`): a chat line on loss only (`main.rs:780-788`);
  nothing in the roster. Its clock is `std::time::Instant` (`net/bridge.rs:2`, `net/voice.rs:19`), also in the audio
  code (`drain_capture`, VAD, jitter buffer, `Mixer::render`).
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
crates/mumble-client/src/voice.rs      + ResyncRule, RESYNC_AFTER (next to build_resync_request), unit tests;
                                       + VoiceSession::encode_tunnel_ping_into (D-10 A or B); build_resync_request doc fixed
crates/mumble-client/src/udp.rs        #[deprecated] on UdpFallbackPolicy; module doc lines 1-3 fixed
crates/mumble-client/src/connection.rs doc of send_udp_tunnel (both impls): points to transport::TransportPolicy
crates/mumble-client/tests/transport_timeline.rs  new: paused-clock scenarios with KeepAlive (§5.2)
README.md, porting/WP-L05.md
```

### 3.2 The rule (L05-1), under D-1 (B), recommended (rev. 2)

**Inputs**, all supplied by the consumer:
- `mode`: `Auto` or `ForceTcp` (O-2), changeable at any time (`set_mode`);
- `udp_known_broken`: the remembered hint for this server (O-3), at creation;
- `on_udp_ping_sent(now)`: a UDP ping was **attempted** (encoded and handed to the socket, whatever the send result);
  not called when encoding failed (legacy server, no crypt state) (rev. 2, R5-01);
- at each received TCP `Ping`: the server's `good` (field absent = 0, as `msg.good()` upstream), the local
  `VoiceCryptState::good()`, and `now`.

**State per direction** (remote = the server's count of our datagrams, local = our count of its datagrams):
`last` (the value seen at the previous pong), `rose_at` (the instant of the pong at which the counter last rose),
`pings_since_rise` (UDP pings attempted since then), `rose_since_reference` (whether it rose since the start of the
connection or the last `set_mode(Auto)`), `since_fallback` (good datagrams counted since the last fallback). Plus the
route, the mode, the connection's own copy of the memory (`known_broken`), `confirmed`, and the cause of the last
fallback.

**Counting, monotonic (rev. 2, R5-02).** At each pong, per direction: `delta = if new >= last { new - last } else
{ new }`, then `last = new`. A counter that goes down is taken as one that restarted at 0 (a server that reset its
counters; locally, a full `CryptSetup` that replaced librumble's crypt state, §2.2). Nothing is ever subtracted from a
stored baseline, so no wire value can underflow or wrap. If `delta > 0`: `rose_at = now`, `pings_since_rise = 0`,
`rose_since_reference = true`, `since_fallback += delta` (saturating). A restart that climbs back to exactly the old
value between two pongs is counted as no rise; it costs at most one extra interval before a rise is seen.

**Rule**, with `UDP_LOSS_AFTER` = 20 s, `UDP_LOSS_PINGS` = 4, `UDP_RECOVERY_PACKETS` = 4:
1. **Start.** `ForceTcp` → state `Forced`, route `Tunnel`. Else `udp_known_broken` → `Fallback { RememberedBroken }`,
   route `Tunnel`. Else `Udp`. `rose_at` = the creation instant, `pings_since_rise` = 0, `since_fallback` = 0.
2. **Pings at each keep-alive `Tick::Ping`** (`ping_plan()`): `udp` is `true` unless the mode is `ForceTcp` (O-1, O-2);
   `tunnel` is `true` while the route is `Tunnel` (fallback **or** forced), under D-10 (A). The consumer sends the
   tunnelled ping and the UDP ping just before the TCP ping, and calls `on_udp_ping_sent` after attempting the UDP one.
3. **At each TCP pong while `Auto`** (`on_tcp_pong`), after counting:
   - on UDP, a direction is **stale** when `now − rose_at > UDP_LOSS_AFTER` **and** `pings_since_rise >=
     UDP_LOSS_PINGS` (rev. 2, R5-01: time alone is not a loss; four pings that went out and were not counted are).
     If either direction is stale: **fall back**. Cause: both stale → `CannotSendOrReceive`; remote → `CannotSend`;
     local → `CannotReceive` (upstream's three messages). Route `Tunnel`, both `since_fallback = 0`, `confirmed =
     false`. Returns `FellBack { cause, remember }` with **`remember = !remote.rose_since_reference ||
     !local.rose_since_reference`** (rev. 2, R5-04): exactly upstream's condition for writing the mark, "a counter is
     still 0 in this connection" (`ServerHandler.cpp:708-722`). A fallback after UDP has worked both ways (a break in
     mid-connection, roaming, a NAT rebinding) is not remembered.
   - on the tunnel (fallback): **return** when `remote.since_fallback >= 4` **and** `local.since_fallback >= 4` (upstream
     `> 3`). Route `Udp`, both `rose_at = now`, both `pings_since_rise = 0`, `confirmed = true` (rev. 2, R5-10: four
     datagrams each way prove the path). Returns `Recovered`, which always clears the mark (upstream
     `setUdp(digest, true)`, `:725-731`).
4. **While `ForceTcp`**, a pong only updates `last` (so no delta is lost); no state change, no event, nothing to
   remember (upstream writes the database only when not forced, `:711, 726`).
5. **Mode change** (`set_mode(mode, now) -> PingPlan`, D-6 A):
   - to `ForceTcp` → `Forced`, route `Tunnel`; the returned plan asks for one tunnelled ping **now** (D-10 A or B), so
     Murmur moves the downstream to TCP at once instead of at the user's next word;
   - back to `Auto` → the start rule at `now`: `Udp` if the connection's memory is clear, else `Fallback` with the
     cause of the last fallback in this connection, or `RememberedBroken` if there was none in this connection
     (rev. 2, R5-10). `rose_at = now`, `pings_since_rise = 0`, `rose_since_reference = false`, `since_fallback = 0`,
     `confirmed = false`.
6. **`confirmed`** (`udp_confirmed()`, for a "checking" tooltip only): becomes `true` once both directions rose since
   the reference, and on `Recovered`; `false` at a fallback and after `set_mode(Auto)`.

**What is remembered, and when** (rev. 2, R5-04; O-3 "as upstream does"):

| Event | Memory update (`TransportChange::memory_update()`) | Upstream |
| --- | --- | --- |
| Fallback while one direction has never been counted since the start (or the last return to `Auto`) | `Some(true)`: mark the server | `setUdp(digest, false)` in the same case |
| Fallback after both directions had been counted (break in mid-connection) | `None`: leave the memory as it is | no fallback at all in this case |
| Return to UDP | `Some(false)`: clear the mark | `setUdp(digest, true)` |
| Anything under Force TCP, entering or leaving it | nothing (`set_mode` returns no change) | nothing written while forced |
| Connection ends while on the fallback | nothing (the mark from the fallback, if any, stays) | same |

This is upstream's behaviour for every case upstream has; the only new case (mid-connection fallback) writes nothing.
No new owner decision is needed for R5-04: the fix restores "as upstream does".

**What this gives**, with 5 s ticks and an RTT `r`:

| Case | Upstream literal | This rule (D-1 B, rev. 2) |
| --- | --- | --- |
| UDP blocked from the start, nothing remembered | fallback at the pong of the 20 s tick (≈ 20 s + r after `connectToHost`), marked | **same**: at the 20 s tick's pong, 4 pings attempted, marked; counted from the voice session's start (D-4) |
| One direction blocked from the start | fallback, cause names the direction, marked | same |
| Remembered broken, UDP works now | pre-#7302: return when both > 3 (≈ 15-20 s); post-#7302: never | return at the pong that shows 4 each way (≈ 15-20 s), mark cleared: **same as pre-#7302** |
| UDP worked, then breaks mid-connection | never detected; voice lost until reconnect | fallback 20-30 s after the break, **not** marked |
| Recovery after a mid-connection fallback | — | 4 fresh good datagrams each way: ≈ 15-20 s after UDP works again |
| Lossy path | no fallback once counters > 0 | no fallback while a datagram per 20 s and per 4 pings gets through each way; return needs 4 per direction, so no flapping faster than ≈ 20 s |
| Process stall or system suspend > 20 s, TCP survives | the pong after wake-up sees counters > 0: no fallback | 1 ping since the last rise: **no fallback**, nothing marked (rev. 2, R5-01) |
| No ping can be sent (legacy server, no crypt state) | (no UDP socket or invalid crypt: nothing sent, remote 0 → fallback and mark) | `on_udp_ping_sent` never called: never falls back, nothing marked (R5-06) |
| Server not reporting `good` (a non-Murmur server answering `Ping` without counters) | falls back at 20 s, never returns | same as upstream (falls back, marks, stays); documented (§8) |
| Silent client, fallback with `CannotReceive` or mid-connection | the server keeps sending voice to the dead UDP path | under D-10 (A)/(B) the tunnelled ping moves Murmur's downstream to TCP |

### 3.3 API (L05-1a, L05-1b, L05-1c)

```rust
// transport.rs
/// A direction with no good datagram counted for longer than this, while pings went out, has failed
/// (upstream: 20 s since the connection started, `ServerHandler.cpp:708-709`).
pub const UDP_LOSS_AFTER: Duration = Duration::from_secs(20);
/// ...and at least this many UDP pings were attempted since its last rise (20 s / 5 s; R5-01).
pub const UDP_LOSS_PINGS: u32 = 4;
/// Voice returns to UDP when both directions counted at least this many good datagrams since the fallback
/// (upstream: `good > 3`, `ServerHandler.cpp:724`).
pub const UDP_RECOVERY_PACKETS: u32 = 4;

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

/// Which pings to send now, besides the TCP `Ping` (D-3, D-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PingPlan {
    /// An encrypted UDP ping; call `on_udp_ping_sent` after attempting it.
    pub udp: bool,
    /// A plaintext ping in a `UDPTunnel` message (`VoiceSession::encode_tunnel_ping_into`): it makes Murmur send this
    /// client's voice over TCP. Not sent by the official client (D-10).
    pub tunnel: bool,
}

/// The state a UI shows (O-4). Exhaustive (D-8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportState { Udp, Fallback { cause: FallbackCause }, Forced }

/// Why voice is on the tunnel without Force TCP. Non-exhaustive: a UI shows a generic text for an unknown cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FallbackCause {
    /// The server is remembered as having no working UDP (O-3); UDP is being probed.
    RememberedBroken,
    /// The server counted none of our datagrams (upstream: "cannot be sent to the server").
    CannotSend,
    /// We counted none of the server's ("cannot be received from the server").
    CannotReceive,
    /// Neither ("cannot be sent to or received from the server").
    CannotSendOrReceive,
}

/// A transition the consumer acts on. Exhaustive (D-8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportChange {
    /// Voice moved to the tunnel. `remember`: upstream's condition for marking the server (§3.2). Under D-10, send
    /// `ping_plan()`'s tunnelled ping now.
    FellBack { cause: FallbackCause, remember: bool },
    /// Voice moved back to UDP; clear the mark.
    Recovered,
}
impl TransportChange {
    /// What to store for the server: `Some(true)` mark UDP broken, `Some(false)` clear the mark, `None` leave it.
    pub fn memory_update(&self) -> Option<bool>;
}

/// The voice transport rule (§3.2), without I/O and without a clock.
#[derive(Debug, Clone)]
pub struct TransportPolicy { /* §3.2 state */ }

impl TransportPolicy {
    /// `now`: when the voice session starts (D-4). `udp_known_broken`: the remembered hint for this server.
    pub fn new(mode: TransportMode, udp_known_broken: bool, now: Instant) -> Self;
    pub fn route(&self) -> VoiceRoute;
    pub fn state(&self) -> TransportState;
    pub fn mode(&self) -> TransportMode;
    /// What to send at this keep-alive tick (§3.2 step 2).
    pub fn ping_plan(&self) -> PingPlan;
    /// A UDP ping was attempted (encoded and handed to the socket, whatever the send result). Not when encoding
    /// failed.
    pub fn on_udp_ping_sent(&mut self, now: Instant);
    /// Whether UDP has proven itself both ways since the start, the last return or the last mode change (§3.2 step 6).
    pub fn udp_confirmed(&self) -> bool;
    /// A TCP `Ping` arrived: `remote_good` from it (absent = 0), `local_good` = `VoiceCryptState::good()`.
    pub fn on_tcp_pong(&mut self, remote_good: u32, local_good: u32, now: Instant) -> Option<TransportChange>;
    /// `on_tcp_pong` for a `Message::Ping`; any other message changes nothing. The local counter restarts at 0
    /// when `VoiceSession` applies a full `CryptSetup`; the policy counts that as a restart, not as a loss.
    pub fn observe(&mut self, message: &Message, crypt: &VoiceCryptState, now: Instant) -> Option<TransportChange>;
    /// Force TCP switched on or off during the connection (§3.2 step 5). Returns the pings to send now (a tunnelled
    /// one on entering `Forced` under D-10). No `TransportChange`: entering or leaving `Forced` is not remembered;
    /// the consumer reads `state()`.
    pub fn set_mode(&mut self, mode: TransportMode, now: Instant) -> PingPlan;
}

// voice.rs (L05-1c, under D-10 A or B)
impl VoiceSession {
    /// Appends a plaintext ping in the session's wire format, for `Connection::send_udp_tunnel`; `out` unchanged on
    /// error (`LegacySendingNotSupported` on a legacy server, as `encode_ping_into`).
    pub fn encode_tunnel_ping_into(&self, timestamp: u64, out: &mut BytesMut) -> Result<(), VoiceSessionError>;
}
```

- `Instant` is `tokio::time::Instant` (D-4 A). The bot uses it already and the paused-clock tests need it. rumble's
  net and audio code use `std::time::Instant` (§2.4, rev. 2, R5-07); rumble passes `tokio::time::Instant::now()` at
  the policy's and the resync rule's call sites only and changes nothing else.
- **No timestamps.** The policy never matches pongs to pings: the counters carry the information. Each consumer keeps
  its UDP ping timestamps and its RTT statistics.
- **No secret** in any type: derived `Debug` is fine (CLAUDE.md secret rule checked).
- **Split connections (bot).** The policy is a plain value owned by one task. In the bot, the voice task owns it; the
  actor forwards the server's `good` (§7.2). Nothing is shared.
- **Legacy servers (R5-06).** No UDP ping can be encoded, so `on_udp_ping_sent` is never called and the policy never
  falls back; a consumer may as well not create one for a legacy session (rumble already reports voice as refused).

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
    /// A datagram was rejected by the decryption. `true`: send `build_resync_request()` now (counted as sent).
    pub fn on_decrypt_failure(&mut self, now: Instant) -> bool;
}
```

Mapping from a UDP decode result (rev. 2, R5-11):
- `Err(VoiceSessionError::Decrypt(DecryptError::Rejected))` → `on_decrypt_failure`;
- `Err(VoiceSessionError::Decrypt(DecryptError::TooShort))` → nothing: upstream drops datagrams under 5 bytes before
  it decrypts (`ServerHandler.cpp:261-263`), so they are neither failures nor good;
- `Ok(_)` or any other error (decrypted, then not decodable) → `on_decrypted`.

The rule does not reset on a server-initiated resync (upstream does not either). `build_resync_request`'s doc, which
states a wrong rule ("5 failed decrypts within 5 s"), is corrected to point here (T5, R5-15).

### 3.5 How it plugs into WP-L03's keep-alive

One `select!` loop per connection, as in the `ping` module example (`src/ping.rs:20-50`). The module docs carry it as
a `no_run` example that compiles (T5 runs the doctests; rev. 2, R5-13):

```rust
use bytes::BytesMut;
use mumble_client::connect::Timeouts;
use mumble_client::connection::{Connection, Event};
use mumble_client::message::Message;
use mumble_client::ping::{KeepAlive, PingStats, Tick};
use mumble_client::tcp::MessageType;
use mumble_client::transport::{TransportMode, TransportPolicy};
use mumble_client::voice::{build_resync_request, ResyncRule, VoiceSession, VoiceSessionError};
use mumble_client::voice_crypto::DecryptError;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::UdpSocket;
use tokio::time::Instant;

async fn run<S: AsyncRead + AsyncWrite + Unpin>(
    mut connection: Connection<S>, mut session: VoiceSession, udp: UdpSocket, udp_known_broken: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut keepalive = KeepAlive::new(&Timeouts::default());
    let mut policy = TransportPolicy::new(TransportMode::Auto, udp_known_broken, Instant::now());
    let mut resync = ResyncRule::new(Instant::now());
    let (mut out, mut datagram, mut pcm) = (BytesMut::with_capacity(1024), vec![0u8; 2048], Vec::new());
    let mut timestamp = 0u64;
    loop {
        tokio::select! {
            biased;
            event = connection.next_event() => match event? {
                Event::Message(message) => {
                    keepalive.observe(&message);
                    if let Some(change) = policy.observe(&message, session.crypt_state(), Instant::now()) {
                        let _ = (change.memory_update(), policy.state()); // store the hint, show the state
                    }
                    if let Message::UdpTunnel(payload) = &*message {
                        pcm.clear();
                        let _ = session.decode_tunnel_packet_into(payload, &mut pcm);
                    }
                }
                Event::Closed => return Ok(()),
            },
            received = udp.recv(&mut datagram) => {
                let len = received?;
                pcm.clear();
                match session.decode_packet_into(&datagram[..len], &mut pcm) {
                    Err(VoiceSessionError::Decrypt(DecryptError::Rejected)) => {
                        if resync.on_decrypt_failure(Instant::now()) {
                            connection.send_raw(MessageType::CryptSetup, &build_resync_request()).await?;
                        }
                    }
                    Err(VoiceSessionError::Decrypt(DecryptError::TooShort)) => {}
                    _ => resync.on_decrypted(Instant::now()),
                }
            }
            tick = keepalive.tick() => match tick {
                Tick::Ping => {
                    timestamp += 1;
                    let plan = policy.ping_plan();
                    if plan.tunnel {
                        out.clear();
                        if session.encode_tunnel_ping_into(timestamp, &mut out).is_ok() {
                            connection.send_udp_tunnel(&out).await?;
                        }
                    }
                    if plan.udp {
                        out.clear();
                        if session.encode_ping_into(timestamp, &mut out).is_ok() {
                            let _ = udp.send(&out).await; // a refused send still counts as attempted
                            policy.on_udp_ping_sent(Instant::now());
                        }
                    }
                    let crypt = session.crypt_state();
                    let stats = PingStats { good: crypt.good(), late: crypt.late(), lost: crypt.lost(), resync: crypt.resync() };
                    connection.send_ping(timestamp, &stats).await?;
                }
                Tick::Dead { .. } => return Err("server is not responding to TCP pings".into()),
            },
        }
        // Outgoing voice (another arm in a real loop): `match policy.route()`: `VoiceRoute::Udp` →
        // `encode_audio_frame_into` + `udp.send`; `VoiceRoute::Tunnel` → `encode_tunnel_audio_frame_into` +
        // `connection.send_udp_tunnel`.
    }
}
```

- The policy needs no timer: it is evaluated at TCP pongs (upstream's point) and asked at keep-alive ticks.
- The UDP ping goes **before** the TCP ping in the same tick, as upstream, so the server's count in the reply to that
  TCP ping usually includes it; if it does not (a race, R5-01), the next pong does, and the ping gate keeps that from
  being read as a loss.
- WP-L03's liveness rule is untouched; a dead TCP connection ends everything, transport included.

### 3.6 Cancel-safety, concurrency, runtime

Pure values, `&mut self` methods, no `.await`, nothing spawned or shared; they need no runtime (`Instant` arithmetic
only).

---

## 4. Public API changes (all additive)

| Item | After |
| --- | --- |
| `mumble_client::transport` | new module: `TransportMode`, `VoiceRoute`, `PingPlan`, `TransportState`, `FallbackCause` (`#[non_exhaustive]`), `TransportChange`, `TransportPolicy`, `UDP_LOSS_AFTER`, `UDP_LOSS_PINGS`, `UDP_RECOVERY_PACKETS` |
| `voice` | `+ ResyncRule`, `+ RESYNC_AFTER`, `+ VoiceSession::encode_tunnel_ping_into` (D-10 A or B) |
| `udp::UdpFallbackPolicy` | `#[deprecated(note = "use transport::TransportPolicy")]`, otherwise unchanged; removal left to a later breaking release |
| Cargo features | none |
| Behaviour | none for existing items |

Breaking-change check: no existing signature, enum or behaviour changes; `Tick`, `Event`, `HandshakeError` untouched.
The deprecation warns only where `UdpFallbackPolicy` is named, and neither consumer names it (checked in both). Name
clashes: the bot has crate-private `UdpPolicy`, `ResyncRule`, `PingPlan` and `VoiceTransport`; it replaces its own or
imports the library's under aliases (§7.2). rumble has `UdpPolicy`, `ResyncPolicy` and `Transport` in `net/voice.rs`,
removed when it aligns.

---

## 5. Tests

All in-process; no socket, no Murmur (O-5).

### 5.1 Unit tests (sans-IO; instants built as `start + Duration`)

Unless stated, each test calls `on_udp_ping_sent` at every 5 s tick, as a consumer would.

| Test | Module | Proves |
| --- | --- | --- |
| `starts_on_udp_without_a_hint` | `transport` | `Udp`, route `Udp`, plan `{ udp: true, tunnel: false }` |
| `starts_on_the_tunnel_when_remembered_broken` | `transport` | `Fallback { RememberedBroken }`, route `Tunnel`, plan `{ udp: true, tunnel: true }` (O-1, D-10 A) |
| `force_tcp_tunnels_and_sends_no_udp_ping` | `transport` | `Forced`, route `Tunnel`, plan `{ udp: false, tunnel: true }` (O-2), with and without the hint |
| `falls_back_when_the_server_counts_nothing` | `transport` | remote 0, local rising: `FellBack { CannotSend, remember: true }` at the first pong more than 20 s after start with 4 pings attempted; `memory_update() == Some(true)` |
| `falls_back_when_nothing_is_received` | `transport` | local 0, remote rising → `CannotReceive`, `remember: true` |
| `falls_back_when_neither_direction_works` | `transport` | both 0 → `CannotSendOrReceive`; the event is returned once |
| `exactly_twenty_seconds_is_not_a_loss` | `transport` | 4 pings, a pong at start + 20 s with both 0 → no change; at 20 s + 1 ms → fallback |
| `three_pings_are_not_a_loss` | `transport` | 3 pings attempted, a pong at 30 s with both 0 → no change; after the 4th → fallback (R5-01) |
| `no_ping_sent_never_falls_back` | `transport` | 5 min of pongs with both 0, `on_udp_ping_sent` never called → no change, nothing marked (R5-01, R5-06) |
| `a_stall_without_pings_is_not_a_loss` | `transport` | counters rising, then a 60 s gap with one ping and a pong whose counts have not risen yet → no change; the next pong shows the rise (R5-01) |
| `stays_on_udp_while_both_counters_rise` | `transport` | 10 min of pongs, +1 each way per pong → never a change |
| `detects_a_break_in_mid_connection` | `transport` | counters rise until 60 s, then freeze → fallback at the first pong more than 20 s after the last rise; cause from the frozen side; **`remember: false`, `memory_update() == None`** (R5-04) |
| `a_break_after_udp_worked_is_not_remembered` | `transport` | remote rose once at 5 s, local never → fallback `CannotReceive` with `remember: true`; both rose, then remote freezes → `remember: false` (R5-04) |
| `returns_after_four_each_way` | `transport` | after a fallback: +4/+3 → no change; +4/+4 → `Recovered`, route `Udp`, `memory_update() == Some(false)`, `udp_confirmed()` (R5-10) |
| `remembered_broken_returns_like_upstream_before_7302` | `transport` | hint set, counters 0 → 4/4 → `Recovered` at the pong that shows both at 4 |
| `a_lossy_path_does_not_flap` | `transport` | one datagram each way every 15 s: no fallback; after a fallback, return only once 4 each way have arrived |
| `a_counter_that_goes_down_is_a_restart_not_a_loss` | `transport` | on UDP, remote 50 → 2 → 3: no fallback, no panic, the rises are counted |
| `a_counter_that_goes_down_during_the_fallback_neither_panics_nor_returns` | `transport` | remote 50 → fallback → 2 → 3, local rising → no `Recovered` until 4 counted after the fallback (2 + 1 + 1); no overflow at `u32::MAX` → 0 (R5-02) |
| `a_rekey_does_not_cause_a_loss` | `transport` | `observe` with a crypt state replaced by a new `CryptSetup` (local back to 0, then rising) → no fallback (R5-02) |
| `force_tcp_suspends_the_rule` | `transport` | under `ForceTcp`, 60 s of zero counters → no event, nothing remembered |
| `entering_force_tcp_asks_for_a_tunnelled_ping_now` | `transport` | `set_mode(ForceTcp)` returns `{ udp: false, tunnel: true }` (D-10 A or B; `tunnel: false` under C) |
| `leaving_force_tcp_restarts_the_probe` | `transport` | `set_mode(Auto)` at t → `Udp`, loss counted from t (4 pings and 20 s after t) |
| `leaving_force_tcp_keeps_the_earlier_cause` | `transport` | fallback `CannotReceive`, then `ForceTcp`, then `Auto` → `Fallback { CannotReceive }`, not `RememberedBroken` (R5-10) |
| `observe_reads_ping_and_crypt_counters` | `transport` | `Message::Ping { good: Some(7) }` with a crypt state that decrypted 5 → same as `on_tcp_pong(7, 5)`; `good: None` → 0; other messages → `None` |
| `udp_confirmed_after_one_each_way` | `transport` | `false` at start, `true` once both rose, `false` at a fallback, `true` at `Recovered`, `false` after `set_mode(Auto)` |
| `resync_waits_for_five_quiet_seconds` | `voice` | failure at 1 s and at 5 s → `false`; at 5 s + 1 ms → `true` |
| `resync_requests_are_more_than_five_seconds_apart` | `voice` | `true` at 10 s; `false` at 12 s and 15 s; `true` at 15 s + 1 ms |
| `a_decrypted_datagram_postpones_the_resync` | `voice` | `on_decrypted` at 9 s → `false` until 14 s + 1 ms |
| `encode_tunnel_ping_into_matches_udp_encode` | `voice` | the bytes equal `udp::encode(&UdpMessage::Ping(..))`; `out` unchanged and `LegacySendingNotSupported` on a legacy session (D-10 A or B) |
| `deprecated_fallback_policy_still_works` | `udp` | the existing three tests, with `#[allow(deprecated)]` |

### 5.2 Timeline tests (`tests/transport_timeline.rs`, `#[tokio::test(start_paused = true)]`)

Drive the real `ping::KeepAlive` and the policy together with a scripted "server" that decides, per scenario, whether
each UDP ping is counted (remote) and echoed (local), and that **answers each TCP ping 50 ms later** (rev. 2, R5-05),
so no assertion sits on the 20 s boundary. Each test asserts the paused-clock instant of every `TransportChange`, the
number of UDP pings and of tunnelled pings sent.

| Test | Scenario | Expected |
| --- | --- | --- |
| `udp_works_all_along` | every ping counted and echoed, 5 min | no change; 60 UDP pings, 0 tunnelled |
| `udp_blocked_from_the_start` | nothing counted | `FellBack { CannotSendOrReceive, remember: true }` at 20.05 s (the 20 s tick's pong, 4 pings attempted); from then on one UDP and one tunnelled ping per tick (D-10 A) |
| `udp_blocked_then_unblocked` | blocked up to and including the 60 s tick | fallback at 20.05 s; `Recovered` at 80.05 s (pings of 65, 70, 75, 80 s counted); tunnelled pings stop after it |
| `udp_breaks_mid_connection` | works up to and including the 40 s tick | last rise at 40.05 s; fallback at 65.05 s (at 60.05 s exactly 20 s have passed, not more), `remember: false` |
| `suspend_like_gap` | works; the clock jumps 40 s without a tick, then one tick whose UDP ping is counted only in the following reply | no change (R5-01) |
| `force_tcp_whole_connection` | — | `Forced`; zero UDP pings in 5 min; one tunnelled ping per tick; no change |
| `force_tcp_toggled` | UDP works; `set_mode(ForceTcp)` at 31 s, `set_mode(Auto)` at 92 s | one tunnelled ping at 31 s, then one per tick until 90 s; no UDP ping at the 35-90 s ticks, UDP pings again from 95 s; state `Forced` from 31 s, `Udp` from 92 s; no change event |
| `remembered_broken_and_still_broken` | hint, nothing counted | no event in 5 min (already on the tunnel); UDP and tunnelled pings every 5 s |

### 5.3 Gate (every task)

`cargo fmt --check`; `cargo clippy -p mumble-client --all-targets -- -D warnings` (MSRV 1.85 via
`clippy::incompatible_msrv`); the whole suite (doctests included) with default features,
`--no-default-features --features legacy-udp` and `--no-default-features`; `cargo doc -p mumble-client --no-deps` with
`RUSTDOCFLAGS=-D warnings` for T5; `CARGO_BUILD_JOBS=2`.

---

## 6. Tasks

One worktree from `main` at `6132f2e` (e.g. `/home/user/wt-librumble-l05`, branch `wp-l05-transport-policy`), one
compile slot, tasks in order. Conventional Commits, staging by explicit path. Free disk checked with `df -h` before
T7 (rumble build, ≥ 15 GB); the worktree and its `target/` are removed when the WP merges.

| # | Task | Files | Tests | Depends |
| --- | --- | --- | --- | --- |
| T0 | Owner decisions (§9) recorded in ADR-0052; plan revised if they differ from the recommendations | `porting/decisions/ADR-0052-*.md`, this plan | — | owner |
| T1 | `transport` module: types, constants, `new`, `route`, `state`, `mode`, `ping_plan`, `on_udp_ping_sent` | `src/transport.rs`, `src/lib.rs` | start and Force TCP rows of §5.1 | T0 |
| T2 | The counting and the loss and return rule: `on_tcp_pong`, `observe`, `udp_confirmed`, `memory_update` | `src/transport.rs` | loss, stall, no-ping, return, memory, lossy, counter-restart, re-key, observe rows | T1 |
| T3 | `set_mode` (with the returned `PingPlan`) | `src/transport.rs` | the three `force_tcp`/`leaving_force_tcp` rows and `entering_force_tcp_…` | T2 |
| T4 | `voice::ResyncRule`, `RESYNC_AFTER`; `VoiceSession::encode_tunnel_ping_into` (D-10 A or B) | `src/voice.rs` | resync rows, `encode_tunnel_ping_into_…` | T0 |
| T5 | `#[deprecated]` on `UdpFallbackPolicy` (its tests `#[allow(deprecated)]`); module docs of `transport` with the compiling `no_run` loop of §3.5; doc fixes: `udp` module lines 1-3, `build_resync_request` (`src/voice.rs:251-257`), `send_udp_tunnel` (`src/connection.rs:604` and its split twin); README "Status" bullet | `src/udp.rs`, `src/transport.rs`, `src/voice.rs`, `src/connection.rs`, `README.md` | doctests, `cargo doc` gate | T3, T4 |
| T6 | Timeline tests | `tests/transport_timeline.rs` | §5.2 | T3 |
| T7 | **Consumer checks**, in scratch copies with an uncommitted `[patch."https://github.com/Mello-Bot/librumble"]`, nothing committed in either consumer: (a) bot `dbd1b79` unchanged: `cargo check --all-targets`, `cargo test -p mumble-bot --lib`; (b) **prototype alignment of the bot** as in §7.2, unit suite green, diff size and the tests that changed recorded; (c) rumble `409895e` unchanged: `cargo check -p rumble --all-targets`, ≥ 15 GB free, `CARGO_BUILD_JOBS=2`, shared rumble `CARGO_TARGET_DIR` if one exists. A failure in (b) that needs an API change goes back into T1-T4 | `porting/WP-L05.md` | the bot's unit suite | T6 |
| T8 | Work log `porting/WP-L05.md` (what changed, test table, the consumer steps of §7, the #7302 finding) | `porting/WP-L05.md` | — | T7 |

Commit types: T1-T4 `feat(transport)` / `feat(voice)`, T5 `docs` (the deprecation in its own `refactor(udp)` commit),
T6 `test(transport)`, T8 `docs(porting)`.

---

## 7. Alignment of the consumers (after this WP)

### 7.1 rumble — `rumble/planning/WP-R02-rumble-tunnel-and-udp.md` part 2

Planned in detail there. STEP 9.6 has merged (`409895e`, `KeepAlive` in `drive_connection`); part 2 starts once this WP
merges, with a pin move to its last commit. In short:
- `UdpPolicy`, its 1 s `udp_ping_timer`, `ResyncPolicy` and the `Transport`-tagged ping confirmation are removed;
  `TransportPolicy` (pings per `ping_plan()` at `Tick::Ping`, `on_udp_ping_sent`, route per frame, `observe` on every
  TCP message) and `ResyncRule` replace them. Only those call sites use `tokio::time::Instant::now()` (R5-07).
- Force TCP setting (persisted, applied live with `set_mode`), the per-server memory in rumble's settings (from
  `memory_update()`, with the server key in the event), an icon with tooltip (`TransportState`), chat notices with
  upstream's wording (`FallbackCause`).
- A legacy server: no ping is encoded, so no fallback and no mark; rumble keeps its "legacy voice refused" notice.
- Behaviour changes for rumble users: voice starts on UDP (no tunnel phase while unconfirmed); UDP pings every 5 s
  instead of 1 s; loss after 20 s and 4 pings without a good datagram in one direction instead of 10 s without a pong;
  return after 4 good datagrams each way instead of one pong; resync asked after 5 s without a datagram that
  decrypts instead of at every 5th failure; under D-10 (A), a small tunnelled ping every 5 s while voice is on TCP.

### 7.2 librumble-bot (a bot WP; only when the owner says so)

Public API of `mumble-bot`: **unchanged** in shape. `UdpMode::{Auto, TunnelOnly}` stay; `Auto`'s rustdoc changes
(numbers and signal, below). `near` changes nothing.

Removes: `voice/udp.rs`'s `UdpPolicy`, `PingPlan`, `PongOutcome`, `LOSS_AFTER`, `RECOVERY_PONGS`, `ResyncRule`,
`RESYNC_AFTER` and their 13 tests (the rules move to the library and are tested there; §5).

Changes:
- The actor forwards the server's `good` with the pong: `VoiceCommand::TcpPong { remote_good }` sent where the actor
  consumes `Message::Ping` (`actor/live.rs:377-380`), for keep-alive **and** barrier pongs (each carries the server's
  current count; the policy does not care which ping it answers); the voice task calls
  `policy.on_tcp_pong(remote_good, session.crypt_state().good(), now)`.
- `ping_tick`: per `policy.ping_plan()`: the UDP ping (then `on_udp_ping_sent`), and under D-10 (A) the tunnelled ping
  through the existing tunnel lane (`VoiceToActor`), as tunnelled voice goes today. The timestamp rule stays in the
  task; RTT matching keeps a 4-slot timestamp ring of its own (`stats().udp_rtt` is public).
- `switched(to)` is driven by `TransportChange`; `known_broken` is updated from `memory_update()` (a `None` leaves it);
  log texts take the cause.
- `datagram`: `resync.on_decrypt_failure` only for `Decrypt(Rejected)`, nothing for `Decrypt(TooShort)`,
  `on_decrypted` otherwise (today `on_good` also for `TooShort`, `task.rs:478-497`).
- `TunnelOnly` keeps binding no socket (the bot's choice); the policy is created with `TransportMode::ForceTcp` so the
  state reads `Forced`. A `TunnelOnly` bot never sends a UDP datagram, so Murmur never learns an address and already
  sends everything over TCP; the tunnelled ping is harmless there and the bot may skip it. Under `Auto`, D-10 matters
  most for the bot: listen-only and recording bots never talk, so without the tunnelled ping a fallback would not move
  their downstream off a dead UDP path.

Behaviour changes (an amendment of ADR-0014 D11, owner's go needed): loss after 20 s **and** 4 pings without a good
datagram counted in one direction (server-reported or local), checked at TCP pongs, instead of 15 s without a UDP pong
checked at ticks — 20-30 s instead of up to 20 s after a break; return after 4 good datagrams each way since the
fallback (≈ 15-20 s) instead of 2 consecutive pongs (≈ 5-10 s); a path whose RTT exceeds 5 s can now return; the
in-memory mark is set only when a direction never worked in the connection (R5-04), not after every loss. Conformance
tests (`tests/conformance.rs:713-816`): the 8 s outage stays below the loss rule; the 22 s outage of
`udp_outage_beyond_the_grace_period_is_repaired` no longer surely triggers a fallback (20-30 s after the break) and
must grow to about 35 s; the recovery wait inside `udp_outage_is_repaired` grows to about 25 s.

Under D-1 (C) instead, none of the rule changes happen and the bot only swaps its code for the library's.

---

## 8. Risks

| Risk | Mitigation |
| --- | --- |
| D-1 (B) deviates from upstream's literal counters | Same result at the start of a connection and for a remembered server (§3.2 table); the deviation is only where upstream has no answer (a break in mid-connection), is what O-1 asks for, and writes no mark (R5-04) |
| A stall, a system suspend or a ping that was never sent looks like a loss | The ping gate: a direction fails only after 20 s **and** 4 attempted pings without a rise (R5-01); tests `a_stall_…`, `no_ping_sent_…`, `suspend_like_gap` |
| Counters that go down (server reset, local re-key in librumble) | Monotonic deltas, no subtraction from a stored value (R5-02); tests for both directions and for the re-key |
| A server reports no `good` in its `Ping` (non-Murmur) | Falls back after 20 s, marks, stays on the tunnel, exactly as the official client; voice keeps working. Documented on `on_tcp_pong` |
| A silent client keeps receiving on a dead UDP path after a fallback, or after Force TCP is switched on (Murmur follows the client's voice, `Server.cpp:1785-1795`) | D-10 (A)/(B): a tunnelled ping. Under D-10 (C): documented in the rustdoc and in rumble's tooltip |
| A non-Murmur server treats a tunnelled ping differently (relays, rejects, answers) | Unverified for uMurmur and Grumble; Murmur drops it after flipping the flag. A rejection is a non-fatal message on the TCP stream; T8 records the check of their sources as a follow-up |
| First 20 s of voice lost on a UDP-blocked network without memory | Upstream's cost, accepted by O-1; the memory (O-3) removes it from the second connection on |
| Policy evaluated only at TCP pongs: a slow TCP path delays the decision | Upstream does the same; the keep-alive kills a TCP path that does not answer 4 pings |
| Bot alignment changes D11's numbers | Only with the owner's go and an ADR-0014 amendment; D-1 (C) avoids it |
| MSRV 1.85 | §5.3; nothing needs more (enum `#[default]` is 1.62) |

---

## 9. Decisions for the owner

### D-1 — Loss and return signal
- (A) **Upstream literally:** cumulative counters since the start of the connection; fall back at a TCP pong more
  than 20 s after the start while a counter is 0; return when both are > 3. With O-1's pings, return works; a break
  after UDP has worked is never detected (voice lost until reconnect), which contradicts "falls back when UDP stops
  working".
- (B) **Recommended (amended in rev. 2):** upstream's signals and thresholds (the server-reported and local `good`
  counters, 20 s, 4), counted monotonically per pong; a direction fails after 20 s **and** 4 attempted UDP pings
  without a rise (R5-01); return after 4 good datagrams each way since the fallback (R5-02); the server is marked only
  under upstream's condition (R5-04). Same as upstream at the start of a connection and for a remembered server; also
  detects a break in mid-connection (20-30 s) without marking the server. The bot's numbers change when it aligns.
- (C) The bot's rule moved into the library: recent UDP pongs, 15 s, two consecutive pongs (ADR-0014 D11, after
  pymumble-typed). No behaviour change for the bot; faster recovery; but not upstream's signal or numbers, and a path
  with RTT > 5 s never returns.

### D-2 — Scope
- (A) **Recommended:** the transport policy and the resync rule (both are implemented twice today, differently;
  rumble's resync rule is not upstream's).
- (B) The transport policy only; each consumer keeps its resync rule.

### D-3 — How the policy meets the keep-alive
- (A) **Recommended:** a separate sans-IO `TransportPolicy`, asked at `Tick::Ping` (`ping_plan`), told about the UDP
  pings attempted (`on_udp_ping_sent`, rev. 2) and fed at TCP pongs (`observe`); `KeepAlive` and `Tick` unchanged.
- (B) A new wrapper type (`VoiceKeepAlive`) that owns a `KeepAlive` and the policy and returns a richer tick. Additive,
  but a second keep-alive type for the same timer, and the bot's actor/voice-task split would have to break it apart
  again.
- (C) A `udp` field in `Tick::Ping`: breaking for both consumers (`Tick` is exhaustive, ADR-0050 D-11).

### D-4 — Clock and start instant
- (A) **Recommended:** `tokio::time::Instant` arguments; `new(…, now)` is called when the voice session starts (after
  the handshake). Upstream counts from `connectToHost`; the difference is the TCP + TLS + handshake time, normally
  under a second. rumble passes `tokio::time::Instant::now()` at these call sites only (R5-07).
- (B) `std::time::Instant` (rumble's current type; no paused-clock timeline tests).
- (C) No clock: count TCP pongs instead of seconds. Ties the rule to the ping interval, and wrong for the bot, whose
  barrier pongs come at the command rate, not the keep-alive rate (`bot/src/actor/live.rs:356-364`).

### D-5 — Module and the existing `UdpFallbackPolicy`
- (A) **Recommended:** new module `transport`; `udp::UdpFallbackPolicy` deprecated now, removed in a later breaking
  release.
- (B) New module; `UdpFallbackPolicy` kept as is (two answers to one question in the crate).
- (C) Remove `UdpFallbackPolicy` now: breaking in principle, though neither consumer uses it.

### D-6 — Force TCP changed during a connection
- (A) **Recommended:** applied at once (upstream reads the mode per packet). Entering suspends the rule and the UDP
  pings (and, under D-10, sends one tunnelled ping at once); leaving restarts the probe at that instant (UDP, or the
  tunnel with the earlier cause if the server is marked or fell back earlier in the connection).
- (B) Leaving resumes the state from before forcing (stale counters decide; can fall back at once).
- (C) The mode is fixed per connection; a change applies at the next connection.

### D-7 — Thresholds
- (A) **Recommended:** fixed upstream constants (`UDP_LOSS_AFTER` 20 s, `UDP_LOSS_PINGS` 4, `UDP_RECOVERY_PACKETS` 4
  meaning "at least 4", upstream's `> 3`), public for documentation and tests.
- (B) A `TransportRules` struct (`#[non_exhaustive]`, `Default` = upstream) passed to `new`, so a consumer could keep
  other numbers.

### D-8 — Exhaustiveness
- (A) **Recommended:** `TransportState`, `TransportChange`, `VoiceRoute`, `TransportMode` exhaustive (a new state or
  transition must be handled, as `Tick`); `FallbackCause` `#[non_exhaustive]` (a generic text is a safe default);
  `PingPlan` a plain struct with public fields.
- (B) All `#[non_exhaustive]`.

### D-9 — Order and alignment
- (A) **Recommended:** WP-L05 lands alone, with the bot's alignment prototyped in a scratch copy (T7 b); rumble aligns
  in WP-R02 part 2 (STEP 9.6 has merged, so it can start as soon as WP-L05 merges); the bot aligns only when the owner
  says so (with an ADR-0014 D11 amendment under D-1 B).
- (B) WP-L05 and WP-R02 part 2 together, in one session.

### D-10 — A tunnelled ping while voice is on the tunnel (**new in rev. 2**, review R5-03; a deliberate deviation from upstream)

Murmur sends a client's voice over UDP as long as it has not received a tunnelled packet from that client (§2.1). A
client that falls back without talking — a listen-only user, a recording bot, or anyone who falls back because the
server's packets do not reach it, or because UDP broke in mid-connection — keeps being sent everyone's voice on the
dead UDP path; the fallback then changes nothing it hears. The same happens right after Force TCP is switched on in
mid-connection, which is what upstream's #4881/#7302 tried to fix. Upstream never sends a tunnelled ping.
- (A) **Recommended:** while the route is the tunnel (fallback, a remembered-broken start, Force TCP), send a small
  plaintext ping through the tunnel with every keep-alive tick, and one at once on each move to the tunnel (a
  `FellBack`, `set_mode(ForceTcp)`). Murmur decodes and drops it, but it moves the downstream to TCP. Stateless for
  the consumer (one question per tick), about 10 bytes every 5 s, and robust if a server ever sets its flag back.
  Needs `VoiceSession::encode_tunnel_ping_into`.
- (B) One tunnelled ping only at each move to the tunnel (a `FellBack`, `set_mode(ForceTcp)`, and the first tick of a
  remembered-broken or forced start). Enough for Murmur today (only UDP audio sets the flag back, and a client on the
  tunnel sends none), but the consumer has to send it at the transitions it would otherwise only display.
- (C) Upstream literally: no tunnelled ping. A silent client may keep receiving on a dead UDP path for the whole
  connection; documented in the rustdoc and in rumble's tooltip.

---

## 10. Changes in rev. 2 (response to the review)

| Point | Severity | Response | Where |
| --- | --- | --- | --- |
| R5-01 time alone triggers the loss | major | **Accepted.** `on_udp_ping_sent`; a direction fails only after 20 s **and** `UDP_LOSS_PINGS` (4) attempted pings without a rise. Stalls, suspends, legacy servers and missing crypt state no longer cause a fallback or a mark. Example and both consumer sections call it | §3.2, §3.3, §3.5, §5.1, §5.2, §7, §8, D-1, D-3, D-7 |
| R5-02 counters that go down | major | **Accepted.** Monotonic per-pong deltas (`new < last` = restart from 0), sums since the fallback, no subtraction from a baseline; the local re-key of `apply_crypt_setup_update` documented | §2.2, §3.2, §3.3 (`observe` doc), §5.1 |
| R5-03 silent client keeps receiving on UDP | major | **Accepted as a new owner decision D-10** (recommended: a tunnelled ping every tick while on the tunnel and at once on each move to it, including entering Force TCP). `PingPlan`, `set_mode` returns one, `encode_tunnel_ping_into` | §2.1, §3.2, §3.3, §3.5, §5, §7, §8, D-6, D-10 |
| R5-04 the mark means something else than upstream's | major | **Accepted.** `FellBack { cause, remember }`, `remember` only under upstream's condition (a direction never counted since the start or the last return to `Auto`); `memory_update()` with `None` for a mid-connection fallback. This restores "as upstream does" (O-3), so no new decision; the table of what is remembered when is in §3.2 | §3.2, §3.3, §5.1, §7.2 |
| R5-05 20 s vs 25 s | minor | **Accepted.** The scripted server answers 50 ms later; timelines assert 20.05 s; the exact boundary stays a unit test; §3.2's table and WP-R02 agree | §3.2, §5.2, WP-R02 §2.5 |
| R5-06 legacy servers | minor | **Accepted.** Covered by R5-01 (no ping encoded → no fallback); stated in §3.3 and §7.1; rumble test in WP-R02 | §3.2, §3.3, §7.1 |
| R5-07 clock claims | minor | **Accepted.** rumble uses `std::time::Instant` in net and audio code; it passes `tokio::time::Instant::now()` at the policy's call sites only; D-4 (A) stands | §2.4, §3.3, D-4, WP-R02 §2.4 |
| R5-08 Force TCP plumbing (WP-R02) | minor | **Accepted** in WP-R02: `force_tcp` and the memory stamped by `NetworkBridge` like `SelfAudioState`, dual send for live changes | WP-R02 §2.4 |
| R5-09 `remember` without a key (WP-R02) | minor | **Accepted** in WP-R02: the event carries the server key | WP-R02 §2.4, §2.5 |
| R5-10 `udp_confirmed` and the `RememberedBroken` label | minor | **Accepted.** `Recovered` sets confirmed; leaving Force TCP keeps the cause of the connection's last fallback | §3.2, §5.1 |
| R5-11 `TooShort` is not a failure | minor | **Accepted.** Only `Decrypt(Rejected)` counts; `TooShort` is ignored; example and bot notes updated | §3.4, §3.5, §7.2 |
| R5-12 WP-R02 stale base | minor | **Accepted** in WP-R02 (base `409895e`, file list, `settings.toml`, icon path); this plan's headers and §2.4 updated too | header, §2.4, WP-R02 |
| R5-13 example does not compile | nit | **Accepted.** §3.5 rewritten with every name defined, `&*message`, real buffers; T5 runs the doctests | §3.5, T5 |
| R5-14 citations | nit | **Accepted.** `87bb9bcd` on master, `aeb7b719` = #7317 (1.5.x), #7306 (1.6.x); `setKey` evidence `CryptStateOCB2.cpp:59-68`; crypt state at `ServerHandler.cpp:957` | header finding, §2.1 |
| R5-15 naming and leftovers | nit | **Accepted.** `UDP_RECOVERY_PACKETS = 4` with `>=`; `build_resync_request` and `send_udp_tunnel` docs in T5 | §3.3, §1, T5 |
