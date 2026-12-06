# ADR-0052: librumble — voice transport policy (UDP or TCP tunnel) and crypt-resync rule (WP-L05)

**Status:** Accepted
**Date:** 2026-12-06
**Deciders:** Project owner
**Plan:** `porting/plans/WP-L05-udp-transport-policy.md` (rev. 2), review `WP-L05-udp-transport-policy.review.md`

## Context

A Mumble client sends voice either over UDP (encrypted) or through the TCP `UDPTunnel` message (plaintext), and must
decide when to fall back to the tunnel and when to return. It must also decide when a UDP datagram that does not
decrypt asks the server for a crypt resync. Both consumers of librumble implement both rules today, differently, and
neither as the official client does: `rumble` starts on the tunnel until a UDP pong confirms UDP and asks for a resync
at every fifth decrypt failure; `librumble-bot` decides on recent UDP pongs (15 s, two consecutive pongs, ADR-0014
D11). CLAUDE.md puts behaviour both consumers need at the lowest common layer. librumble only offered
`udp::UdpFallbackPolicy`, a two-boolean truth table without a rule, used by neither consumer.

The owner had already decided (plan O-1..O-5): align to the official client (start on UDP, fall back when UDP stops
working, keep sending UDP pings on the fallback so voice returns); a Force TCP mode that tunnels and sends no UDP
ping; "UDP broken" remembered per server as upstream does, persisted by the consumer; the state shown as an icon in
rumble; verification by automated tests only. The plan found that upstream PR #7302 (back-ported to 1.5.939 and 1.6.x)
stops the UDP pings after any fallback, so the official client can no longer return to UDP within a connection; O-1
follows the pre-#7302 behaviour for the fallback and the post-#7302 behaviour for Force TCP.

The adversarial review of rev. 1 found no blocker; rev. 2 answers its four major findings: the loss rule is gated on
UDP pings actually attempted (R5-01), counters are counted as monotonic per-pong deltas so a counter that goes down
cannot underflow (R5-02), a tunnelled ping moves Murmur's downstream to TCP for a silent client (R5-03, new decision
D-10), and the server is marked only under upstream's condition (R5-04).

## Decision

All decisions of plan section 9 are accepted as recommended; D-1 takes (B) as amended in rev. 2, D-10 takes (A).

- **D-1 (B, amended) Loss and return signal:** upstream's signals and thresholds (the server-reported `good` from each
  TCP `Ping` reply and the local `VoiceCryptState::good()`, 20 s, 4), counted as monotonic per-pong deltas (a value
  below the previous one is a restart from 0). A direction fails at a TCP pong when it has not risen for more than
  `UDP_LOSS_AFTER` (20 s) **and** at least `UDP_LOSS_PINGS` (4) UDP pings were attempted since its last rise. Voice
  returns when both directions counted at least `UDP_RECOVERY_PACKETS` (4) good datagrams since the fallback. The
  fallback asks to remember the server only when a direction was never counted since the start of the connection (or
  the last return to `Auto`), as upstream; a return clears the mark. Rejected: (A) upstream literally (a break after
  UDP has worked is never detected, contradicting O-1); (C) the bot's pong rule (neither upstream's signal nor its
  numbers; a path with RTT > 5 s never returns).
- **D-2 (A) Scope:** the transport policy and the resync rule. Rejected: (B) the transport policy only.
- **D-3 (A) Keep-alive:** a separate sans-IO `TransportPolicy`, asked at `Tick::Ping` (`ping_plan`), told about each
  UDP ping attempted (`on_udp_ping_sent`) and fed at TCP pongs (`observe` / `on_tcp_pong`); `ping::KeepAlive` and the
  exhaustive `ping::Tick` stay unchanged. Rejected: (B) a `VoiceKeepAlive` wrapper (a second keep-alive type, broken
  apart again by the bot's actor/voice-task split); (C) a field in `Tick::Ping` (breaking).
- **D-4 (A) Clock:** `tokio::time::Instant` arguments; the policy is created when the voice session starts. rumble
  passes `tokio::time::Instant::now()` at these call sites only. Rejected: (B) `std::time::Instant` (no paused-clock
  tests); (C) counting pongs instead of time (wrong for the bot, whose barrier pongs come at the command rate).
- **D-5 (A) Module:** a new module `transport`; `udp::UdpFallbackPolicy` is `#[deprecated]` now and removed in a later
  breaking release. Rejected: (B) keeping both; (C) removing it now.
- **D-6 (A) Force TCP during a connection:** applied at once. Entering suspends the rule and the UDP pings and asks
  for one tunnelled ping now; leaving restarts the probe at that instant (UDP, or the tunnel with the cause of the
  connection's last fallback, or `RememberedBroken`, if the server is marked). Rejected: (B) resuming the stale state;
  (C) fixed per connection.
- **D-7 (A) Thresholds:** fixed public constants `UDP_LOSS_AFTER` = 20 s, `UDP_LOSS_PINGS` = 4,
  `UDP_RECOVERY_PACKETS` = 4 (upstream's `> 3`). Rejected: (B) a configurable `TransportRules`.
- **D-8 (A) Exhaustiveness:** `TransportState`, `TransportChange`, `VoiceRoute` and `TransportMode` exhaustive;
  `FallbackCause` `#[non_exhaustive]`; `PingPlan` a plain struct with public fields. Rejected: (B) all
  `#[non_exhaustive]`.
- **D-9 (A) Order:** WP-L05 lands alone, with the bot's alignment prototyped in a scratch copy; rumble aligns in
  WP-R02 part 2; the bot aligns only when the owner says so, with an ADR-0014 D11 amendment. Rejected: (B) WP-L05 and
  WP-R02 part 2 in one session.
- **D-10 (A) Tunnelled ping:** while voice is on the tunnel (fallback, a remembered-broken start, Force TCP), the
  plan of every keep-alive tick includes a plaintext ping through the tunnel, and one is asked for at once on each
  move to the tunnel (a `FellBack`, `set_mode(ForceTcp)`). Murmur decodes and drops it, but it clears the client's UDP
  flag and so moves the downstream to TCP, which upstream never does for a client that does not talk. A deliberate
  deviation from upstream. Needs `VoiceSession::encode_tunnel_ping_into`. Rejected: (B) only at the moves (the
  consumer would have to act on transitions it otherwise only displays); (C) none (a silent client keeps receiving on
  a dead UDP path).

### Amendment to D-10 (owner, 2026-12-06)

Raised by the librumble-bot WP-B04 review (finding M-1): a client that does not play incoming voice gains nothing
from the tunnelled ping and pays for it (the voice the server sends it moves onto the TLS stream). The owner chose to
keep the tunnelled ping **as the consumer's choice**:

- `PingPlan::tunnel` and `TransportChange::FellBack` still ask for it; their documentation now says it is for
  clients that play incoming voice and that others ignore it. rumble sends it; the bot does not (it then behaves
  exactly as the official client).
- It never replaces the UDP ping, which is still sent and alone detects the return: Murmur answers UDP pings over UDP
  whatever path it uses for voice (`Server.cpp:1057`, `force = true`).
- `encode_tunnel_ping_into` never emits a 1-byte ping (timestamp 0 is sent as 1): Murmur drops tunnelled messages
  under 2 bytes (`Server.cpp:1788`) before they can move its voice to TCP.

**Why librumble differs from the official client** (verified at `mumble@ca092bfa`). The client never tunnels a ping:
`ServerHandler.cpp:638-647` sends the UDP ping only as a datagram, and only while on UDP; only voice goes through the
tunnel (`:335-346`). Murmur chooses the path of the voice it sends a client from that client's last packet: it uses UDP
once it knows the client's UDP address (`ServerUser.cpp:34`, `aiUdpFlag = 1`), moves to TCP on any tunnelled message of
at least 2 bytes (`Server.cpp:1786-1795`) and back to UDP only on UDP voice (`:1038`); the TCP `Ping` and UDP pings do
not change it. So when UDP fails only from the server to the client, the official client falls back but Murmur keeps
sending voice to the dead UDP path, and a client that does not talk hears nobody until it talks or reconnects. This is
an upstream bug, limited to one-way (server-to-client) UDP loss and listen-only users; the tunnelled ping avoids it.
When UDP fails from the client to the server, Murmur never learns the address and uses TCP anyway, and under Force TCP
from the start no UDP ping is sent, so neither case needs it.

## Consequences

- librumble gains additive API only: module `transport` (`TransportMode`, `VoiceRoute`, `PingPlan`, `TransportState`,
  `FallbackCause`, `TransportChange`, `TransportPolicy`, `UDP_LOSS_AFTER`, `UDP_LOSS_PINGS`, `UDP_RECOVERY_PACKETS`),
  `voice::{ResyncRule, RESYNC_AFTER}` and `VoiceSession::encode_tunnel_ping_into`. No feature, crate or error variant
  is added; `Tick`, `Event` and `Connection` are untouched. The deprecation warns only where `UdpFallbackPolicy` is
  named; neither consumer names it.
- The library opens no socket, runs no timer and persists nothing: the consumer sends the pings it is asked for,
  routes voice per `route()`, and stores `TransportChange::memory_update()` for the server.
- Compared with the official client: the same result at the start of a connection and for a remembered server
  (pre-#7302 return); a break in mid-connection is also detected (20-30 s) and not remembered; a stall or suspend, a
  legacy server or a missing crypt state never cause a fallback because no pings were attempted; a tunnelled ping
  every 5 s while on the tunnel.
- rumble's behaviour changes when it aligns (voice starts on UDP, pings every 5 s, loss after 20 s and 4 pings,
  return after 4 each way, upstream's resync rule); the bot's D11 numbers change when it aligns, with an ADR-0014
  amendment and longer outage conformance tests.

## Residuals

- **R-1** A non-Murmur server (uMurmur, Grumble) may treat the tunnelled ping differently (relay, reject, answer);
  unverified, a follow-up of the work log.
- **R-2** A server that does not report `good` in its `Ping` reply falls back after 20 s, is marked and stays on the
  tunnel, as with the official client.
- **R-3** The first 20 s of voice are lost on a UDP-blocked network without memory (upstream's cost); the memory
  removes it from the second connection on.
