# ADR-0050: librumble — connection timeouts and dead-connection detection (WP-L03)

**Status:** Accepted
**Date:** 2026-12-05
**Deciders:** Project owner
**Plan:** `porting/plans/WP-L03-connection-timeouts.md` (rev. 2), review `WP-L03-connection-timeouts.review.md`

## Context

Two consumers of librumble implement the same connection rules above the library: `librumble-bot` (ADR-0014 D23,
`mumble-bot` `connect.rs`/`config.rs`) and `rumble` (STEP 9.2, `net/bridge.rs`): a 30 s connect timeout, a bound on
the Mumble handshake, and a disconnect after 4 unanswered TCP pings, all taken from the official client
(`ServerHandler.cpp`). The owner decided that shared behaviour belongs at the lowest common layer, librumble, and
that the consumers align afterwards. The adversarial review of rev. 1 found no blocker; rev. 2 answers its two
major findings (the bot keeps its outer per-address timeout; the worst-case connect time and the stage name in
rumble's error message are stated and kept).

## Decision

All decisions of plan section 9 are accepted as recommended:

- **D-1 (A)** All three rules move into librumble: the ping liveness rule, the timers, and the TCP+TLS connect under a
  timeout. The connection budget and the reconnect policy stay in the bot layer or the application. The owner noted
  that a future `rumble-server` (server side of the protocol, `mumble-server`) would be welcome but is out of scope;
  nothing in this WP may make the client-side API harder to share with it.
- **D-2 (A)** tokio `time` always on, `net` enabled by the existing `rustls` feature, `test-util` in dev-dependencies
  only. No new crate.
- **D-3 (A)** `ping::Liveness` (clock-free state machine) plus `ping::KeepAlive` (tokio interval wrapper).
- **D-4 (A)** Missed ticks are delayed, not fired in a burst.
- **D-5 (A)** Handshake bound = `ping_interval × (max_in_flight_pings + 1)`, with 4 when the ping check is off.
- **D-6 (D)** A new handshake entry point with its own two-case error type, convertible into the general connect
  error; `HandshakeError` and `Event` are unchanged.
- **D-7 (B)** Per-address TCP+TLS window (30 s) and handshake bound as upstream, plus an optional overall deadline
  that still names the stage that timed out. rumble sets it to 30 s; the bot leaves it unset.
- **D-8 (A)** `connect_host` moves to the next address after any TCP error or a timeout, not after a TLS error.
- **D-9 (A)** `connect_address` with a callback when the TCP connect completes, for the bot's budget.
- **D-10 (A)** WP-L03 lands alone, with the bot's alignment tried only in an uncommitted scratch copy; rumble aligns
  at its next pin move; the bot only when the owner says so.
- **D-11 (A)** `Tick` stays exhaustive: a new verdict is a deliberate breaking change.

## Consequences

- librumble gains additive API only; `librumble-bot` and `near` need no change until they align.
- rumble removes its own timers and ping counter when it aligns and keeps its 30 s promise and stage-naming messages.
- The bot keeps its address loop, DNS timeout, budget and reconnect policy; its budget documentation wording is
  corrected in its next WP (review m-8).
