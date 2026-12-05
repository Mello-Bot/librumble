# WP-L03 — librumble: connection timeouts and dead-connection detection

**Status:** Draft rev. 1, awaiting adversarial review. No owner decision is taken yet (§9); the answers are to be
recorded in ADR-0050 (number reserved, file not written until the owner has answered).
**Target repository:** `librumble` (base `1027aea`), crate `mumble-client`.
**Consumers that align afterwards:** `rumble` (base `e2c5779`) and `librumble-bot` (base `56d1992`), each in its own
work package and only when the owner says so (§7). `near` builds on `librumble-bot` and changes nothing.
**Compatibility bar:** every change is additive. `rumble` and `librumble-bot` compile and behave unchanged at their
current pins and after a pin move to this WP's last commit without any code change (§4, task T7).
**Origin:** the same rule is implemented twice: `rumble` STEP 9.2 (X3) and `librumble-bot` WP-B01 (ADR-0014 D23).
CLAUDE.md of both repositories: behaviour that both need belongs to the lowest common layer.

## Citation conventions

| Prefix | Revision |
| --- | --- |
| `librumble/…` | `1027aea`; `src/` = `crates/mumble-client/src/` |
| `bot/…` | `librumble-bot` `56d1992`; `src/` there = `crates/mumble-bot/src/` (written `bot/src/…`) |
| `rumble/…` | `e2c5779`; `net/` = `crates/rumble/src/net/` |
| `mumble@ca092bfa:…` | upstream `mumble-voip/mumble` at `ca092bfa4b4cdeab9100f88ad6e7e5c86e9c6750` (blobless clone, read with `git show`) |

---

## 1. Goal, scope and non-goals

### Goal

One implementation, in `mumble-client`, of the three time rules a Mumble client needs, with the official client's
defaults:

| Id | Rule | Upstream default |
| --- | --- | --- |
| L03-1 | **Dead-connection detection:** a TCP `Ping` every interval; at a tick that finds `max_in_flight_pings` keep-alive pings unanswered since the last received `Ping`, the connection is dead; any received `Ping` resets the count; 0 disables the check | 5 s, 4 |
| L03-2 | **Handshake bound:** the Mumble handshake (from `Version`/`Authenticate` to `ServerSync`) ends after `ping_interval × (max_in_flight_pings + 1)` | 25 s |
| L03-3 | **Connect timeout:** TCP connect plus TLS handshake, per resolved address | 30 s |

### In scope

| Id | Change | Kind |
| --- | --- | --- |
| L03-1a | `ping::Liveness` (pure state machine of the rule, no clock) and `ping::Tick`; `ping::MAX_IN_FLIGHT_PINGS` | additive |
| L03-1b | `ping::KeepAlive`: `Liveness` plus a `tokio::time::Interval` (first tick one interval after creation, missed ticks delayed, not burst); cancel-safe `tick()` | additive |
| L03-2 | `connect::Timeouts` (with `handshake_bound()`), `connect::CONNECT_TIMEOUT`, `connect::ConnectError`, `connect::ConnectStage`; `Connection::establish` = `from_stream_with_options` under the handshake bound | additive |
| L03-3 | `connect::connect_address` (one address: TCP + `TCP_NODELAY` + TLS under one timeout, with a hook when the TCP connect completes) and `connect::connect_host` (resolve, then the addresses in order), both behind the `rustls` feature | additive |
| L03-4 | Documentation: the module docs that say "the caller owns every timeout" (`src/handshake.rs:8-10`, `src/connection.rs:341-345, 449-452`, `src/ping.rs:1-8`), README, `porting/WP-L03.md` | docs |

### Non-goals

- **No reconnect policy and no connection budget in librumble.** Retrying, backoff, reject handling and Murmur's
  autoban budget stay in the bot layer (`bot/src/budget.rs`, `bot/src/backoff.rs`, ADR-0014 D6/D25) and in the
  application. librumble never opens a connection on its own; `connect_host` opens at most one per resolved address,
  in one call, and says so (§3.5).
- **No change to `Connection::next_event`**, `Event`, `HandshakeError`, `from_stream*` or any other existing
  signature or behaviour. `next_event` stays exactly as cancel-safe as it is, because nothing is added to it.
- **No timer inside `Connection`.** The connection still spawns nothing and runs no clock; liveness lives in a
  separate value the caller polls in its own `select!` (§3.3).
- No UDP liveness or UDP/tunnel switching rule (rumble's `UdpPolicy` and the bot's `voice/udp.rs` differ on purpose
  and are out of scope); no ping timestamp scheme (both consumers keep their own counters); no `Ping` statistics.
- No application wording (rumble's chat-log texts stay in rumble).
- No new crate. Two features of the existing `tokio` dependency are enabled (D-2).
- No change of rumble's TLS client-certificate module (an optional cleanup is noted in §7.1).

---

## 2. Evidence

### 2.1 The official client (`mumble@ca092bfa`)

- Defaults: `iPingIntervalMsec = 5000`, `iConnectionTimeoutDurationMsec = 30000`, `iMaxInFlightTCPPings = 4`; "0 or a
  negative number" disables the ping check (`src/mumble/Settings.h:486, 492, 499-509`).
- **Connect timer.** Started when the socket enters `ConnectingState`, i.e. after DNS resolution
  (`src/mumble/ServerHandler.cpp:794-802`); stopped in `serverConnectionConnected`, the slot of
  `QSslSocket::encrypted` (`:480, 815-821`). It therefore covers **TCP connect plus TLS handshake, per address**. DNS
  has no timer (`:425-439`).
- **Next address.** When the timer fires (`SocketTimeoutError`, `:785-791`) or the connection is refused, the next
  resolved address is tried (`:762-773`, `exit(-2)` → loop at `:509-555`); any other error ends the attempt.
- **Ping ticker.** Created right after `connectToHost` (`:495-502`), so it ticks during TCP, TLS and the Mumble
  handshake. `sendPingInternal` does nothing until TLS is up (`:619-626`); at each tick it disconnects with "Server is
  not responding to TCP pings" if `iInFlightTCPPings >= iMaxInFlightTCPPings` (`:628-631`), otherwise sends a TCP ping
  and increments the count (`:673`). Any received `Ping` resets the count (`:699`); TLS completion resets it too
  (`:819`).
- **Server side.** Murmur ignores a `Ping` from a connection that has not authenticated
  (`src/murmur/Messages.cpp:49-51` `MSG_SETUP_NO_UNIDLE`, used by `msgPing` at `:2151-2154`). During the handshake no
  ping is answered, so the official client gives up on a stalled handshake 20-25 s after TLS (four unanswered pings,
  then the fifth tick). Newer servers also drop a connection that has not authenticated within their own
  `handshakeTimeout` (`src/murmur/Server.cpp:1534-1544, 1912-1923`).

### 2.2 librumble today

- No timeout anywhere: "no internal timeout … wrap `perform_handshake` in `tokio::time::timeout(...)` at the call
  site" (`src/handshake.rs:8-10`); "`Connection` doesn't run its own timer" (`src/connection.rs:449-452`); "this crate
  deliberately never calls `TcpStream::connect` itself" (`src/connection.rs:341-345`).
- `ping` holds only building blocks: `PING_INTERVAL` (5 s), `PingStats`, `build_ping_message`, `send_ping`
  (`src/ping.rs`).
- `tokio` is a dependency with the `io-util` feature only (`crates/mumble-client/Cargo.toml:12`); dev-dependencies
  add `rt`, `macros`, `net`, `time` (`:23`).
- `Event` and `HandshakeError` are exhaustive public enums (`src/connection.rs:92-101`, `src/handshake.rs:208-214`),
  and the bot matches both exhaustively (`bot/src/connect.rs:403-412, 422-434`): a new variant in either would break
  the bot (§4).

### 2.3 librumble-bot (WP-B01, ADR-0014 D23)

- `Timeouts { connect: 30 s per resolved address (TCP + TLS), ping_interval: 5 s, max_in_flight_pings: 4 (0 disables),
  shutdown_drain: 2 s }` (`bot/src/config.rs:222-247`), public, `#[non_exhaustive]`, validated (zero `connect` or
  `ping_interval` refused, `:497-507`).
- Connect: DNS under `timeouts.connect` (`bot/src/connect.rs:208-220`); then, per address in resolver order, a slot of
  the connection budget is reserved, and `dial` (TCP connect, `mark.connected()`, `set_nodelay`, TLS) runs under one
  `timeout(per_address, …)`; the next address is tried after any error (`:243-296`). The budget slot is dated when the
  TCP connect completes, and at its end otherwise (`bot/src/budget.rs:8-13`); the attempt timeout does not include the
  wait for the budget (test `the_attempt_timeout_does_not_include_the_wait_for_the_budget`, `connect.rs:642`).
- Handshake: `handshake_bound = ping_interval × (max_in_flight_pings + 1)`, with 4 used when the check is disabled
  (`:360-370`); one deadline covers `from_stream_with_options` **and** the bot's own wait for the first `ServerConfig`
  (`:387-450`).
- Liveness: a `tokio::time::Interval` created with `interval_at(now + period, period)` and
  `MissedTickBehavior::Delay` (`bot/src/actor/live.rs:122-124`). At each tick: if `limit > 0 && unanswered >= limit`,
  teardown with `DisconnectReason::LivenessTimeout`; else `unanswered += 1` **before** the ping is queued ("a ping the
  full lane cannot take still counts") (`:338-355`). Any pong resets the count (`:440-443`). Barrier pings (command
  correlation) share the timestamp counter but are not counted (WP-B01 §3.3).
- Reconnect policy (backoff 1-60 s, equal jitter, reject policy) and the budget (8 attempts per 130 s per IP address)
  are bot-level decisions (ADR-0014 D6, D25).

### 2.4 rumble (STEP 9.2, X3)

- `CONNECT_TIMEOUT = 30 s`: **one** deadline over `TcpStream::connect((host, port))` (DNS and all addresses
  included), TLS and `Connection::from_stream` (`rumble/net/bridge.rs:583-588, 616-760`); the disconnect reason names
  the stage that hung (`:597-600`).
- `MAX_IN_FLIGHT_TCP_PINGS = 4`: `tokio::time::interval(PING_INTERVAL)` with the immediate first tick consumed
  (`:877-881`) and the default `MissedTickBehavior::Burst`; at a tick with 4 in flight, disconnect with "Server is not
  responding to TCP pings."; else send, then `+= 1` (`:899-909`); any received `Ping` resets (`:1158`).
- Tests: `run_connection_times_out_when_the_server_never_answers_the_tls_handshake`,
  `drive_connection_disconnects_when_tcp_pings_go_unanswered` (paused clock, exactly 4 pings) (`:1536-1604`).
- rumble has no automatic reconnect.
- **Correction to STEP 9.2 §3.** Its "Deviation from the original" says upstream's 30 s timer covers the TCP connect
  only. The timer is stopped on `encrypted` (§2.1), so it covers TCP **and** TLS. The bot's D23 wording is the correct
  one. rumble's planning log should be corrected when rumble aligns (§7.1).

### 2.5 Same rule, small differences

| Aspect | Upstream | bot | rumble | This WP |
| --- | --- | --- | --- | --- |
| Connect window | per address, TCP + TLS, 30 s | same | one 30 s deadline over DNS + all addresses + TLS + handshake | per address, TCP + TLS (D-7) |
| DNS | no timer | bounded by `connect` | inside the one deadline | bounded by `connect` in `connect_host` |
| Next address | on refused or timeout | on any error | tokio's resolver loop, any TCP error | TCP error or timeout; not after a TLS error (D-8) |
| Handshake | ping rule, 20-25 s after TLS | 25 s, plus the `ServerConfig` wait | inside the one deadline | 25 s (D-5) |
| Liveness count | at tick, before/after send | at tick, before queueing | after a successful send | at tick (`Tick::Ping` counts) |
| Missed ticks | `QTimer` (no catch-up burst) | `Delay` | `Burst` | `Delay` (D-4) |
| Disabled check | `0` → no ping check, no handshake bound | `0` → no ping check, handshake bound uses 4 | not configurable | as the bot (D-5) |

---

## 3. Design

### 3.1 Files touched

```
crates/mumble-client/Cargo.toml       tokio + "time"; "rustls" feature also enables "tokio/net"; dev tokio + "test-util" (D-2)
crates/mumble-client/src/lib.rs       + pub mod connect
crates/mumble-client/src/connect.rs   new: Timeouts, CONNECT_TIMEOUT, ConnectStage, ConnectError;
                                      #[cfg(feature = "rustls")] connect_address, connect_host
crates/mumble-client/src/ping.rs      + MAX_IN_FLIGHT_PINGS, Liveness, Tick, KeepAlive; module docs
crates/mumble-client/src/connection.rs + Connection::establish; doc fixes (send_ping, type docs)
crates/mumble-client/src/handshake.rs  module doc fix only
crates/mumble-client/examples/l03_check.rs  manual real-Murmur check (T8)
README.md, porting/WP-L03.md
```

### 3.2 `connect::Timeouts` and constants (L03-2, pure)

```rust
/// `iConnectionTimeoutDurationMsec`'s default: TCP connect plus TLS handshake, per resolved address.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// The time rules of a connection, with the official client's defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Timeouts {
    /// TCP connect plus TLS handshake, per resolved address; also bounds the host name resolution of
    /// `connect_host` (default [`CONNECT_TIMEOUT`]).
    pub connect: Duration,
    /// Interval of keep-alive pings (default [`ping::PING_INTERVAL`]).
    pub ping_interval: Duration,
    /// Keep-alive pings that may be unanswered; a tick that finds this many ends the connection
    /// (default [`ping::MAX_IN_FLIGHT_PINGS`]); 0 disables the check.
    pub max_in_flight_pings: u32,
}

impl Default for Timeouts { /* 30 s, 5 s, 4 */ }

impl Timeouts {
    pub fn with_connect(self, d: Duration) -> Self;
    pub fn with_ping_interval(self, d: Duration) -> Self;
    pub fn with_max_in_flight_pings(self, n: u32) -> Self;
    /// The bound of the Mumble handshake: `ping_interval × (max_in_flight_pings + 1)`, the time in which the
    /// official client gives up on a server that does not complete the handshake (it answers no ping before
    /// authentication). With the check disabled, [`ping::MAX_IN_FLIGHT_PINGS`] is used, so the handshake stays
    /// bounded. Saturating.
    pub fn handshake_bound(&self) -> Duration;
}
```

- Public fields plus `#[non_exhaustive]` and `with_*`, as `ConnectionOptions` (`src/connection.rs:118-143`).
- Zero durations are not refused: `connect` of zero fails every attempt at once with `TimedOut`; a zero
  `ping_interval` is raised to 1 ms by `KeepAlive` (a zero period panics in `tokio::time::interval_at`). Validation of
  user input stays with the application (the bot already refuses zeros, `bot/src/config.rs:497-507`).
- `Copy`, no secret: derived `Debug` is fine.

### 3.3 Liveness (L03-1)

```rust
// ping.rs
/// `iMaxInFlightTCPPings`'s default.
pub const MAX_IN_FLIGHT_PINGS: u32 = 4;

/// What a keep-alive tick asks of the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Tick {
    /// Send one TCP `Ping` now. It already counts as unanswered, whether or not the send succeeds.
    Ping,
    /// The server has not answered `unanswered` keep-alive pings: the connection is dead. Repeats on every further
    /// tick until a `Ping` arrives.
    Dead { unanswered: u32 },
}

/// The dead-connection rule of the official client, without a clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Liveness { max_in_flight: u32, in_flight: u32 }

impl Liveness {
    pub fn new(max_in_flight_pings: u32) -> Self;        // 0 disables the check
    pub fn on_tick(&mut self) -> Tick;                     // Dead if max > 0 && in_flight >= max, else +1 (saturating), Ping
    pub fn on_pong(&mut self);                             // any received TCP Ping resets
    pub fn observe(&mut self, message: &Message);          // on_pong for Message::Ping, nothing else
    pub fn in_flight(&self) -> u32;
}

/// [`Liveness`] driven by its own interval.
#[derive(Debug)]
pub struct KeepAlive { liveness: Liveness, interval: tokio::time::Interval }

impl KeepAlive {
    /// First tick one `ping_interval` from now (a fresh connection needs no ping at once), then every
    /// `ping_interval`; a late tick is delayed, never caught up in a burst.
    pub fn new(timeouts: &Timeouts) -> Self;
    /// Waits for the next tick and applies the rule. Cancel-safe: dropping the future before it completes changes
    /// nothing (the state is updated after the only `.await`, which is `Interval::tick`, itself cancel-safe).
    pub async fn tick(&mut self) -> Tick;
    pub fn on_pong(&mut self);
    pub fn observe(&mut self, message: &Message);
    pub fn in_flight(&self) -> u32;
}
```

Rules and reasons:
- **Only ticks count.** Pings the caller sends for other purposes (the bot's correlation barriers) are not counted, and
  their pongs reset the count like any other, as upstream and the bot do (§2.3).
- **The ping counts at the tick**, before the caller sends it: a writer that cannot take the ping is as dead as a
  server that does not answer (bot rule; upstream counts right after queuing, which is the same in effect). rumble
  counts after a successful send, but a failed send ends its connection anyway, so the outcome is the same.
- **Timestamps are the caller's.** The rule never looks at the timestamp of a pong (upstream resets on any `Ping`).
- **Only TCP `Ping`s.** UDP pongs and tunnelled pings do not reset the count (upstream).
- **Split connections.** `KeepAlive` is owned by the task with the `select!` loop. In the bot, the reader task forwards
  `Ping` messages to the actor, which owns the `KeepAlive` and tells its writer to ping: no sharing, no lock.
- **Why not inside `Connection`.** A timer in `next_event` would need the reader to write (impossible on a
  `ConnectionReader`), would need a new `Event` variant (breaking), and would make the cancel-safety argument of
  `next_event` depend on a timer (D-3 C).
- **Delay, not Burst** (D-4). After the process was suspended, `Burst` fires every missed tick at once, counting up to
  four unanswered pings within microseconds and declaring a healthy connection dead before a pong could arrive.
  `Delay` keeps one interval between ticks, like the bot and like a `QTimer`.
- **Disabled check.** `Liveness::new(0)` never returns `Dead`; ticks still return `Ping` (upstream still pings).

### 3.4 Bounded handshake (L03-2)

```rust
impl<S: AsyncRead + AsyncWrite + Unpin> Connection<S> {
    /// Like [`Connection::from_stream_with_options`], bounded by [`Timeouts::handshake_bound`] from the call on.
    /// Needs a Tokio runtime with the time driver enabled.
    ///
    /// # Errors
    /// [`ConnectError::TimedOut`] with [`ConnectStage::MumbleHandshake`], or [`ConnectError::Handshake`] with the
    /// [`HandshakeError`] of the handshake (a `Reject`, a framing or decode error, the stream ending).
    pub async fn establish(stream: S, client_info: &ClientInfo, credentials: &Credentials,
        options: ConnectionOptions, timeouts: &Timeouts) -> Result<(Self, HandshakeOutcome), ConnectError>;
}
```

- Implementation: `tokio::time::timeout(timeouts.handshake_bound(), Self::from_stream_with_options(...))`. Dropping
  the handshake on timeout drops the stream, which is the disconnect; the credentials stay the caller's (the bot's
  `CredentialsGuard` keeps wiping them, `bot/src/connect.rs:299-345`).
- `from_stream` and `from_stream_with_options` keep their behaviour: unbounded, no time driver needed.
- **The bound is a plain deadline, not pings during the handshake.** Murmur answers no ping before authentication
  (§2.1), so pings sent during the handshake can only run out; a deadline of the same length gives the same result
  without writing during the handshake. The only difference: after authentication, a server whose connect burst
  takes longer than the bound to arrive. Upstream would see the pong only behind that burst as well (the server
  queues the burst before it reads the ping), so the outcome is the same within one ping interval.
- The bot's extra wait for the first `ServerConfig` stays in the bot; it computes the same deadline from
  `handshake_bound()` (§7.2).

### 3.5 TCP and TLS under the connect timeout (L03-3, feature `rustls`)

```rust
/// Which step of establishing a connection a timeout or an error belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectStage { Resolve, TcpConnect, TlsHandshake, MumbleHandshake }

/// Why a connection could not be established. Never contains credentials.
#[derive(Debug)]
#[non_exhaustive]
pub enum ConnectError {
    /// Nothing answered within the timeout of `stage` (`after` is that timeout).
    TimedOut { stage: ConnectStage, after: Duration },
    /// The host name did not resolve.
    Resolve(io::Error),
    /// The host name resolved to no address.
    NoAddress,
    /// The host is not a valid TLS server name.
    InvalidServerName(String),
    /// The TCP connect failed (or `TCP_NODELAY` could not be set).
    Tcp(io::Error),
    /// The TLS handshake failed.
    Tls(io::Error),
    /// The Mumble handshake failed; `HandshakeError::Rejected` carries the server's `Reject`.
    Handshake(HandshakeError),
}
impl ConnectError { pub fn stage(&self) -> Option<ConnectStage>; }   // Display, Error::source

/// One address: TCP connect, `TCP_NODELAY`, TLS handshake, under one `timeouts.connect`. `on_tcp_connected` runs
/// once when the TCP connect completes, whether it succeeded or failed, and not at all when the timeout fires
/// first. The returned future is `Send`.
pub async fn connect_address<F: FnOnce() + Send>(address: SocketAddr, server_name: ServerName<'static>,
    config: Arc<rustls::ClientConfig>, timeouts: &Timeouts, on_tcp_connected: F)
    -> Result<TlsStream<TcpStream>, ConnectError>;

/// Resolves `host` (bounded by `timeouts.connect`) and calls [`connect_address`] for each address in the
/// resolver's order until one succeeds. Moves to the next address after a TCP error or a timeout, not after a TLS
/// error. Returns the stream and the address it reached (the address voice over UDP goes to).
///
/// Every attempt is a TCP connection the server counts: Murmur bans an address that opens more than 10 connections
/// within 120 s (its defaults). This function opens up to one connection per resolved address and never retries;
/// a caller that reconnects, or runs many clients against one server, budgets its attempts itself and uses
/// [`connect_address`] for each one.
pub async fn connect_host(host: &str, port: u16, config: Arc<rustls::ClientConfig>, timeouts: &Timeouts)
    -> Result<(TlsStream<TcpStream>, SocketAddr), ConnectError>;
```

- **One window per address, two awaits on one deadline.** `deadline = now + timeouts.connect`;
  `timeout_at(deadline, TcpStream::connect(address))`, the hook, `set_nodelay`, then
  `timeout_at(deadline, tls::connect_with_config(...))`. The stage of a timeout is therefore exact, which rumble
  needs for its message.
- **Budget hook (D-9).** `on_tcp_connected` is the bot's `ConnectMark::connected` (`bot/src/budget.rs:215-225`):
  called at the same point `dial` calls it today (`bot/src/connect.rs:243-265`). The window starts inside
  `connect_address`, i.e. after the caller's budget reservation, which keeps
  `the_attempt_timeout_does_not_include_the_wait_for_the_budget` true.
- **The connection budget and the reconnect policy are not librumble's.** The library bounds one attempt; how many
  attempts, when, and against which budget is decided above it. With the bot's budget, the per-address timeout bounds
  how long a slot stays pending (30 s at most); a timed-out attempt is dated at its end, which is never earlier than
  Murmur's accept (budget module docs). The handshake bound and the liveness rule open no connection; a liveness
  teardown leads to a reconnect that the bot charges to the budget as today.
- **Address advance (D-8).** Advance after a TCP error (refused, unreachable, reset) or a timeout at either stage, as
  upstream advances on refused and timeout, and also after other TCP errors, so that a dual-stack host whose first
  address has no route still connects. A TLS error (the server answered TCP and the TLS handshake failed) is returned
  at once: another address of the same host will not fix a certificate or protocol problem, and every further attempt
  costs one of Murmur's ten. The last error is returned when every address fails; `NoAddress` for an empty
  resolution.
- **DNS.** `tokio::net::lookup_host` under `timeouts.connect` (the bot's rule). A resolution that times out keeps a
  blocking thread busy until the system resolver returns (Tokio runs `getaddrinfo` on its blocking pool); the call
  returns at the deadline regardless.
- **Testing seam.** Both functions are thin wrappers over crate-private generic cores (`dial_with(tcp_connect, tls)`
  and `try_addresses(addresses, attempt)`) so that a blackholed TCP connect, a TLS stall and the address loop are
  tested with futures that never complete, on Tokio's paused clock (§5).
- `server_name` of `connect_host` is `ServerName::try_from(host)` (an IP literal becomes `ServerName::IpAddress`),
  as both consumers do today; an invalid one is `InvalidServerName` before any connection.

### 3.6 Cancel-safety, concurrency, runtime

- `next_event` is not touched. `KeepAlive::tick` is cancel-safe (§3.3). `establish`, `connect_address` and
  `connect_host` are **not resumable**: dropping them drops the half-built connection, which is the intended effect of
  a caller-side cancellation (documented on each).
- Nothing is spawned, no lock is added, no state is shared between tasks.
- The new timed items need a Tokio runtime with the time driver (and, for `connect_*`, the I/O driver); both
  consumers run one. The existing API needs neither, as before.

---

## 4. Public API changes (all additive)

| Item | After |
| --- | --- |
| `mumble_client::connect` | new module: `Timeouts`, `CONNECT_TIMEOUT`, `ConnectStage`, `ConnectError`; with `rustls`: `connect_address`, `connect_host` |
| `ping` | `+ MAX_IN_FLIGHT_PINGS`, `+ Liveness`, `+ Tick`, `+ KeepAlive` |
| `Connection` | `+ establish` |
| Cargo features | `tokio` gains `time`; the `rustls` feature also enables `tokio/net`; dev-dependency `tokio` gains `test-util` |
| Behaviour | none for existing items |

Breaking-change check:
- No variant is added to `Event` or `HandshakeError`, which the bot matches exhaustively (§2.2). Every new enum is
  `#[non_exhaustive]`.
- No signature changes. `from_stream*` are unchanged and stay unbounded.
- Feature unification: both consumers already enable `tokio` `time` and `net` (`rumble/Cargo.toml:40`; the bot uses
  `tokio::time` and `tokio::net` in `bot/src/connect.rs:21-22`), so neither consumer's dependency graph changes.
- `ConnectError` and `connect::Timeouts` share their names with `mumble_bot::connect::ConnectError` and
  `mumble_bot::config::Timeouts`. The bot's types stay its public API and convert from the library's (§7.2); the bot
  imports the library's under aliases.

---

## 5. Tests

### 5.1 Unit and module tests

All timed tests run on Tokio's paused clock (`#[tokio::test(start_paused = true)]`, needs `test-util`), except the
two real-socket tests, which use a short real timeout like rumble's (300 ms).

| Test | Module | Proves |
| --- | --- | --- |
| `defaults_match_the_official_client` | `connect` | 30 s, 5 s, 4; `Timeouts::default().ping_interval == PING_INTERVAL` |
| `handshake_bound_is_interval_times_in_flight_plus_one` | `connect` | 25 s by default; 2 s × (1 + 1); 0 pings → 4 used; `u32::MAX` and a huge interval saturate, no panic |
| `four_unanswered_pings_are_dead_at_the_fifth_tick` | `ping` | `Ping` ×4, then `Dead { unanswered: 4 }`, repeated until a pong |
| `any_pong_resets_the_count` | `ping` | `on_pong` after 3 ticks → 4 more `Ping` before `Dead` |
| `observe_resets_only_on_ping` | `ping` | `Message::Ping` resets; `TextMessage`, `UserState` do not |
| `zero_disables_the_check` | `ping` | 1 000 ticks of `Ping`, never `Dead`, count saturates |
| `keepalive_first_tick_after_one_interval` | `ping` (paused) | no tick at 0 or 4.999 s; one at 5 s; then every 5 s |
| `keepalive_delays_missed_ticks` | `ping` (paused) | after advancing 60 s without polling, one tick, then the next 5 s later (not four at once); no spurious `Dead` |
| `keepalive_tick_is_cancel_safe` | `ping` (paused) | a `tick()` future dropped before its deadline leaves `in_flight` unchanged; the next `tick()` fires at the original deadline |
| `keepalive_zero_interval_does_not_panic` | `ping` (paused) | raised to 1 ms |
| `establish_times_out_on_a_silent_server` | `connection` (paused, duplex) | `TimedOut { stage: MumbleHandshake, after: 25 s }`, elapsed exactly 25 s |
| `establish_reports_a_reject` | `connection` (duplex) | `Handshake(HandshakeError::Rejected(_))` |
| `establish_equals_from_stream_with_options` | `connection` (duplex) | same outcome, frame limit and client type applied, bytes after `ServerSync` kept (as `from_stream_with_options`'s existing tests) |
| `dial_times_out_in_tcp_connect` | `connect` (paused, seam) | a TCP future that never completes → `TimedOut { TcpConnect, 30 s }`, hook not called |
| `dial_times_out_in_tls_with_one_window` | `connect` (paused, seam) | TCP completes at 20 s, TLS never → `TimedOut { TlsHandshake }` at 30 s from the start (one window, not two), hook called once |
| `dial_calls_the_hook_on_tcp_failure` | `connect` (seam) | refused → `Tcp`, hook called once |
| `addresses_advance_after_tcp_error_and_timeout` | `connect` (paused, seam) | refused, blackholed, then good → success on the third, the blackholed one took 30 s |
| `addresses_stop_after_a_tls_error` | `connect` (seam) | second address never tried |
| `no_address_and_resolve_timeout` | `connect` (paused, seam) | empty → `NoAddress`; stalled resolve → `TimedOut { Resolve }` |
| `connect_address_against_a_silent_tls_peer` | `connect` (real loopback) | listener accepts and says nothing → `TimedOut { TlsHandshake }` within the 300 ms window (+ margin), `TCP_NODELAY` set on the reached socket |
| `connect_host_reaches_a_tls_server` | `connect` (real loopback, existing self-signed test server of `tls.rs`) | stream and `127.0.0.1:port` returned; then `Connection::establish` completes against the duplex-style test server over TLS |
| `connect_futures_are_send` | `connect` | compile-time assertion for both functions' futures |
| `connect_error_display_has_no_secret` | `connect` | a `Handshake` error built from a `Reject` and from a decode error prints no credential of the handshake that produced it |

None of these can fail on the base commit: everything tested is new API. The fail-before evidence of this WP is the
consumers' existing tests (rumble's two X3 tests, the bot's `four_unanswered_keepalives_disconnect_at_fifth_tick`,
`a_silent_server_hits_the_handshake_bound`, `blackholed_first_address_falls_back_to_next_after_connect_timeout`,
`the_attempt_timeout_does_not_include_the_wait_for_the_budget`), which must pass unchanged after each consumer
aligns (§7).

### 5.2 Gate (every task)

`cargo fmt --check`; `cargo clippy -p mumble-client --all-targets -- -D warnings`; the whole `mumble-client` suite
with default features, `--no-default-features --features legacy-udp` and `--no-default-features` (the `connect_*`
functions and their tests are absent without `rustls`, the rest compiles); `CARGO_BUILD_JOBS=2`. MSRV 1.85: no API
newer than that (e.g. no `Duration::from_mins`).

---

## 6. Tasks

One compile slot; tasks run in order in one worktree. Conventional Commits, staging by explicit path.

| # | Task | Files | Tests | Depends |
| --- | --- | --- | --- | --- |
| T0 | Owner decisions (§9) recorded in ADR-0050; this plan revised | `porting/decisions/ADR-0050-*.md`, this plan | — | review, owner |
| T1 | `connect` module: `Timeouts`, `CONNECT_TIMEOUT`, `ConnectStage`, `ConnectError` (pure) | `src/connect.rs`, `src/lib.rs` | first two rows of §5.1, `connect_error_display_has_no_secret` | T0 |
| T2 | `ping::Liveness`, `Tick`, `MAX_IN_FLIGHT_PINGS` | `src/ping.rs` | `ping` pure rows | T1 |
| T3 | `ping::KeepAlive`; tokio `time`, dev `test-util` | `Cargo.toml`, `src/ping.rs` | `keepalive_*` rows | T2 |
| T4 | `Connection::establish` | `src/connection.rs` | `establish_*` rows | T1 |
| T5 | `connect_address`, `connect_host` (`rustls` → `tokio/net`) | `Cargo.toml`, `src/connect.rs` | `dial_*`, `addresses_*`, `no_address_*`, real-loopback rows, `connect_futures_are_send` | T1, T4 |
| T6 | Docs: module docs of `ping`, `handshake`, `connection` (timeless; they describe what the crate offers, not what it used to lack), README "Status" bullet, rustdoc examples of a `select!` loop with `KeepAlive` (`no_run`) | listed files | `cargo doc` with `-D warnings` | T5 |
| T7 | Consumer compile check, no consumer change: scratch copies of bot `56d1992` and rumble `e2c5779` with an uncommitted `[patch]` to the local crates; `cargo check --all-targets` for both, and `cargo test` of the bot. rumble only if `df -h` shows ≥ 15 GB free (rumble CLAUDE.md), with `CARGO_BUILD_JOBS=2`, and its `target/` removed afterwards | `porting/WP-L03.md` | — | T6 |
| T8 | Manual real-Murmur check with `examples/l03_check.rs` against the image of WP-L02 T6 (`mumblevoip/mumble-server:v1.5.939-0` by digest, bound to `127.0.0.1`, `MUMBLE_CONFIG_AUTOBAN_ATTEMPTS=0`): (1) `connect_host` + `establish` + `KeepAlive` for 30 s: only `Tick::Ping`, `in_flight` back to 0 after each pong; (2) `docker pause`: `Tick::Dead { unanswered: 4 }` 20-25 s after the last pong; (3) raw TLS stream, `Version` and a `Ping` without `Authenticate`: no `Ping` comes back within 10 s (the premise of L03-2 on the pinned image); container and image removed afterwards | `examples/l03_check.rs`, `porting/WP-L03.md` | §T8 steps | T6, Docker |
| T9 | Work log `porting/WP-L03.md` (what changed, verification table, consumer steps of §7) | `porting/WP-L03.md` | — | T7, T8 |

Commit types: T1-T5 `feat(...)`, T3/T5 manifest changes in the same commit as the code that needs them, T6 `docs`,
T8 `feat(examples)`, T9 `docs(porting)`.

---

## 7. Alignment of the consumers (after this WP, only when the owner says so)

Both alignments are optional in the sense that nothing in this WP forces them: the existing API stays. Each is its
own work package in the consumer's repository, after its pin moves to this WP's last commit.

### 7.1 rumble (a rumble WP; behaviour changes listed for the owner)

Removes:
- `CONNECT_TIMEOUT`, `MAX_IN_FLIGHT_TCP_PINGS` (`net/bridge.rs:583-595`) and the three `tokio::time::timeout_at`
  wrappers with the shared deadline (`:624-760`);
- the `ping_timer` interval and the `in_flight_tcp_pings` counter (`:877-881, 899-909, 1158`);
- `TcpStream::connect`, `set_nodelay` and `peer_addr` (`:642-668`), replaced by `connect::connect_host`, which
  returns the stream and the reached address (`VoiceSetup { peer }`).

Changes:
- TLS config: `connect_host` takes an `Arc<rustls::ClientConfig>`. The anonymous path uses
  `tls::client_config()`; the identity path needs a config instead of `client_cert_tls::connect`: either expose the
  config `client_cert_tls` already builds, or replace the module by `tls::client_config_with_client_auth`
  (its module doc's premise "librumble can't be modified" no longer holds). The certificate trust check stays between
  `connect_host` and `establish`.
- `Connection::from_stream` → `Connection::establish(…, ConnectionOptions::default(), &Timeouts::default())`;
  `ConnectError::Handshake(e)` keeps going through `describe_handshake_error`; `TimedOut { stage, after }` maps to the
  existing "Connection to host:port timed out (<stage>, no answer within <after> s)." text (stage names "resolving the
  host", "TCP connect", "TLS handshake", "Mumble handshake").
- `drive_connection`: a `KeepAlive::new(&Timeouts::default())`; the `select!` arm becomes
  `tick = keepalive.tick() => match tick { Tick::Ping => send_ping, Tick::Dead { .. } => break "Server is not
  responding to TCP pings." }`; the `Message::Ping(_)` arm calls `keepalive.on_pong()`.
- `run_connection_with_timeout(…, timeout)` takes a `Timeouts` instead; its test passes `connect` = 300 ms and keeps
  asserting "TLS handshake".
- `planning/STEP_9.2_upstream_fix_port.md` §3: correct "covers the TCP connect only" (§2.4).

Behaviour changes for rumble users (D-7, D-4):
- The 30 s promise becomes upstream's: resolve ≤ 30 s, then per address TCP + TLS ≤ 30 s, then the handshake ≤ 25 s.
  One address that blackholes the SYN still fails after 30 s; a host with two dead addresses takes up to 60 s; a
  server that completes TLS and stalls the handshake fails after 25 s instead of the rest of 30 s.
- Missed keep-alive ticks are delayed instead of burst: after a suspend, the connection is no longer declared dead by
  a burst of ticks (it is still dropped if the server has dropped it).
- The next address is tried after a timeout too (tokio's `connect((host, port))` gave up on the shared deadline).

Unchanged: the "Server is not responding to TCP pings." text, 4 pings, 5 s, the two X3 tests' assertions.

### 7.2 librumble-bot (a bot WP; only when the owner says so)

Public API of `mumble-bot`: **unchanged.** `config::Timeouts` (with `shutdown_drain`), `connect::{Connector,
Transport, TcpTlsConnector::new(identity, timeout), ConnectError, RejectKind}` and `DisconnectReason::LivenessTimeout`
keep their shape. `near` changes nothing.

Removes:
- `DEFAULT_MAX_IN_FLIGHT_PINGS` and `handshake_bound` (`bot/src/connect.rs:37-38, 360-370`): replaced by
  `connect::Timeouts::handshake_bound()` (same formula, same 0 → 4 rule);
- the outer `timeout(per_address, dial(...))` and the TCP/`set_nodelay`/TLS body of `dial` (`:243-296`): replaced by
  `connect::connect_address(address, name, tls, &timeouts, move || mark.connected())`;
- `unanswered` and the raw `keepalive: Interval` of `Live` (`bot/src/actor/live.rs:55-56, 122-124, 161-171`):
  replaced by a `ping::KeepAlive`.

Changes:
- A private `fn client_timeouts(&self) -> mumble_client::connect::Timeouts` on the bot's `Timeouts` (the
  library's struct is `#[non_exhaustive]`, so it is built with `default()` and `with_*`). `TcpTlsConnector` stores it
  (built from its `timeout` argument), so `TcpTlsConnector::new` keeps its signature.
- `try_addresses`, the DNS timeout, the budget reservation per address and the "next address after any error" rule
  **stay in the bot** (the bot does not use `connect_host`, which would bypass the budget). The window still starts
  after the reservation.
- `establish_with`: `deadline = Instant::now() + timeouts.handshake_bound()`, then `Connection::establish(…)`, then
  the `ServerConfig` wait under `deadline` as today. `ConnectError` (library) maps to the bot's: `TimedOut` →
  `Timeout`; `Tcp`/`Tls` → `Tcp`/`Tls` (`Arc`-wrapped); `InvalidServerName` → `Tls(InvalidInput)` as today;
  `Handshake(Rejected)` → `Rejected { kind, reason }`; `Handshake(Message)` and any future variant → `Handshake(text)`.
- `Actor::keepalive`: the `select!` arm yields the `Tick`; `Tick::Dead` → `Flow::Teardown(LivenessTimeout)` with the
  same `warn!`; `Tick::Ping` → queue the ping exactly as today (barrier timestamps unchanged). `on_pong` calls
  `keepalive.on_pong()`. Barrier pings stay uncounted.

Behaviour: none (same formula, `Delay`, same counting point). The tests named in §5.1 and
`keepalive_every_five_seconds`, `barrier_pings_do_not_count_towards_liveness` pass unchanged.

---

## 8. Risks

| Risk | Mitigation |
| --- | --- |
| A consumer calls a timed item outside a runtime with the time driver | Documented on each item; the existing API needs no driver; both consumers enable it |
| A consumer with a budget uses `connect_host` and bypasses it | Its rustdoc states the attempt count and points at `connect_address`; the bot's alignment says so explicitly (§7.2) |
| Deadline instead of handshake pings differs from upstream | Equivalent because Murmur answers no ping before authentication (§2.1, checked on the pinned image in T8 step 3) |
| `connect_host`'s address rule differs from upstream and from the bot (D-8) | Owner decision; the bot keeps its own loop, so only rumble's behaviour follows it |
| A `ConnectError` name clash confuses bot code | Aliased imports; the bot's own type stays its API |
| DNS timeout leaves a blocking resolver thread running | Same as the bot today; bounded by the system resolver's own timeout |
| rumble's users notice longer worst-case connect times | Listed in §7.1 for the owner (D-7); rumble may keep an outer cap of its own if the owner wants one |
| MSRV 1.85 | §5.2 |

---

## 9. Decisions for the owner

### D-1 — How much moves into librumble
- (A) **Recommended:** the three rules of §1 with timers: pure `Liveness`, `KeepAlive`, `Timeouts`,
  `Connection::establish`, `connect_address`, `connect_host`. Both consumers lose their copies of every rule (§7).
- (B) Pure pieces only (`Liveness`, `Timeouts`, `handshake_bound`), no timer and no TCP in librumble. Keeps the "the
  caller owns every timer" principle, but each consumer keeps its own deadlines and interval wiring, so the connect
  rule is still written twice.
- (C) (A) plus the address loop with an asynchronous budget hook, so the bot could drop `try_addresses`. More API
  for one consumer; the budget concept would leak into the library's signatures.

### D-2 — Tokio features
- (A) **Recommended:** `time` unconditional; `net` enabled by the existing `rustls` feature (the only place that
  opens a TCP connection); `test-util` for dev only. No new crate; neither consumer's graph changes.
- (B) A new cargo feature `connect` (default on) carrying `time`, `net` and the new items. The bot uses
  `default-features = false` and would have to enable it.

### D-3 — Liveness API
- (A) **Recommended:** pure `Liveness` plus `KeepAlive` (the interval with `Delay`), both public.
- (B) `Liveness` only; each consumer keeps its interval (and rumble its `Burst`).
- (C) Built into `Connection`/`next_event` with an `Event::Dead` (breaking for both consumers, impossible on a split
  reader, and it ties `next_event`'s cancel-safety to a timer).

### D-4 — Missed ticks
- (A) **Recommended:** `MissedTickBehavior::Delay` (bot today, no catch-up as a `QTimer`).
- (B) `Burst` (rumble today; spurious `Dead` after a suspend).

### D-5 — Handshake bound
- (A) **Recommended:** `ping_interval × (max_in_flight_pings + 1)`, with 4 when the check is disabled (the bot's
  rule; keeps a bound when pings are off).
- (B) Upstream literally: disabled check → no bound.
- (C) A separate `handshake` duration in `Timeouts` (default 25 s), decoupled from the ping settings.

### D-6 — How a handshake timeout is reported
- (A) **Recommended:** a new constructor `Connection::establish` returning the new `ConnectError`
  (`TimedOut { stage: MumbleHandshake, .. }`, `Handshake(HandshakeError)`); `from_stream*` unchanged.
- (B) `ConnectionOptions::with_handshake_timeout` on the existing constructors, the timeout reported as an
  `io::ErrorKind::TimedOut` inside `HandshakeError::Message`, plus `HandshakeError::is_timeout()`. Non-breaking but
  untyped.
- (C) A new `HandshakeError::TimedOut` variant: **breaking** for the bot (exhaustive match, `bot/src/connect.rs:403-412`).

### D-7 — Connect window
- (A) **Recommended:** upstream's: per address, TCP + TLS, 30 s; DNS bounded separately by the same duration; the
  handshake by D-5. rumble changes behaviour (§7.1).
- (B) rumble's: one overall deadline over everything, offered as an extra `Timeouts::overall: Option<Duration>`
  (default `None`), so rumble could keep its promise.

### D-8 — Address advance in `connect_host`
- (A) **Recommended:** after any TCP error or a timeout; not after a TLS error.
- (B) Upstream literally: after "refused" or a timeout only.
- (C) After any error (the bot's own loop, which it keeps either way).

### D-9 — Budget hook
- (A) **Recommended:** `connect_address` with an `on_tcp_connected` hook; budget, reservation and loop stay in the
  bot; `connect_host` is documented as unbudgeted.
- (B) No hook; the bot keeps its own `dial` and uses only `Liveness`/`KeepAlive`/`establish` (the connect rule stays
  duplicated in the bot).

### D-10 — Order and scope of alignment
- (A) **Recommended:** WP-L03 lands alone; rumble aligns in its next WP that moves the pin (§7.1); the bot aligns
  only when the owner says so (§7.2). No consumer is changed in this WP.
- (B) Land WP-L03 and both alignments together.
