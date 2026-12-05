# WP-L03 — librumble: connection timeouts and dead-connection detection

**Status:** Accepted rev. 2 (owner decisions 2026-12-05, all as recommended: ADR-0050). Rev. 2 answers the adversarial review
`WP-L03-connection-timeouts.review.md` (0 blockers, 2 majors, 8 minors, 3 nits; §10). The answers to §9 are to be
recorded in ADR-0050 (number reserved, file not written until the owner has answered).
**Target repository:** `librumble` (base `1027aea`), crate `mumble-client`.
**Consumers that align afterwards:** `rumble` (base `e2c5779`, pins librumble `188f1da`, same tree as `1027aea`) and
`librumble-bot` (base `56d1992`, pins `d0e8e59`, before DEP-01), each in its own work package and only when the owner
says so (§7). `near` builds on `librumble-bot` and changes nothing.
**Compatibility bar:** every change is additive. `rumble` and `librumble-bot` compile and behave unchanged after a pin
move to this WP's last commit without any code change, and a scratch prototype of the bot's alignment passes the bot's
test suite before the API is fixed (task T7).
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
| L03-3 | **Connect timeout:** TCP connect plus TLS handshake, per resolved address; optionally one overall deadline across all stages (D-7) | 30 s |

### In scope

| Id | Change | Kind |
| --- | --- | --- |
| L03-1a | `ping::Liveness` (pure state machine of the rule, no clock) and `ping::Tick` (exhaustive); `ping::MAX_IN_FLIGHT_PINGS` | additive |
| L03-1b | `ping::KeepAlive`: `Liveness` plus a `tokio::time::Interval` (first tick one interval after creation, missed ticks delayed, not burst); cancel-safe `tick()` | additive |
| L03-2 | `connect::Timeouts` (with `handshake_bound()` and an optional overall deadline), `connect::CONNECT_TIMEOUT`, `connect::ConnectStage`, `connect::ConnectError`, `connection::EstablishError`; `Connection::establish` = `from_stream_with_options` under the handshake bound | additive |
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
- No change of rumble's TLS client-certificate module in this WP (its alignment is in §7.1).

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
- **Why no pong can arrive before `ServerSync` (rev. 2, review m-1).** The client writes `Version` and `Authenticate`
  in the `encrypted` slot (`ServerHandler.cpp:809-865`), before its first ping can go out (`sendPingInternal`
  returns until TLS is up, `:624`), so every ping of a real client follows `Authenticate` in the TCP stream. Murmur
  handles a connection's messages in order: `msgAuthenticate` marks the user authenticated
  (`src/murmur/Messages.cpp:474`) and queues the connect burst, `ServerSync` (`:576-590`) and `ServerConfig`
  (`:625-631`) before it reads the next message. The pongs therefore come **behind** `ServerSync`, never before it.
  A client that has not received `ServerSync` within the ping window has received no pong either and gives up 20-25 s
  after TLS (four unanswered pings, then the fifth tick). (Murmur also ignores a `Ping` that arrives before
  `Authenticate` was processed, `Messages.cpp:49-51, 2151-2154`, but a real client sends none.) Newer servers also
  drop a connection that has not authenticated within their own `handshakeTimeout`
  (`src/murmur/Server.cpp:1534-1544, 1912-1923`; introduced after v1.5.939).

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
- The crate's error rule (`src/connection.rs:80-86`): an error type does not carry variants that cannot occur at the
  call site that returns it.

### 2.3 librumble-bot (WP-B01, ADR-0014 D23)

- `Timeouts { connect: 30 s per resolved address (TCP + TLS), ping_interval: 5 s, max_in_flight_pings: 4 (0 disables),
  shutdown_drain: 2 s }` (`bot/src/config.rs:222-247`), public, `#[non_exhaustive]`, validated (zero `connect` or
  `ping_interval` refused, `:497-507`).
- Connect: DNS under `timeouts.connect` (`bot/src/connect.rs:208-220`); then, per address in resolver order, a slot of
  the connection budget is reserved, and `dial` (TCP connect, `mark.connected()`, `set_nodelay`, TLS) runs under the
  outer `timeout(per_address, …)` of `try_addresses` (`:279`); the next address is tried after any error
  (`:243-296`). Six tests drive `try_addresses` with a fake dial closure and the `per_address` argument, among them
  `blackholed_first_address_falls_back_to_next_after_connect_timeout` (a `pending()` dial ended only by that outer
  timeout) and `the_attempt_timeout_does_not_include_the_wait_for_the_budget` (`:525-654`).
- Handshake: `handshake_bound = ping_interval × (max_in_flight_pings + 1)`, with 4 used when the check is disabled
  (`:360-370`, tested by `handshake_bound_is_ping_interval_times_in_flight_plus_one`, `:657-670`); one deadline covers
  `from_stream_with_options` **and** the bot's own wait for the first `ServerConfig` (`:387-450`).
- Liveness: a `tokio::time::Interval` created with `interval_at(now + period, period)` and
  `MissedTickBehavior::Delay` (`bot/src/actor/live.rs:122-124`). At each tick: if `limit > 0 && unanswered >= limit`,
  teardown with `DisconnectReason::LivenessTimeout`; else `unanswered += 1` **before** the ping is queued ("a ping the
  full lane cannot take still counts") (`:338-355`). Any pong resets the count (`:440-443`). Barrier pings (command
  correlation) share the timestamp counter but are not counted (WP-B01 §3.3).
- Reconnect policy (backoff 1-60 s, equal jitter, reject policy) and the budget (8 attempts per 130 s per IP address)
  are bot-level decisions (ADR-0014 D6, D25).

### 2.4 rumble (STEP 9.2, X3)

- `CONNECT_TIMEOUT = 30 s`: **one** deadline over `TcpStream::connect((host, port))` (DNS and all addresses
  included), TLS and `Connection::from_stream` (`rumble/net/bridge.rs:583-588, 616-760`); "the user-visible promise is
  'connected or failed within `timeout`'" (`:624-626`), and the disconnect reason names the stage that hung
  (`:597-600`). The user can also abort with Disconnect (`:525-527`).
- `MAX_IN_FLIGHT_TCP_PINGS = 4`: `tokio::time::interval(PING_INTERVAL)` with the immediate first tick consumed
  (`:877-881`) and the default `MissedTickBehavior::Burst`; at a tick with 4 in flight, disconnect with "Server is not
  responding to TCP pings."; else send, then `+= 1` (`:899-909`); any received `Ping` resets (`:1158`).
- Tests: `run_connection_times_out_when_the_server_never_answers_the_tls_handshake`,
  `drive_connection_disconnects_when_tcp_pings_go_unanswered` (paused clock, asserts the server saw
  `MAX_IN_FLIGHT_TCP_PINGS` pings) (`:1536-1604`).
- rumble has no automatic reconnect.
- **Correction to STEP 9.2 §3.** Its "Deviation from the original" says upstream's 30 s timer covers the TCP connect
  only. The timer is stopped on `encrypted` (§2.1), so it covers TCP **and** TLS. The bot's D23 wording is the correct
  one. rumble's planning log should be corrected when rumble aligns (§7.1).

### 2.5 Same rule, small differences

| Aspect | Upstream | bot | rumble | This WP |
| --- | --- | --- | --- | --- |
| Connect window | per address, TCP + TLS, 30 s | same | one 30 s deadline over DNS + all addresses + TLS + handshake | per address, TCP + TLS; optional overall deadline (D-7) |
| DNS | no timer | bounded by `connect` | inside the one deadline | bounded by `connect` in `connect_host` |
| Next address | on refused or timeout | on any error | tokio's resolver loop, any TCP error | TCP error or timeout; not after a TLS error (D-8) |
| Handshake | ping rule, 20-25 s after TLS | 25 s, plus the `ServerConfig` wait | inside the one deadline | 25 s (D-5) |
| Liveness count | at tick, right after queueing | at tick, before queueing | after a successful send | at tick (`Tick::Ping` counts) |
| Missed ticks | `QTimer` (no catch-up burst) | `Delay` | `Burst` | `Delay` (D-4) |
| Disabled check | `0` → no ping check, no handshake bound | `0` → no ping check, handshake bound uses 4 | not configurable | as the bot (D-5) |

---

## 3. Design

### 3.1 Files touched

```
crates/mumble-client/Cargo.toml       tokio + "time"; "rustls" feature also enables "tokio/net"; dev tokio + "test-util" (D-2)
crates/mumble-client/src/lib.rs       + pub mod connect; test_support gains the TLS test server (rustls only)
crates/mumble-client/src/connect.rs   new: Timeouts, CONNECT_TIMEOUT, ConnectStage, ConnectError;
                                      #[cfg(feature = "rustls")] connect_address, connect_host
crates/mumble-client/src/ping.rs      + MAX_IN_FLIGHT_PINGS, Liveness, Tick, KeepAlive; module docs
crates/mumble-client/src/connection.rs + Connection::establish, EstablishError; doc fixes (send_ping, type docs)
crates/mumble-client/src/handshake.rs  module doc fix only
crates/mumble-client/src/tls.rs       test fixture (self-signed server config) moved to test_support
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
    /// An overall deadline for every stage of establishing a connection (default `None`); see D-7 (B).
    pub deadline: Option<tokio::time::Instant>,
}

impl Default for Timeouts { /* 30 s, 5 s, 4, None */ }

impl Timeouts {
    pub fn with_connect(self, d: Duration) -> Self;
    pub fn with_ping_interval(self, d: Duration) -> Self;
    pub fn with_max_in_flight_pings(self, n: u32) -> Self;
    /// Every stage ends at `deadline` at the latest, in addition to its own timeout (D-7 B).
    pub fn with_deadline(self, deadline: tokio::time::Instant) -> Self;
    /// The bound of the Mumble handshake: `ping_interval × (max_in_flight_pings + 1)`, the time in which the
    /// official client gives up on a server that does not complete the handshake. With the check disabled,
    /// [`ping::MAX_IN_FLIGHT_PINGS`] is used, so the handshake stays bounded. Saturating.
    pub fn handshake_bound(&self) -> Duration;
}
```

- Public fields plus `#[non_exhaustive]` and `with_*`, as `ConnectionOptions` (`src/connection.rs:118-143`).
- **Zero durations (rev. 2, review m-7): one rule.** A zero `connect` or `ping_interval` is treated as 1 ms
  everywhere it is used: in `KeepAlive` (a zero period panics in `tokio::time::interval_at`), in
  `handshake_bound()` (so the bound is never zero) and in `connect_address`/`connect_host`. A 1 ms window is still
  not a guaranteed failure: a step that is ready on its first poll completes (`tokio::time::timeout` polls the inner
  future first). The rustdoc says zero is not a useful value and validation of user input stays with the application
  (the bot already refuses zeros, `bot/src/config.rs:497-507`).
- `deadline` is an absolute `tokio::time::Instant`, so one `Timeouts` value passed to `connect_host` and then to
  `establish` spans both calls and whatever the caller does between them (rumble's certificate check).
- `Copy`, no secret: derived `Debug` is fine.

### 3.3 Liveness (L03-1)

```rust
// ping.rs
/// `iMaxInFlightTCPPings`'s default.
pub const MAX_IN_FLIGHT_PINGS: u32 = 4;

/// What a keep-alive tick asks of the caller.
///
/// Exhaustive on purpose: there is no safe default for an unknown liveness verdict, so a variant added later is a
/// breaking change that every consumer must handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
- **Order in `select!` (rev. 2, review n-3).** The rustdoc example uses `biased;` with `next_event` before
  `keepalive.tick()`, so a pong that is already buffered is applied before a tick that is ready in the same poll.
- **Why not inside `Connection`.** A timer in `next_event` would need the reader to write (impossible on a
  `ConnectionReader`), would need a new `Event` variant (breaking), and would make the cancel-safety argument of
  `next_event` depend on a timer (D-3 C).
- **Delay, not Burst** (D-4; reworded in rev. 2, review m-3). After a stall of the process or the runtime (SIGSTOP, a
  debugger, a paused VM, a starved executor), `Burst` fires every missed tick at once, counting up to four unanswered
  pings within microseconds and declaring a healthy connection dead before a pong could arrive. System suspend causes
  the same only on platforms whose monotonic clock counts sleep (not Linux `CLOCK_MONOTONIC` or the macOS uptime
  clock). `Delay` keeps one interval between ticks, like the bot and like a `QTimer`.
- **Disabled check.** `Liveness::new(0)` never returns `Dead`; ticks still return `Ping` (upstream still pings).

### 3.4 Bounded handshake (L03-2)

```rust
/// Why [`Connection::establish`] failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum EstablishError {
    /// The handshake did not complete within `after` (the handshake bound, or less when the overall deadline came
    /// first; `overall` says which).
    TimedOut { after: Duration, overall: bool },
    /// The handshake failed: a `Reject`, a framing or decode error, or the stream ending.
    Handshake(HandshakeError),
}
impl From<EstablishError> for ConnectError { /* TimedOut → TimedOut { stage: MumbleHandshake, .. } */ }

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<S> {
    /// Like [`Connection::from_stream_with_options`], bounded by [`Timeouts::handshake_bound`] from the call on and
    /// by [`Timeouts::deadline`] when set. Needs a Tokio runtime with the time driver enabled. Not resumable:
    /// dropping the future drops the stream.
    pub async fn establish(stream: S, client_info: &ClientInfo, credentials: &Credentials,
        options: ConnectionOptions, timeouts: &Timeouts) -> Result<(Self, HandshakeOutcome), EstablishError>;
}
```

- **Own error type (rev. 2, review m-4; D-6).** `establish` can only time out or fail in the handshake, so it returns
  an error with exactly those two cases, following the crate's rule (§2.2). The `From` conversion lets a caller of
  `connect_host` + `establish` use one type (`ConnectError`) with `?`.
- Implementation: `tokio::time::timeout_at(min(now + bound, deadline), Self::from_stream_with_options(...))`.
  Dropping the handshake on timeout drops the stream, which is the disconnect; the credentials stay the caller's (the
  bot's `CredentialsGuard` keeps wiping them, `bot/src/connect.rs:299-345`).
- `from_stream` and `from_stream_with_options` keep their behaviour: unbounded, no time driver needed.
- **The bound is a plain deadline, not pings during the handshake.** No pong can arrive before `ServerSync` (§2.1:
  the pings queue behind `Authenticate`, and Murmur answers them only after it has queued the burst and `ServerSync`).
  So the official client's ping rule fails a handshake exactly when `ServerSync` has not arrived within the ping
  window, which a deadline of the same length reproduces without writing during the handshake. The two differ by at
  most one ping interval in where the window starts (upstream's ticker phase is set at `connectToHost`).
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
    /// Nothing answered in time during `stage`. `after` is the time the stage was given; `overall` is true when the
    /// overall deadline of [`Timeouts::deadline`] ended it rather than the stage's own timeout.
    TimedOut { stage: ConnectStage, after: Duration, overall: bool },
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

/// One address: TCP connect, `TCP_NODELAY`, TLS handshake, under one `timeouts.connect` window (and
/// `timeouts.deadline` when set). `on_tcp_connected` runs once when the TCP connect completes, whether it succeeded
/// or failed, and not at all when the timeout fires first. The returned future is `Send`.
pub async fn connect_address<F: FnOnce() + Send>(address: SocketAddr, server_name: ServerName<'static>,
    config: Arc<rustls::ClientConfig>, timeouts: &Timeouts, on_tcp_connected: F)
    -> Result<TlsStream<TcpStream>, ConnectError>;

/// Resolves `host` (bounded by `timeouts.connect`) and calls [`connect_address`] for each address in the
/// resolver's order until one succeeds. Moves to the next address after a TCP error or a timeout, not after a TLS
/// error. Returns the stream and the address it reached (the address voice over UDP goes to).
///
/// Every address whose TCP connect completes is one connection the server counts, whether the TLS handshake then
/// fails or not: Murmur bans an address that opens more than 10 connections within 120 s (its defaults). This
/// function opens up to one connection per resolved address and never retries; a caller that reconnects, or runs
/// many clients against one server, budgets its attempts itself and uses [`connect_address`] for each one.
pub async fn connect_host(host: &str, port: u16, config: Arc<rustls::ClientConfig>, timeouts: &Timeouts)
    -> Result<(TlsStream<TcpStream>, SocketAddr), ConnectError>;
```

- **One window per address, two awaits on one deadline.** `deadline = min(now + timeouts.connect,
  timeouts.deadline)`; `timeout_at(deadline, TcpStream::connect(address))`, the hook, `set_nodelay`, then
  `timeout_at(deadline, tls::connect_with_config(...))`. The stage of a timeout is therefore exact, which rumble
  needs for its message, also when the overall deadline ends it.
- **Budget hook (D-9).** `on_tcp_connected` is the bot's `ConnectMark::connected` (`bot/src/budget.rs:215-225`),
  called at the same point `dial` calls it today (`bot/src/connect.rs:243-266`). The window starts inside
  `connect_address`, i.e. after the caller's budget reservation, which keeps
  `the_attempt_timeout_does_not_include_the_wait_for_the_budget` true.
- **Where Murmur counts an attempt (rev. 2, review m-8).** Murmur counts in `Meta::banCheck`, called from
  `Server::newClient` on the queued `newConnection` signal, before the TLS handshake starts (`Server.cpp:80, 122,
  1440, 1555`; `Meta.cpp:1000-1020`). So a TCP connect that completes counts even if TLS then fails or times out, and
  the TCP completion is the earliest moment the client can know that. For a completed connect, Murmur's own date of
  the attempt is slightly **later** than the hook (final ACK, then the queued `newClient`); a budget that uses the
  hook's time must keep a margin for that lag (the bot's 130 s window over Murmur's 120 s does, §7.2 note). For a
  timeout in the TCP stage the hook is not called and the caller dates the attempt at the end of the attempt, which
  is never earlier than an accept; for a timeout in the TLS stage the hook has already dated it at the TCP
  completion.
- **The connection budget and the reconnect policy are not librumble's.** The library bounds one attempt; how many
  attempts, when, and against which budget is decided above it. The handshake bound and the liveness rule open no
  connection; a liveness teardown leads to a reconnect that the bot charges to the budget as today.
- **Address advance (D-8).** Advance after a TCP error (refused, unreachable, reset) or a timeout at either stage, as
  upstream advances on refused and timeout, and also after other TCP errors, so that a dual-stack host whose first
  address has no route still connects. A TLS error (the server answered TCP and the TLS handshake failed) is returned
  at once: another address of the same host will not fix a certificate or protocol problem, and every further attempt
  costs one of Murmur's ten. The last error is returned when every address fails; `NoAddress` for an empty
  resolution. When the overall deadline has passed, no further address is tried.
- **DNS.** `tokio::net::lookup_host` under `min(now + timeouts.connect, timeouts.deadline)` (the bot's rule). A
  resolution that times out keeps a blocking thread busy until the system resolver returns (Tokio runs `getaddrinfo`
  on its blocking pool); the call returns at the deadline regardless.
- **Testing seam.** Both functions are thin wrappers over crate-private generic cores (`dial_with(tcp_connect, tls)`
  and `try_addresses(addresses, attempt)`) so that a blackholed TCP connect, a TLS stall and the address loop are
  tested with futures that never complete, on Tokio's paused clock (§5).
- `server_name` of `connect_host` is `ServerName::try_from(host)` (an IP literal becomes `ServerName::IpAddress`),
  as both consumers do today; an invalid one is `InvalidServerName` before any connection.
- `connect_address` takes `&Timeouts` rather than one `Duration` (review n-2 not applied): it needs the overall
  deadline as well, and building one is a single line for the bot (`Timeouts::default().with_connect(d)`).

### 3.6 Worst-case connect time (rev. 2, review M-2)

Without an overall deadline, the stages add up:

`worst case = connect (DNS) + n × connect (TCP + TLS per address) + handshake_bound`, plus whatever the caller does
between the calls (rumble's certificate check).

With the defaults (30 s, 25 s):

| Case | Worst case |
| --- | --- |
| one address blackholes the SYN | 30 s (DNS fast) |
| the server completes TLS, then stalls the handshake | 30 s (TLS just in time) + 25 s = 55 s |
| slow resolver, two addresses that blackhole | 30 + 2 × 30 = 90 s |
| first address blackholes, second completes TLS and stalls | 30 + 30 + 25 = 85 s |
| slow resolver, four round-robin records that blackhole | 30 + 4 × 30 = 150 s |

This is the official client's behaviour too (its DNS is even unbounded). With `Timeouts::deadline` set (D-7 B), every
stage also ends at that instant, and the `TimedOut` error names the stage that was running when it did. A cap that a
consumer puts **around** `connect_host` + `establish` instead cannot know the stage, so it loses the stage in its
message (rumble's X3 requirement).

### 3.7 Cancel-safety, concurrency, runtime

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
| `ping` | `+ MAX_IN_FLIGHT_PINGS`, `+ Liveness`, `+ Tick` (exhaustive), `+ KeepAlive` |
| `connection` | `+ Connection::establish`, `+ EstablishError` |
| Cargo features | `tokio` gains `time`; the `rustls` feature also enables `tokio/net`; dev-dependency `tokio` gains `test-util` |
| Behaviour | none for existing items |

Breaking-change check:
- No variant is added to `Event` or `HandshakeError`, which the bot matches exhaustively (§2.2). `ConnectStage`,
  `ConnectError` and `EstablishError` are `#[non_exhaustive]` (a `_` arm has an obvious meaning there: a generic
  message). `Tick` is exhaustive on purpose (§3.3).
- No signature changes. `from_stream*` are unchanged and stay unbounded.
- Feature unification: both consumers already enable `tokio` `time` and `net` (`rumble/Cargo.toml:40`; the bot uses
  `tokio::time` and `tokio::net` in `bot/src/connect.rs:21-22`), so neither consumer's dependency graph changes.
  Neither consumer imports a glob from `mumble_client`, so the new names cannot collide.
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
| `defaults_match_the_official_client` | `connect` | 30 s, 5 s, 4, no deadline; `Timeouts::default().ping_interval == PING_INTERVAL` |
| `handshake_bound_is_interval_times_in_flight_plus_one` | `connect` | 25 s by default; 2 s × (1 + 1); 0 pings → 4 used; `u32::MAX` and a huge interval saturate, no panic |
| `zero_durations_are_one_millisecond` | `connect`, `ping` (paused) | zero `ping_interval` → `handshake_bound()` 5 ms and `KeepAlive` ticks every 1 ms without panicking; zero `connect` → a never-ready dial times out after 1 ms |
| `four_unanswered_pings_are_dead_at_the_fifth_tick` | `ping` | `Ping` ×4, then `Dead { unanswered: 4 }`, repeated until a pong |
| `any_pong_resets_the_count` | `ping` | `on_pong` after 3 ticks → 4 more `Ping` before `Dead` |
| `observe_resets_only_on_ping` | `ping` | `Message::Ping` resets; `TextMessage`, `UserState` do not |
| `zero_disables_the_check` | `ping` | 1 000 ticks of `Ping`, never `Dead`, count saturates |
| `keepalive_first_tick_after_one_interval` | `ping` (paused) | no tick at 0 or 4.999 s; one at 5 s; then every 5 s |
| `keepalive_delays_missed_ticks` | `ping` (paused) | after advancing 60 s without polling, one tick, then the next 5 s later (not four at once); no spurious `Dead` |
| `keepalive_tick_is_cancel_safe` | `ping` (paused) | a `tick()` future dropped before its deadline leaves `in_flight` unchanged; the next `tick()` fires at the original deadline |
| `establish_times_out_on_a_silent_server` | `connection` (paused, duplex) | `EstablishError::TimedOut { after: 25 s, overall: false }`, elapsed exactly 25 s |
| `establish_stops_at_the_overall_deadline` | `connection` (paused, duplex) | `deadline` = now + 10 s → `TimedOut { after: 10 s, overall: true }` at 10 s; converted to `ConnectError::TimedOut { stage: MumbleHandshake, overall: true, .. }` |
| `establish_reports_a_reject` | `connection` (duplex) | `EstablishError::Handshake(HandshakeError::Rejected(_))` |
| `establish_equals_from_stream_with_options` | `connection` (duplex) | same outcome, frame limit and client type applied, bytes after `ServerSync` kept (as `from_stream_with_options`'s existing tests) |
| `dial_times_out_in_tcp_connect` | `connect` (paused, seam) | a TCP future that never completes → `TimedOut { TcpConnect, 30 s, overall: false }`, hook not called |
| `dial_times_out_in_tls_with_one_window` | `connect` (paused, seam) | TCP completes at 20 s, TLS never → `TimedOut { TlsHandshake }` at 30 s from the start (one window, not two), hook called once |
| `dial_calls_the_hook_on_tcp_failure` | `connect` (seam) | refused → `Tcp`, hook called once |
| `addresses_advance_after_tcp_error_and_timeout` | `connect` (paused, seam) | refused, blackholed, then good → success on the third, the blackholed one took 30 s |
| `addresses_stop_after_a_tls_error` | `connect` (seam) | second address never tried |
| `addresses_stop_at_the_overall_deadline` | `connect` (paused, seam) | `deadline` = now + 45 s, three blackholed addresses → `TimedOut { TcpConnect, overall: true }` at 45 s, third never tried |
| `no_address_and_resolve_timeout` | `connect` (paused, seam) | empty → `NoAddress`; stalled resolve → `TimedOut { Resolve }` |
| `connect_address_against_a_silent_tls_peer` | `connect` (real loopback) | listener accepts and says nothing → `TimedOut { TlsHandshake }` within the 300 ms window (+ margin), hook called once |
| `connect_host_reaches_a_tls_server` | `connect` (real loopback, the self-signed test server moved to `test_support`) | stream and `127.0.0.1:port` returned, `stream.get_ref().0.nodelay()` is true; then `Connection::establish` completes against the test server over TLS |
| `connect_futures_are_send` | `connect` | compile-time assertion for both functions' futures |
| `connect_error_display_has_no_secret` | `connect` | a `Handshake` error built from a `Reject` and from a decode error prints no credential of the handshake that produced it |

None of these can fail on the base commit: everything tested is new API. The fail-before evidence of this WP is the
consumers' existing tests, run against the scratch alignment of the bot in T7 and, later, against rumble's alignment
(§7).

### 5.2 Gate (every task)

`cargo fmt --check`; `cargo clippy -p mumble-client --all-targets -- -D warnings` (with `clippy::incompatible_msrv`
catching an API newer than MSRV 1.85, e.g. `Duration::from_mins`); the whole `mumble-client` suite with default
features, `--no-default-features --features legacy-udp` and `--no-default-features` (the `connect_*` functions, their
tests and the TLS test fixture are absent without `rustls`, the rest compiles); `CARGO_BUILD_JOBS=2`.

---

## 6. Tasks

One compile slot; tasks run in order in one worktree. Conventional Commits, staging by explicit path.

| # | Task | Files | Tests | Depends |
| --- | --- | --- | --- | --- |
| T0 | Owner decisions (§9) recorded in ADR-0050; this plan revised | `porting/decisions/ADR-0050-*.md`, this plan | — | owner |
| T1 | `connect` module: `Timeouts`, `CONNECT_TIMEOUT`, `ConnectStage`, `ConnectError` (pure) | `src/connect.rs`, `src/lib.rs` | first three rows of §5.1 (the `connect` part), `connect_error_display_has_no_secret` | T0 |
| T2 | `ping::Liveness`, `Tick`, `MAX_IN_FLIGHT_PINGS` | `src/ping.rs` | `ping` pure rows | T1 |
| T3 | `ping::KeepAlive`; tokio `time`, dev `test-util` | `Cargo.toml`, `src/ping.rs` | `keepalive_*` rows, zero-interval part of `zero_durations_are_one_millisecond` | T2 |
| T4 | `Connection::establish`, `EstablishError`, `From<EstablishError> for ConnectError` | `src/connection.rs` | `establish_*` rows | T1 |
| T5 | `connect_address`, `connect_host` (`rustls` → `tokio/net`); move the self-signed TLS test server from `tls::tests` (`src/tls.rs:140, 157-164`) into `test_support` under `#[cfg(all(test, feature = "rustls"))]` | `Cargo.toml`, `src/connect.rs`, `src/tls.rs`, `src/lib.rs` | `dial_*`, `addresses_*`, `no_address_*`, real-loopback rows, `connect_futures_are_send` | T1, T4 |
| T6 | Docs: module docs of `ping`, `handshake`, `connection` (timeless; they describe what the crate offers, not what it used to lack), README "Status" bullet, rustdoc example of a `select!` loop with `biased;`, `next_event` first, then `KeepAlive` (`no_run`) | listed files | `cargo doc` with `-D warnings` | T5 |
| T7 | **Consumer checks** (rev. 2, review M-1, n-1), in scratch copies with an uncommitted `[patch]` to the local crates, nothing committed in either consumer: (a) bot `56d1992` unchanged: `cargo update` of the lock first (the pin move also carries DEP-01, so its effects are separated from WP-L03's), then `cargo check --all-targets` and `cargo test -p mumble-bot`; (b) **prototype alignment of the bot** as in §7.2 (`dial` → `connect_address` inside the kept outer timeout, `Live` → `KeepAlive`, `establish_with` → `Connection::establish`, `handshake_bound` → the library's, its test moved), then `cargo test -p mumble-bot`; record the diff size (`git diff --stat`), the tests that changed and the result in `porting/WP-L03.md`; (c) rumble `e2c5779` unchanged: `cargo check --all-targets`, only if `df -h` shows ≥ 15 GB free (rumble CLAUDE.md), with `CARGO_BUILD_JOBS=2`, and its `target/` removed afterwards. A failure in (b) that needs an API change goes back into T1-T5 before T9 | `porting/WP-L03.md` | the bot's suite | T6 |
| T8 | Manual real-Murmur check with `examples/l03_check.rs` against the image of WP-L02 T6 (`mumblevoip/mumble-server:v1.5.939-0` by digest, bound to `127.0.0.1`, `MUMBLE_CONFIG_AUTOBAN_ATTEMPTS=0`): (1) `connect_host` + `establish` + `KeepAlive` for 30 s: only `Tick::Ping`, `in_flight` back to 0 after each pong; (2) `docker pause`: `Tick::Dead { unanswered: 4 }` about 25 s (minus one round trip) after the last pong and 20-25 s after the pause; both times recorded (rev. 2, review m-2); (3) the real sequence on a raw TLS stream: `Version`, `Authenticate`, then a `Ping` at once; the pong arrives after `ServerSync` and `ServerConfig`, never before (rev. 2, review m-1); (3b) as an extra observation, `Version` and a `Ping` without `Authenticate`: no pong within 10 s; container and image removed afterwards | `examples/l03_check.rs`, `porting/WP-L03.md` | §T8 steps | T6, Docker |
| T9 | Work log `porting/WP-L03.md` (what changed, verification table, consumer steps of §7, the note of §7.2 for the bot's budget doc) | `porting/WP-L03.md` | — | T7, T8 |

Commit types: T1-T5 `feat(...)`, T3/T5 manifest changes in the same commit as the code that needs them, T5's fixture
move as `test(tls)`, T6 `docs`, T8 `feat(examples)`, T9 `docs(porting)`.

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
- TLS config: `connect_host` takes an `Arc<rustls::ClientConfig>`. The anonymous path uses `tls::client_config()`;
  the identity path replaces `client_cert_tls::connect` by `tls::client_config_with_client_auth` (the module's premise
  "librumble can't be modified" no longer holds; side effect: a bad key fails before the TCP connect, which saves one
  of Murmur's ten attempts). The certificate trust check stays between `connect_host` and `establish`.
- Under D-7 (B), recommended: `let timeouts = Timeouts::default().with_deadline(Instant::now() + 30 s)`, passed to
  `connect_host` and `establish`, which keeps rumble's "connected or failed within 30 s" promise **and** the stage in
  the message. Under D-7 (A): `Timeouts::default()`, with the worst cases of §3.6.
- `Connection::from_stream` → `Connection::establish(…, ConnectionOptions::default(), &timeouts)`; errors are taken as
  `ConnectError` (through `From<EstablishError>`); `ConnectError::Handshake(e)` keeps going through
  `describe_handshake_error`; `TimedOut { stage, after, .. }` maps to the existing "Connection to host:port timed out
  (<stage>, no answer within <after> s)." text (stage names "resolving the host", "TCP connect", "TLS handshake",
  "Mumble handshake").
- `drive_connection`: a `KeepAlive::new(&Timeouts::default())`; the `select!` becomes `biased;` with the event arm
  first, and the keep-alive arm is `tick = keepalive.tick() => match tick { Tick::Ping => send_ping, Tick::Dead { .. }
  => break "Server is not responding to TCP pings." }`; the `Message::Ping(_)` arm calls `keepalive.on_pong()`.
- `run_connection_with_timeout(…, timeout)` takes a `Timeouts` instead; its test passes `connect` = 300 ms (or a
  300 ms deadline) and keeps asserting "TLS handshake".
- `drive_connection_disconnects_when_tcp_pings_go_unanswered` asserts against `ping::MAX_IN_FLIGHT_PINGS` instead of
  the removed constant (rev. 2, review m-6); its other assertions stay.
- `planning/STEP_9.2_upstream_fix_port.md` §3: correct "covers the TCP connect only" (§2.4).

Behaviour changes for rumble users:
- Under D-7 (B): none in the total time; the next address is tried after a timeout too while the 30 s last (tokio's
  `connect((host, port))` gave up on the shared deadline instead).
- Under D-7 (A): the worst cases of §3.6 (55 s for one address with a stalled handshake, 85-90 s for two bad
  addresses, longer with more records), stage still named.
- Either way: missed keep-alive ticks are delayed instead of burst (D-4), so a stalled process or runtime no longer
  declares a healthy connection dead.

Unchanged: the "Server is not responding to TCP pings." text, 4 pings, 5 s.

### 7.2 librumble-bot (a bot WP; only when the owner says so)

Public API of `mumble-bot`: **unchanged.** `config::Timeouts` (with `shutdown_drain`), `connect::{Connector,
Transport, TcpTlsConnector::new(identity, timeout), ConnectError, RejectKind}` and `DisconnectReason::LivenessTimeout`
keep their shape. `near` changes nothing.

Removes:
- `DEFAULT_MAX_IN_FLIGHT_PINGS` and `handshake_bound` (`bot/src/connect.rs:37-38, 360-370`): replaced by
  `connect::Timeouts::handshake_bound()` (same formula, same 0 → 4 rule);
- the TCP/`set_nodelay`/TLS body of `dial` (`:243-266`): `dial` becomes
  `connect_address(address, name, tls, &Timeouts::default().with_connect(timeout), move || mark.connected())`
  mapped into `Transport`;
- `unanswered` and the raw `keepalive: Interval` of `Live` (`bot/src/actor/live.rs:55-56, 122-124, 161-171`):
  replaced by a `ping::KeepAlive`.

Kept (rev. 2, review M-1):
- `try_addresses` **with its outer `timeout(per_address, dial(...))` and its `per_address` argument, unchanged.** It is
  the seam the six address-loop tests drive with fake dial closures (`:525-654`); `blackholed_first_address_…` relies
  on it to end a `pending()` dial. In production both windows start at the attempt (after the reservation) and have
  the same length; whichever fires first, the bot reports `ConnectError::Timeout`, which carries no stage, so nothing
  observable changes.
- The DNS timeout, the budget reservation per address and the "next address after any error" rule. The bot does not
  use `connect_host`, which would bypass the budget.

Changes:
- `TcpTlsConnector` keeps `new(identity, timeout)` and builds the library's `Timeouts` from `timeout`.
- `establish_with`: `deadline = Instant::now() + timeouts.handshake_bound()`, then `Connection::establish(…)`, then
  the `ServerConfig` wait under `deadline` as today. `EstablishError` maps to the bot's `ConnectError`: `TimedOut` →
  `Timeout`; `Handshake(Rejected)` → `Rejected { kind, reason }`; `Handshake(Message)` and any future variant →
  `Handshake(text)`. `connect_address`'s `ConnectError`: `TimedOut` → `Timeout`; `Tcp`/`Tls` → `Tcp`/`Tls`
  (`Arc`-wrapped); `InvalidServerName` → `Tls(InvalidInput)` as today; anything else → `Tcp`.
- `Actor::keepalive`: the `select!` arm yields the `Tick`; `Tick::Dead` → `Flow::Teardown(LivenessTimeout)` with the
  same `warn!`; `Tick::Ping` → queue the ping exactly as today (barrier timestamps unchanged). `on_pong` calls
  `keepalive.on_pong()`. Barrier pings stay uncounted.

Tests:
- Pass unchanged: `blackholed_first_address_falls_back_to_next_after_connect_timeout`,
  `the_attempt_timeout_does_not_include_the_wait_for_the_budget` and the other `try_addresses` tests,
  `a_silent_server_hits_the_handshake_bound`, `four_unanswered_keepalives_disconnect_at_fifth_tick`,
  `keepalive_every_five_seconds`, `barrier_pings_do_not_count_towards_liveness`.
- Moved: `handshake_bound_is_ping_interval_times_in_flight_plus_one` (`:657-670`) is deleted in the bot; the formula
  is tested in librumble (`handshake_bound_is_interval_times_in_flight_plus_one`, §5.1).
- T7 (b) proves this list on a scratch copy before WP-L03's API is fixed.

Behaviour: none (same formula, `Delay`, same counting point, same windows).

**Note for the bot's next WP (review m-8):** the budget module doc says the server's accept "is never later than"
the TCP completion (`bot/src/budget.rs:8-13`). For a completed connect, Murmur dates its count slightly **after** that
moment (final ACK, then the queued `newClient`, §3.5); the 10 s margin of the 130 s window absorbs it. The doc wording
should say so; the behaviour needs no change.

---

## 8. Risks

| Risk | Mitigation |
| --- | --- |
| A consumer calls a timed item outside a runtime with the time driver | Documented on each item; the existing API needs no driver; both consumers enable it |
| A consumer with a budget uses `connect_host` and bypasses it | Its rustdoc states the attempt count and points at `connect_address`; the bot's alignment says so explicitly (§7.2) |
| Deadline instead of handshake pings differs from upstream | No pong can precede `ServerSync` (§2.1); T8 step 3 checks the order on the pinned image |
| `connect_host`'s address rule differs from upstream and from the bot (D-8) | Owner decision; the bot keeps its own loop, so only rumble's behaviour follows it |
| The library API does not fit the bot and is already fixed (additive-only) | T7 (b) prototypes the bot's alignment and runs its suite before T9 |
| A `ConnectError` name clash confuses bot code | Aliased imports; the bot's own type stays its API |
| DNS timeout leaves a blocking resolver thread running | Same as the bot today; bounded by the system resolver's own timeout |
| rumble's worst-case connect time grows (D-7 A) | §3.6 gives the formula; D-7 (B) keeps rumble's 30 s with the stage named. A cap rumble puts around the library calls instead loses the stage in its message |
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
- (B) `Burst` (rumble today; spurious `Dead` after a stall of the process or runtime).

### D-5 — Handshake bound
- (A) **Recommended:** `ping_interval × (max_in_flight_pings + 1)`, with 4 when the check is disabled (the bot's
  rule; keeps a bound when pings are off).
- (B) Upstream literally: disabled check → no bound.
- (C) A separate `handshake` duration in `Timeouts` (default 25 s), decoupled from the ping settings.

### D-6 — How a handshake timeout is reported (**changed in rev. 2**, review m-4)
- (D) **Recommended (new):** `Connection::establish` returns its own `EstablishError { TimedOut, Handshake }`, with
  `From<EstablishError> for ConnectError`; `from_stream*` unchanged. Follows the crate's rule that an error carries
  only variants that can occur at its call site.
- (A) `Connection::establish` returns the wider `ConnectError` (five variants that cannot occur there; the rule would
  be set aside and the reason recorded).
- (B) `ConnectionOptions::with_handshake_timeout` on the existing constructors, the timeout reported as an
  `io::ErrorKind::TimedOut` inside `HandshakeError::Message`, plus `HandshakeError::is_timeout()`. Non-breaking but
  untyped.
- (C) A new `HandshakeError::TimedOut` variant: **breaking** for the bot (exhaustive match, `bot/src/connect.rs:403-412`).

### D-7 — Connect window (**changed in rev. 2**, review M-2)
- (A) Upstream's only: per address, TCP + TLS, 30 s; DNS bounded separately by the same duration; the handshake by
  D-5. Worst case `connect + n × connect + handshake_bound` (§3.6: 55 s for one address, 85-90 s for two, more for
  round-robin names). rumble loses its 30 s promise, or keeps it with its own cap and loses the stage in the message.
- (B) **Recommended:** (A) plus an optional overall deadline `Timeouts::deadline` (default `None`), enforced inside
  `connect_host`, `connect_address` and `establish`, with the running stage in the `TimedOut` error. The bot leaves it
  unset (upstream behaviour unchanged); rumble sets it to 30 s and keeps both its promise and its stage text.
- (C) Overall deadline only (rumble's rule today, for everyone): diverges from upstream and the bot.

### D-8 — Address advance in `connect_host`
- (A) **Recommended:** after any TCP error or a timeout; not after a TLS error.
- (B) Upstream literally: after "refused" or a timeout only.
- (C) After any error (the bot's own loop, which it keeps either way).

### D-9 — Budget hook
- (A) **Recommended:** `connect_address` with an `on_tcp_connected` hook; budget, reservation and loop (with its
  outer per-address timeout) stay in the bot; `connect_host` is documented as unbudgeted.
- (B) No hook; the bot keeps its own `dial` and uses only `Liveness`/`KeepAlive`/`establish` (the connect rule stays
  duplicated in the bot).

### D-10 — Order and scope of alignment
- (A) **Recommended:** WP-L03 lands alone, with the bot's alignment only prototyped in a scratch copy (T7 b); rumble
  aligns in its next WP that moves the pin (§7.1); the bot aligns only when the owner says so (§7.2).
- (B) Land WP-L03 and both alignments together.

### D-11 — `Tick` exhaustive (**new in rev. 2**, review m-5)
- (A) **Recommended:** `Tick` is exhaustive: a liveness verdict has no safe default arm, so a future variant is a
  deliberate breaking change.
- (B) `#[non_exhaustive]` with a documented rule for the `_` arm (treat as `Ping`), keeping later additions
  non-breaking at the risk of a consumer ignoring a new verdict.

---

## 10. Changes in rev. 2 (response to the review)

| Point | Severity | Response | Where |
| --- | --- | --- | --- |
| M-1 bot tests and unchecked alignment | major | **Accepted.** `try_addresses` keeps its outer per-address timeout and `per_address` argument; `connect_address` only replaces `dial`'s body. The tests that pass unchanged and the one that moves (`handshake_bound_is_…`) are named. T7 gains an uncommitted prototype alignment of the bot with `cargo test -p mumble-bot`, diff size and result recorded, before the API is fixed | §2.3, §6 T7, §7.2, §8, D-9, D-10 |
| M-2 worst case and the cap | major | **Accepted.** Worst-case formula and examples (§3.6). §8 now says a consumer-side cap loses the stage. D-7 gains a stage-aware overall deadline (`Timeouts::deadline`, enforced inside the library), recommended; rumble keeps its 30 s promise and its stage text with it | §3.2, §3.5, §3.6, §7.1, §8, D-7 |
| m-1 why the handshake pings go unanswered | minor | **Accepted.** The argument is now the ordering (pings queue behind `Authenticate`; pongs come after `ServerSync`); the pre-auth filter is a side note. T8 step 3 uses the real sequence; the pre-auth case is step 3b | §2.1, §3.4, T8 |
| m-2 T8 window | minor | **Accepted:** about 25 s after the last pong, 20-25 s after the pause; both recorded | T8 |
| m-3 suspend vs. stall | minor | **Accepted:** reworded to stalls of the process or runtime; suspend only where the monotonic clock counts sleep | §3.3, D-4 |
| m-4 error type of `establish` | minor | **Accepted** as new recommended option D-6 (D): `EstablishError` with `From` into `ConnectError` | §3.4, §4, §5.1, §7, D-6 |
| m-5 `Tick` non-exhaustive | minor | **Accepted:** exhaustive, with the reason on the type; offered as D-11 | §3.3, §4, D-11 |
| m-6 three tests | minor | **Accepted:** `TCP_NODELAY` checked on the success path; the TLS test server moves to `test_support` (T5 lists it); rumble's ping test uses `ping::MAX_IN_FLIGHT_PINGS` | §3.1, §5.1, T5, §7.1 |
| m-7 zero durations | minor | **Accepted:** one rule, zero is 1 ms everywhere, with the "ready on first poll still succeeds" caveat; test `zero_durations_are_one_millisecond` | §3.2, §5.1 |
| m-8 budget wording | minor | **Accepted:** §3.5 says where Murmur counts and that it dates a completed connect after the hook; `connect_host`'s rustdoc counts every completed TCP connect; note for the bot's next WP | §3.5, §7.2 |
| n-1 base revisions | nit | **Accepted:** header states both pins; T7 refreshes the bot's lock first so DEP-01 effects are separated | header, T7 |
| n-2 `connect_address` takes `&Timeouts` | nit | **Not applied:** with D-7 (B) it needs the overall deadline too; building one for the bot is `Timeouts::default().with_connect(d)` | §3.5 |
| n-3 `biased;` in the example | nit | **Accepted** in the rustdoc example and in rumble's alignment | §3.3, T6, §7.1 |
