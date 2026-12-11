//! TCP keep-alive pings and the dead-connection rule (PORTING.md §6.1 point 6).
//!
//! The official client sends a TCP `Ping` every [`PING_INTERVAL`] and ends the connection at a tick that
//! finds [`MAX_IN_FLIGHT_PINGS`] of them unanswered since the last `Ping` it received
//! (`ServerHandler.cpp`). This module offers that rule at two levels:
//!
//! - [`Liveness`]: the rule alone, without a clock, for a caller that already runs its own timer;
//! - [`KeepAlive`]: the rule driven by its own interval, for a `select!` loop next to
//!   [`Connection::next_event`](crate::connection::Connection::next_event);
//!
//! plus the building blocks of the message itself ([`PingStats`], [`build_ping_message`], [`send_ping`]).
//! The caller owns the timestamps and sends the pings; the connection runs no timer of its own, so
//! `next_event` stays cancel-safe and a split connection needs no shared state.
//!
//! # Example
//!
//! The task that owns the connection polls both in one `select!`. `biased;` with `next_event` first applies
//! a pong that is already buffered before a tick that is ready in the same poll.
//!
//! ```no_run
//! use mumble_client::connect::Timeouts;
//! use mumble_client::connection::{Connection, Event};
//! use mumble_client::ping::{KeepAlive, PingStats, Tick};
//! use tokio::io::{AsyncRead, AsyncWrite};
//!
//! async fn run<S: AsyncRead + AsyncWrite + Unpin>(mut connection: Connection<S>) -> Result<(), Box<dyn std::error::Error>> {
//!     let mut keepalive = KeepAlive::new(&Timeouts::default());
//!     let mut timestamp = 0u64;
//!     loop {
//!         tokio::select! {
//!             biased;
//!             event = connection.next_event() => match event? {
//!                 Event::Message(message) => {
//!                     keepalive.observe(&message);
//!                     // ... handle the message
//!                 }
//!                 Event::Closed => return Ok(()),
//!             },
//!             tick = keepalive.tick() => match tick {
//!                 Tick::Ping => {
//!                     timestamp += 1;
//!                     connection.send_ping(timestamp, &PingStats::default()).await?;
//!                 }
//!                 Tick::Dead { unanswered } => {
//!                     return Err(format!("server is not responding to TCP pings ({unanswered} unanswered)").into());
//!                 }
//!             },
//!         }
//!     }
//! }
//! ```

use std::time::Duration;

use tokio::io::AsyncWrite;
use tokio::time::{Instant, Interval, MissedTickBehavior};

use crate::connect::{self, Timeouts};

use crate::message::{self, Message, MessageError};
use crate::tcp::MessageType;
use crate::voice_crypto::VoiceCryptState;

/// `iPingIntervalMsec`'s default (`mumble/src/mumble/Settings.h:487`).
pub const PING_INTERVAL: Duration = Duration::from_millis(5000);

/// `iMaxInFlightTCPPings`'s default (`mumble/src/mumble/Settings.h`): a keep-alive tick that finds this many
/// pings unanswered since the last received `Ping` ends the connection.
pub const MAX_IN_FLIGHT_PINGS: u32 = 4;

/// What a keep-alive tick asks of the caller.
///
/// Exhaustive on purpose: there is no safe default for an unknown liveness verdict, so a variant added
/// later is a breaking change that every consumer must handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tick {
    /// Send one TCP `Ping` now. It already counts as unanswered, whether or not the send succeeds.
    Ping,
    /// The server has not answered `unanswered` keep-alive pings: the connection is dead. Repeats on every
    /// further tick until a `Ping` arrives.
    Dead {
        /// The keep-alive pings sent since the last received `Ping`.
        unanswered: u32,
    },
}

/// The dead-connection rule of the official client (`ServerHandler.cpp`, `sendPingInternal`), without a
/// clock.
///
/// At each tick the caller asks [`Liveness::on_tick`] what to do: send a ping (which counts as unanswered
/// from that moment on) or end the connection, when the limit of unanswered pings was already reached.
/// Any TCP `Ping` received from the server resets the count ([`Liveness::on_pong`],
/// [`Liveness::observe`]); its timestamp is not looked at, so pings the caller sends for other purposes are
/// not counted and their answers reset the count like any other. UDP pongs and tunnelled pings do not
/// reset it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Liveness {
    max_in_flight: u32,
    in_flight: u32,
}

impl Liveness {
    /// A rule that declares the connection dead at a tick that finds `max_in_flight_pings` keep-alive pings
    /// unanswered ([`MAX_IN_FLIGHT_PINGS`] upstream). 0 disables the check: every tick is [`Tick::Ping`].
    pub fn new(max_in_flight_pings: u32) -> Self {
        Self { max_in_flight: max_in_flight_pings, in_flight: 0 }
    }

    /// Applies one tick: [`Tick::Dead`] if the check is on and the limit is reached, otherwise counts one
    /// more unanswered ping (saturating) and returns [`Tick::Ping`].
    pub fn on_tick(&mut self) -> Tick {
        if self.max_in_flight > 0 && self.in_flight >= self.max_in_flight {
            return Tick::Dead { unanswered: self.in_flight };
        }
        self.in_flight = self.in_flight.saturating_add(1);
        Tick::Ping
    }

    /// The server answered: any received TCP `Ping` resets the count.
    pub fn on_pong(&mut self) {
        self.in_flight = 0;
    }

    /// Calls [`Liveness::on_pong`] for a [`Message::Ping`]; any other message changes nothing.
    pub fn observe(&mut self, message: &Message) {
        if matches!(message, Message::Ping(_)) {
            self.on_pong();
        }
    }

    /// The keep-alive pings counted since the last received `Ping`.
    pub fn in_flight(&self) -> u32 {
        self.in_flight
    }
}

/// [`Liveness`] driven by its own interval: the keep-alive timer of a connection.
///
/// The first tick comes one `ping_interval` after creation (a fresh connection needs no ping at once), then
/// one every `ping_interval`. A tick that is late (the process or the runtime stalled) is delayed, never
/// caught up in a burst: a burst would count several unanswered pings within microseconds and declare a
/// healthy connection dead before a pong could arrive.
///
/// The task that runs the connection's `select!` loop owns the value; nothing is shared or spawned. Needs a
/// Tokio runtime with the time driver enabled.
#[derive(Debug)]
pub struct KeepAlive {
    liveness: Liveness,
    interval: Interval,
}

impl KeepAlive {
    /// A timer with `timeouts.ping_interval` (a zero interval counts as 1 ms) and the rule of
    /// `timeouts.max_in_flight_pings`.
    pub fn new(timeouts: &Timeouts) -> Self {
        let period = connect::window(timeouts.ping_interval);
        let mut interval = tokio::time::interval_at(Instant::now() + period, period);
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Self { liveness: Liveness::new(timeouts.max_in_flight_pings), interval }
    }

    /// Waits for the next tick and applies the rule (see [`Liveness::on_tick`]). On [`Tick::Ping`] the
    /// caller sends a TCP `Ping`; on [`Tick::Dead`] it ends the connection.
    ///
    /// **Cancel-safe**: dropping the future before it completes changes nothing; the count is updated
    /// after the only `.await`, which is the interval's own cancel-safe tick, and the next call waits for
    /// the same deadline.
    pub async fn tick(&mut self) -> Tick {
        self.interval.tick().await;
        self.liveness.on_tick()
    }

    /// The server answered: any received TCP `Ping` resets the count.
    pub fn on_pong(&mut self) {
        self.liveness.on_pong();
    }

    /// Calls [`KeepAlive::on_pong`] for a [`Message::Ping`]; any other message changes nothing.
    pub fn observe(&mut self, message: &Message) {
        self.liveness.observe(message);
    }

    /// The keep-alive pings counted since the last received `Ping`.
    pub fn in_flight(&self) -> u32 {
        self.liveness.in_flight()
    }
}

/// Rolling connection-quality counters carried in the TCP `Ping` message (§4.3). Sourced from the OCB2 session
/// bookkeeping: `PingStats::from(session.crypt_state())` reads them, and `PingStats::default()` (all zero) is
/// what to send before a voice session exists.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PingStats {
    pub good: u32,
    pub late: u32,
    pub lost: u32,
    pub resync: u32,
}

impl From<&VoiceCryptState> for PingStats {
    /// The four counters a TCP `Ping` reports, as the official client fills them from its crypt state
    /// (`ServerHandler.cpp:650-656`).
    fn from(crypt: &VoiceCryptState) -> Self {
        Self { good: crypt.good(), late: crypt.late(), lost: crypt.lost(), resync: crypt.resync() }
    }
}

/// Builds the TCP `Ping` message for one keepalive tick.
pub fn build_ping_message(timestamp: u64, stats: &PingStats) -> mumble_proto::tcp::Ping {
    mumble_proto::tcp::Ping {
        timestamp: Some(timestamp),
        good: Some(stats.good),
        late: Some(stats.late),
        lost: Some(stats.lost),
        resync: Some(stats.resync),
        ..Default::default()
    }
}

/// Encodes and sends one TCP `Ping`.
pub async fn send_ping<W: AsyncWrite + Unpin>(
    writer: &mut W,
    timestamp: u64,
    stats: &PingStats,
) -> Result<(), MessageError> {
    message::write_message(writer, MessageType::Ping, &build_ping_message(timestamp, stats)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::read_message;

    #[test]
    fn ping_stats_from_crypt_state() {
        use crate::voice_crypto::VoiceCryptState;

        let key = [0x11; 16];
        let (mut nonce_a, mut nonce_b) = ([0u8; 16], [0u8; 16]);
        nonce_a[1] = 1;
        nonce_b[1] = 2;
        let mut sender = VoiceCryptState::new(&key, nonce_a, nonce_b);
        let mut receiver = VoiceCryptState::new(&key, nonce_b, nonce_a);
        assert_eq!(PingStats::from(&receiver), PingStats::default());

        let packets: Vec<Vec<u8>> = (1..=4u8).map(|i| sender.encrypt(&[i; 10]).unwrap()).collect();
        for index in [0, 3, 1] {
            receiver.decrypt(&packets[index]).unwrap(); // p4 first counts two lost, p2 arrives late
        }
        receiver.apply_decrypt_iv_resync(&sender.encrypt_iv());
        let stats = PingStats::from(&receiver);
        assert_eq!(
            stats,
            PingStats {
                good: receiver.good(),
                late: receiver.late(),
                lost: receiver.lost(),
                resync: receiver.resync()
            }
        );
        assert_eq!((stats.good, stats.late, stats.resync), (3, 1, 1));
        assert!(stats.lost > 0);
    }

    #[test]
    fn ping_interval_matches_upstream_default() {
        assert_eq!(PING_INTERVAL, Duration::from_millis(5000));
    }

    #[tokio::test]
    async fn send_ping_writes_a_decodable_ping_message() {
        let mut buf: Vec<u8> = Vec::new();
        let stats = PingStats { good: 10, late: 1, lost: 2, resync: 0 };
        send_ping(&mut buf, 999, &stats).await.unwrap();

        let mut cursor: &[u8] = &buf;
        let received = read_message(&mut cursor).await.unwrap();

        match received {
            Message::Ping(ping) => {
                assert_eq!(ping.timestamp, Some(999));
                assert_eq!(ping.good, Some(10));
                assert_eq!(ping.late, Some(1));
                assert_eq!(ping.lost, Some(2));
                assert_eq!(ping.resync, Some(0));
            }
            other => panic!("expected Ping, got {other:?}"),
        }
    }

    #[test]
    fn four_unanswered_pings_are_dead_at_the_fifth_tick() {
        let mut liveness = Liveness::new(MAX_IN_FLIGHT_PINGS);
        for expected in 1..=4 {
            assert_eq!(liveness.on_tick(), Tick::Ping);
            assert_eq!(liveness.in_flight(), expected);
        }
        for _ in 0..3 {
            assert_eq!(liveness.on_tick(), Tick::Dead { unanswered: 4 });
        }
        liveness.on_pong();
        assert_eq!(liveness.on_tick(), Tick::Ping);
    }

    #[test]
    fn any_pong_resets_the_count() {
        let mut liveness = Liveness::new(4);
        for _ in 0..3 {
            assert_eq!(liveness.on_tick(), Tick::Ping);
        }
        liveness.on_pong();
        assert_eq!(liveness.in_flight(), 0);
        for _ in 0..4 {
            assert_eq!(liveness.on_tick(), Tick::Ping);
        }
        assert_eq!(liveness.on_tick(), Tick::Dead { unanswered: 4 });
    }

    #[test]
    fn observe_resets_only_on_ping() {
        let mut liveness = Liveness::new(4);
        liveness.on_tick();
        liveness.on_tick();
        liveness.observe(&Message::TextMessage(Default::default()));
        liveness.observe(&Message::UserState(Default::default()));
        assert_eq!(liveness.in_flight(), 2);
        liveness.observe(&Message::Ping(build_ping_message(7, &PingStats::default())));
        assert_eq!(liveness.in_flight(), 0);
    }

    #[test]
    fn zero_disables_the_check() {
        let mut liveness = Liveness::new(0);
        for _ in 0..1_000 {
            assert_eq!(liveness.on_tick(), Tick::Ping);
        }
        assert_eq!(liveness.in_flight(), 1_000);
        liveness.in_flight = u32::MAX;
        assert_eq!(liveness.on_tick(), Tick::Ping);
        assert_eq!(liveness.in_flight(), u32::MAX);
    }

    /// The time since `start`, on the paused test clock.
    fn since(start: Instant) -> Duration {
        Instant::now() - start
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_first_tick_after_one_interval() {
        let start = Instant::now();
        let mut keepalive = KeepAlive::new(&Timeouts::default());
        assert!(tokio::time::timeout(Duration::ZERO, keepalive.tick()).await.is_err(), "no tick at 0");
        assert!(tokio::time::timeout(Duration::from_millis(4999), keepalive.tick()).await.is_err());
        assert_eq!(keepalive.in_flight(), 0);
        assert_eq!(keepalive.tick().await, Tick::Ping);
        assert_eq!(since(start), Duration::from_secs(5));
        assert_eq!(keepalive.tick().await, Tick::Ping);
        assert_eq!(since(start), Duration::from_secs(10));
        assert_eq!(keepalive.in_flight(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_delays_missed_ticks() {
        let start = Instant::now();
        let mut keepalive = KeepAlive::new(&Timeouts::default());
        tokio::time::advance(Duration::from_secs(60)).await;
        // One late tick at once, then a full interval: not eleven ticks in a burst.
        assert_eq!(keepalive.tick().await, Tick::Ping);
        assert_eq!(since(start), Duration::from_secs(60));
        keepalive.on_pong();
        assert_eq!(keepalive.tick().await, Tick::Ping);
        assert_eq!(since(start), Duration::from_secs(65));
        assert_eq!(keepalive.in_flight(), 1, "no spurious count");
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_tick_is_cancel_safe() {
        let start = Instant::now();
        let mut keepalive = KeepAlive::new(&Timeouts::default());
        assert!(tokio::time::timeout(Duration::from_secs(2), keepalive.tick()).await.is_err());
        assert_eq!(keepalive.in_flight(), 0);
        assert_eq!(keepalive.tick().await, Tick::Ping);
        assert_eq!(since(start), Duration::from_secs(5), "the original deadline");
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_declares_the_connection_dead_at_the_fifth_tick() {
        let start = Instant::now();
        let mut keepalive = KeepAlive::new(&Timeouts::default());
        for _ in 0..4 {
            assert_eq!(keepalive.tick().await, Tick::Ping);
        }
        assert_eq!(keepalive.tick().await, Tick::Dead { unanswered: 4 });
        assert_eq!(since(start), Duration::from_secs(25));
        keepalive.observe(&Message::Ping(Default::default()));
        assert_eq!(keepalive.tick().await, Tick::Ping);
    }

    #[tokio::test(start_paused = true)]
    async fn zero_ping_interval_ticks_every_millisecond() {
        let start = Instant::now();
        let mut keepalive = KeepAlive::new(&Timeouts::default().with_ping_interval(Duration::ZERO));
        assert_eq!(keepalive.tick().await, Tick::Ping);
        assert_eq!(since(start), Duration::from_millis(1));
        assert_eq!(keepalive.tick().await, Tick::Ping);
        assert_eq!(since(start), Duration::from_millis(2));
    }
}
