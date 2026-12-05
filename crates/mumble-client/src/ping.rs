//! Periodic TCP keepalive/probe ping (PORTING.md §6.1 point 6) — building blocks only.
//!
//! §6.1 point 6 is explicit that the real client fires **both** a UDP-protobuf `Ping` and a TCP
//! `Ping` on every tick, not one or the other. The UDP half doesn't exist until STEP 5 (UDP
//! transport), and the `good`/`late`/`lost`/`resync` counters below are sourced from the OCB2 session
//! state, which doesn't exist until STEP 6 — so wiring an actual concurrent per-tick driver here
//! would either be dual-ping in name only (misleading) or block on work this step doesn't own. What
//! *is* self-contained now — the interval, the stats shape, and the message builder — is provided so
//! STEP 5/6/8 can assemble the real driver without re-deriving this part.

use std::time::Duration;

use tokio::io::AsyncWrite;

use crate::message::{self, Message, MessageError};
use crate::tcp::MessageType;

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

/// Rolling connection-quality counters carried in the TCP `Ping` message (§4.3). All-zero until
/// STEP 6 wires up the real OCB2 session bookkeeping these are sourced from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PingStats {
    pub good: u32,
    pub late: u32,
    pub lost: u32,
    pub resync: u32,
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
}
