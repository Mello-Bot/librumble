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

use crate::message::{self, MessageError};
use crate::tcp::MessageType;

/// `iPingIntervalMsec`'s default (`mumble/src/mumble/Settings.h:487`).
pub const PING_INTERVAL: Duration = Duration::from_millis(5000);

/// `iMaxInFlightTCPPings`'s default (`mumble/src/mumble/Settings.h`): a keep-alive tick that finds this many
/// pings unanswered since the last received `Ping` ends the connection.
pub const MAX_IN_FLIGHT_PINGS: u32 = 4;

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
    use crate::message::{read_message, Message};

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
}
