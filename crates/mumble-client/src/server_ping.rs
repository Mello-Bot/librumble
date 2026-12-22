//! Asking a server for its users and latency without connecting to it.
//!
//! A Mumble server answers a small UDP request on its voice port with its version, its users and its limits. Nobody
//! logs in. The answer carries the request's timestamp back, so the client can measure the time in between.
//!
//! The library opens no socket: [`request_datagrams`] makes the datagrams to send, [`ServerInfo::parse`] reads one that
//! came back. Three things are the caller's:
//!
//! - **The timestamp.** Anyone can send a datagram with a false sender address. A timestamp that a third party cannot
//!   guess, such as the clock mixed with a random number, tells a real answer from a made-up one.
//! - **The sender.** Accept answers only from the address that was asked, for example with a connected socket.
//! - **Silence.** An administrator can turn the answer off (`allowping`), so no answer does not mean the server is down.
//!
//! # Example
//!
//! ```
//! use mumble_client::server_ping::{request_datagrams, ServerInfo};
//!
//! let timestamp = 0x1234_5678;
//! for datagram in request_datagrams(timestamp) {
//!     // send `datagram` to the server's voice port
//!     assert!(datagram.len() < 32);
//! }
//!
//! // Anything that is not an answer is `None`.
//! assert_eq!(ServerInfo::parse(b"something else"), None);
//! ```

use prost::Message as _;

use crate::handshake::from_legacy_version;
use crate::udp::UdpMessageType;

/// The size of an answer in the form used before Mumble 1.5: five 32-bit fields and the 64-bit timestamp.
const LEGACY_ANSWER_LEN: usize = 24;

/// What a server says about itself to someone who is not connected.
///
/// Every value comes from the network unchecked: a server may claim any number of users.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerInfo {
    /// The timestamp of the request this answers.
    pub timestamp: u64,
    /// The server's version, packed like [`pack_version_v2`](crate::handshake::pack_version_v2).
    pub version: u64,
    /// Users connected now.
    pub users: u32,
    /// The most users the server admits.
    pub max_users: u32,
    /// The most bandwidth one user may use, in bits per second.
    pub max_bandwidth: u32,
}

/// The datagrams that ask a server about itself.
///
/// There are two because the form changed in Mumble 1.5 and the server's version is not known yet: an older server
/// understands only the first, a future one may understand only the second. Mumble 1.5 answers both. Send both, as the
/// official client does.
pub fn request_datagrams(timestamp: u64) -> [Vec<u8>; 2] {
    // Four zero bytes, where the server puts its version, then the timestamp. No server reads the timestamp, so its
    // byte order is only between this function and `parse_legacy`.
    let mut legacy = vec![0; 4];
    legacy.extend_from_slice(&timestamp.to_le_bytes());

    let ping = mumble_proto::udp::Ping { timestamp, request_extended_information: true, ..Default::default() };
    let mut current = vec![UdpMessageType::Ping as u8];
    current.extend_from_slice(&ping.encode_to_vec());

    [legacy, current]
}

impl ServerInfo {
    /// Reads the answer to one of [`request_datagrams`], in either form.
    ///
    /// Returns `None` for anything else, including the plain ping of a voice connection.
    pub fn parse(datagram: &[u8]) -> Option<Self> {
        match datagram.split_first() {
            // The old form starts with the high byte of the major version, which is 0 for every version it can name.
            Some((&tag, payload)) if tag == UdpMessageType::Ping as u8 => Self::parse_current(payload),
            _ => Self::parse_legacy(datagram),
        }
    }

    fn parse_current(payload: &[u8]) -> Option<Self> {
        let ping = mumble_proto::udp::Ping::decode(payload).ok()?;
        // Only an answer with the additional information names a version; proto3 reads an absent one as 0.
        (ping.server_version_v2 != 0).then_some(Self {
            timestamp: ping.timestamp,
            version: ping.server_version_v2,
            users: ping.user_count,
            max_users: ping.max_user_count,
            max_bandwidth: ping.max_bandwidth_per_user,
        })
    }

    fn parse_legacy(datagram: &[u8]) -> Option<Self> {
        let datagram: &[u8; LEGACY_ANSWER_LEN] = datagram.try_into().ok()?;
        let (version, rest) = datagram.split_first_chunk::<4>()?;
        let (timestamp, rest) = rest.split_first_chunk::<8>()?;
        let (users, rest) = rest.split_first_chunk::<4>()?;
        let (max_users, rest) = rest.split_first_chunk::<4>()?;
        let (max_bandwidth, _) = rest.split_first_chunk::<4>()?;
        let version = u32::from_be_bytes(*version);
        (version != 0).then(|| Self {
            timestamp: u64::from_le_bytes(*timestamp),
            version: from_legacy_version(version),
            users: u32::from_be_bytes(*users),
            max_users: u32::from_be_bytes(*max_users),
            max_bandwidth: u32::from_be_bytes(*max_bandwidth),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::pack_version_v2;

    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    // Recorded from the official server 1.5.517 on 2026-12-22, for the timestamp 12345. The old one was asked with a
    // big-endian timestamp.
    const LEGACY_ANSWER: &str = "000105ff0000000000003039000000000000000a000883b0";
    const CURRENT_ANSWER: &str = "0108b9601880809490d08040280a30b08722";

    #[test]
    fn requests_have_the_form_servers_expect() {
        let [legacy, current] = request_datagrams(12345);
        assert_eq!(legacy, bytes("000000003930000000000000"));
        assert_eq!(current, bytes("0108b9601001"));
    }

    #[test]
    fn the_answers_of_a_real_server_are_read() {
        let legacy = ServerInfo::parse(&bytes(LEGACY_ANSWER)).unwrap();
        // The old form cannot name a patch above 255.
        assert_eq!(legacy.version, pack_version_v2(1, 5, 255));
        assert_eq!(legacy.timestamp.swap_bytes(), 12345);
        let current = ServerInfo::parse(&bytes(CURRENT_ANSWER)).unwrap();
        assert_eq!(current.version, pack_version_v2(1, 5, 517));
        assert_eq!(current.timestamp, 12345);
        for info in [legacy, current] {
            assert_eq!((info.users, info.max_users, info.max_bandwidth), (0, 10, 558_000));
        }
    }

    #[test]
    fn a_timestamp_survives_the_old_form() {
        let [request, _] = request_datagrams(u64::MAX - 7);
        // The server writes its version over the zeros and appends the rest.
        let mut answer = vec![0, 1, 4, 0];
        answer.extend_from_slice(&request[4..]);
        answer.extend_from_slice(&[0, 0, 0, 3, 0, 0, 0, 9, 0, 0, 0, 1]);
        let info = ServerInfo::parse(&answer).unwrap();
        assert_eq!((info.timestamp, info.users, info.max_users), (u64::MAX - 7, 3, 9));
    }

    #[test]
    fn a_shortened_or_foreign_datagram_never_panics() {
        for answer in [bytes(LEGACY_ANSWER), bytes(CURRENT_ANSWER)] {
            for len in 0..answer.len() {
                // A shortened protobuf may still decode; it must only never panic.
                let _ = ServerInfo::parse(&answer[..len]);
            }
        }
        assert_eq!(ServerInfo::parse(&[]), None);
        assert_eq!(ServerInfo::parse(&[0; 24]), None);
        assert_eq!(ServerInfo::parse(&[0xFF; 1500]), None);
        assert_eq!(ServerInfo::parse(&[1, 0xFF, 0xFF, 0xFF]), None);
        let mut longer = bytes(LEGACY_ANSWER);
        longer.push(0);
        assert_eq!(ServerInfo::parse(&longer), None);
    }

    #[test]
    fn requests_and_plain_pings_are_not_answers() {
        for datagram in request_datagrams(12345) {
            assert_eq!(ServerInfo::parse(&datagram), None);
        }
    }
}
