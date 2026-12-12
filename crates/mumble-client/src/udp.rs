//! The current (≥ Mumble 1.5) protobuf UDP voice/ping format (PORTING.md §5.1). The legacy pre-1.5 varint
//! format (§5.2) lives in `legacy`, gated by the `legacy-udp` feature. When voice goes over UDP and when
//! through the TCP tunnel is decided by [`crate::transport::TransportPolicy`].
//!
//! This format is used both on a real UDP socket (after OCB2 decryption — deferred to STEP 6, §7) and
//! inside a TCP `UDPTunnel` message's payload (§4.2 ID 1) — both cases carry the exact same
//! 1-byte-type + protobuf-message encoding (§5.1's `udp::NetHeader`), so this module doesn't need to
//! know which transport a given buffer came from.

use bytes::{BufMut, Bytes, BytesMut};
use prost::Message as _;

pub(crate) mod borrowed;
#[cfg(feature = "legacy-udp")]
pub mod legacy;

/// The 1-byte type tag prefixing every protobuf-format UDP payload (§5.1): `0 = Audio`, `1 = Ping`,
/// matching `MumbleUDP.proto`'s declaration order.
///
/// Exhaustive on purpose: a new UDP message kind needs the consumer to act, so the compiler shows every `match`
/// that needs a new arm.
///
/// Exhaustive on purpose: a new UDP message type needs the consumer to act, so the compiler shows every `match`
/// that needs a new arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum UdpMessageType {
    Audio = 0,
    Ping = 1,
}

/// A type byte outside the known 0..=1 range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownUdpMessageType(pub u8);

impl TryFrom<u8> for UdpMessageType {
    type Error = UnknownUdpMessageType;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(UdpMessageType::Audio),
            1 => Ok(UdpMessageType::Ping),
            other => Err(UnknownUdpMessageType(other)),
        }
    }
}

/// A decoded protobuf-format UDP payload.
#[derive(Debug, Clone, PartialEq)]
pub enum UdpMessage {
    Audio(mumble_proto::udp::Audio),
    Ping(mumble_proto::udp::Ping),
}

#[derive(Debug)]
#[non_exhaustive]
pub enum UdpDecodeError {
    /// The payload was empty (no type byte to read).
    Empty,
    UnknownType(UnknownUdpMessageType),
    Decode(prost::DecodeError),
}

impl std::fmt::Display for UdpDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UdpDecodeError::Empty => write!(f, "empty UDP payload (no type byte)"),
            UdpDecodeError::UnknownType(UnknownUdpMessageType(id)) => write!(f, "unknown UDP message type byte {id}"),
            UdpDecodeError::Decode(e) => write!(f, "failed to decode UDP message payload: {e}"),
        }
    }
}

impl std::error::Error for UdpDecodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            UdpDecodeError::Decode(e) => Some(e),
            UdpDecodeError::Empty | UdpDecodeError::UnknownType(_) => None,
        }
    }
}

impl From<prost::DecodeError> for UdpDecodeError {
    fn from(e: prost::DecodeError) -> Self {
        UdpDecodeError::Decode(e)
    }
}

/// Decodes one whole protobuf-format UDP payload (a full UDP datagram, or a `UDPTunnel` TCP message's
/// payload): the first byte is the type tag, the rest is the protobuf-encoded message.
pub fn decode(payload: &[u8]) -> Result<UdpMessage, UdpDecodeError> {
    let (&type_byte, rest) = payload.split_first().ok_or(UdpDecodeError::Empty)?;

    Ok(match UdpMessageType::try_from(type_byte).map_err(UdpDecodeError::UnknownType)? {
        UdpMessageType::Audio => UdpMessage::Audio(mumble_proto::udp::Audio::decode(rest)?),
        UdpMessageType::Ping => UdpMessage::Ping(mumble_proto::udp::Ping::decode(rest)?),
    })
}

/// Encodes `message` into one whole protobuf-format UDP payload: type byte + protobuf bytes.
pub fn encode(message: &UdpMessage) -> Bytes {
    match message {
        UdpMessage::Audio(audio) => encode_typed(UdpMessageType::Audio, audio),
        UdpMessage::Ping(ping) => encode_typed(UdpMessageType::Ping, ping),
    }
}

/// Appends the whole protobuf-format UDP payload of `message` (type byte + protobuf bytes) to `out`.
///
/// The bytes appended are exactly those of [`encode`]. Nothing else in `out` is touched, so a caller
/// that reuses one buffer for every packet gets no allocation once the buffer has grown to the largest
/// packet.
pub fn encode_into(message: &UdpMessage, out: &mut BytesMut) {
    match message {
        UdpMessage::Audio(audio) => encode_typed_into(UdpMessageType::Audio, audio, out),
        UdpMessage::Ping(ping) => encode_typed_into(UdpMessageType::Ping, ping, out),
    }
}

fn encode_typed_into<M: prost::Message>(type_id: UdpMessageType, message: &M, out: &mut BytesMut) {
    out.reserve(1 + message.encoded_len());
    write_typed(type_id, message, out);
}

/// The length of the whole payload of `message` (type byte + protobuf bytes).
pub(crate) fn encoded_len(message: &UdpMessage) -> usize {
    1 + match message {
        UdpMessage::Audio(audio) => audio.encoded_len(),
        UdpMessage::Ping(ping) => ping.encoded_len(),
    }
}

/// Writes the whole payload of `message` to `out`, which grows only if it has less than
/// [`encoded_len`] bytes of room (a `Vec<u8>` or `BytesMut` with that much spare capacity never
/// reallocates).
pub(crate) fn write_into(message: &UdpMessage, out: &mut impl BufMut) {
    match message {
        UdpMessage::Audio(audio) => write_typed(UdpMessageType::Audio, audio, out),
        UdpMessage::Ping(ping) => write_typed(UdpMessageType::Ping, ping, out),
    }
}

fn write_typed<M: prost::Message>(type_id: UdpMessageType, message: &M, out: &mut impl BufMut) {
    out.put_u8(type_id as u8);
    // Both buffers used here grow on demand, so encoding cannot run out of space.
    message.encode(out).expect("the buffer grows on demand, so encoding cannot run out of space");
}

/// Writes the type byte and `message`'s protobuf encoding into one buffer directly (`Message::encode`
/// appends into an existing `BufMut`), rather than encoding into its own `Vec` first and copying that
/// into a second buffer alongside the type byte -- one allocation instead of two per outgoing datagram.
fn encode_typed<M: prost::Message>(type_id: UdpMessageType, message: &M) -> Bytes {
    let mut out = Vec::with_capacity(1 + message.encoded_len());
    out.push(type_id as u8);
    message.encode(&mut out).expect("Vec<u8> never fails to grow when used as a BufMut");
    Bytes::from(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_into_matches_encode() {
        let messages = [
            UdpMessage::Ping(mumble_proto::udp::Ping { timestamp: 42, ..Default::default() }),
            UdpMessage::Audio(mumble_proto::udp::Audio {
                header: Some(mumble_proto::udp::audio::Header::Target(3)),
                frame_number: 9,
                opus_data: vec![1, 2, 3, 4],
                is_terminator: true,
                ..Default::default()
            }),
        ];
        for message in &messages {
            let mut out = BytesMut::new();
            encode_into(message, &mut out);
            assert_eq!(out.as_ref(), encode(message).as_ref());
        }
    }

    #[test]
    fn encode_into_appends_after_existing_bytes() {
        let message = UdpMessage::Ping(mumble_proto::udp::Ping { timestamp: 7, ..Default::default() });
        let mut out = BytesMut::from(&b"keep"[..]);
        encode_into(&message, &mut out);
        assert_eq!(&out[..4], b"keep");
        assert_eq!(&out[4..], encode(&message).as_ref());
    }

    #[test]
    fn ping_round_trips_through_encode_decode() {
        let ping = mumble_proto::udp::Ping { timestamp: 42, ..Default::default() };
        let encoded = encode(&UdpMessage::Ping(ping));

        assert_eq!(encoded[0], UdpMessageType::Ping as u8);
        assert_eq!(decode(&encoded).unwrap(), UdpMessage::Ping(ping));
    }

    #[test]
    fn audio_round_trips_through_encode_decode() {
        let audio = mumble_proto::udp::Audio {
            header: Some(mumble_proto::udp::audio::Header::Target(0)),
            sender_session: 7,
            frame_number: 100,
            opus_data: vec![1, 2, 3],
            ..Default::default()
        };
        let encoded = encode(&UdpMessage::Audio(audio.clone()));

        assert_eq!(encoded[0], UdpMessageType::Audio as u8);
        assert_eq!(decode(&encoded).unwrap(), UdpMessage::Audio(audio));
    }

    #[test]
    fn decode_rejects_empty_payload() {
        assert!(matches!(decode(&[]), Err(UdpDecodeError::Empty)));
    }

    #[test]
    fn decode_rejects_unknown_type_byte() {
        let err = decode(&[2, 0, 0]).unwrap_err();
        assert!(matches!(err, UdpDecodeError::UnknownType(UnknownUdpMessageType(2))));
    }
}
