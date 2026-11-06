//! TCP control-channel wire framing (PORTING.md §4.1) and the message-type-ID table (§4.2).
//!
//! Pre-TLS, transport-agnostic: `read_frame`/`write_frame` operate over any `AsyncRead`/`AsyncWrite`,
//! so this module is testable without sockets and gets wrapped by a `tokio::net::TcpStream` (and,
//! from STEP 4 onward, a TLS stream) by the connection state machine built in later steps.

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Every TCP frame is a 2-byte big-endian type ID + 4-byte big-endian payload length.
const HEADER_LEN: usize = 6;

/// The fork caps incoming payloads at 65535 bytes despite `size` being a wire `u32` field — kept for
/// wire compatibility with the legacy varint-era limit, not a hard protocol requirement. See
/// `libmumble/porting/PORTING.md` §4.1 (read-only reference, not part of this repo).
const MAX_PAYLOAD_LEN: u32 = u16::MAX as u32;

/// A wire type ID outside the known 0..=26 range (§4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownMessageType(pub u16);

/// The wire type ID is the declaration order of `message` blocks in `MumbleTCP.proto`, not an
/// explicit `= N` tag anywhere in the `.proto` source. Hard-coded here per PORTING.md §4.2's
/// recommendation rather than derived from `prost`/`prost-build`, which does not expose descriptor
/// index the way `google::protobuf::Descriptor` does.
///
/// Listed once via this macro, rather than as an enum plus a separately hand-copied `TryFrom<u16>`
/// match: those two used to list every `variant = id` pair independently, one edit away from
/// silently drifting apart.
macro_rules! message_types {
    ($($variant:ident = $id:literal),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[repr(u16)]
        pub enum MessageType {
            $($variant = $id,)+
        }

        impl TryFrom<u16> for MessageType {
            type Error = UnknownMessageType;

            fn try_from(value: u16) -> Result<Self, Self::Error> {
                match value {
                    $($id => Ok(MessageType::$variant),)+
                    other => Err(UnknownMessageType(other)),
                }
            }
        }
    };
}

message_types! {
    Version = 0,
    UdpTunnel = 1,
    Authenticate = 2,
    Ping = 3,
    Reject = 4,
    ServerSync = 5,
    ChannelRemove = 6,
    ChannelState = 7,
    UserRemove = 8,
    UserState = 9,
    BanList = 10,
    TextMessage = 11,
    PermissionDenied = 12,
    Acl = 13,
    QueryUsers = 14,
    CryptSetup = 15,
    ContextActionModify = 16,
    ContextAction = 17,
    UserList = 18,
    VoiceTarget = 19,
    PermissionQuery = 20,
    CodecVersion = 21,
    UserStats = 22,
    RequestBlob = 23,
    ServerConfig = 24,
    SuggestConfig = 25,
    PluginDataTransmission = 26,
}

impl From<MessageType> for u16 {
    fn from(value: MessageType) -> Self {
        value as u16
    }
}

/// One decoded TCP frame: the raw wire type ID (see `MessageType` for the known table) and its
/// payload bytes, not yet parsed as a protobuf message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub type_id: u16,
    pub payload: Bytes,
}

#[derive(Debug)]
pub enum FramingError {
    Io(std::io::Error),
    /// Payload length announced in the header exceeds `MAX_PAYLOAD_LEN`.
    PayloadTooLarge(u32),
}

impl std::fmt::Display for FramingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FramingError::Io(e) => write!(f, "I/O error: {e}"),
            FramingError::PayloadTooLarge(size) => write!(
                f,
                "frame payload of {size} bytes exceeds the {MAX_PAYLOAD_LEN}-byte wire-compatibility cap"
            ),
        }
    }
}

impl std::error::Error for FramingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            FramingError::Io(e) => Some(e),
            FramingError::PayloadTooLarge(_) => None,
        }
    }
}

impl From<std::io::Error> for FramingError {
    fn from(e: std::io::Error) -> Self {
        FramingError::Io(e)
    }
}

/// Reads exactly one frame: a 6-byte header, then `size` payload bytes. Callers wanting to drain a
/// buffer of multiple queued frames (as `Connection::process` does in the fork) simply call this in a
/// loop.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Frame, FramingError> {
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact(&mut header).await?;

    let type_id = u16::from_be_bytes([header[0], header[1]]);
    let size = u32::from_be_bytes([header[2], header[3], header[4], header[5]]);
    if size > MAX_PAYLOAD_LEN {
        return Err(FramingError::PayloadTooLarge(size));
    }

    let mut payload = vec![0u8; size as usize];
    reader.read_exact(&mut payload).await?;

    Ok(Frame { type_id, payload: Bytes::from(payload) })
}

/// Writes one frame: 6-byte header (big-endian type ID + big-endian payload length) followed by the
/// payload bytes verbatim.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    type_id: u16,
    payload: &[u8],
) -> Result<(), FramingError> {
    let mut header = [0u8; HEADER_LEN];
    header[0..2].copy_from_slice(&type_id.to_be_bytes());
    header[2..6].copy_from_slice(&(payload.len() as u32).to_be_bytes());

    writer.write_all(&header).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn write_frame_encodes_big_endian_header() {
        let mut buf: Vec<u8> = Vec::new();
        write_frame(&mut buf, 7, b"hello").await.unwrap();

        assert_eq!(&buf[0..2], 7u16.to_be_bytes().as_slice());
        assert_eq!(&buf[2..6], 5u32.to_be_bytes().as_slice());
        assert_eq!(&buf[6..], b"hello".as_slice());
    }

    #[tokio::test]
    async fn read_frame_round_trips_write_frame() {
        let mut buf: Vec<u8> = Vec::new();
        write_frame(&mut buf, MessageType::TextMessage.into(), b"hi there").await.unwrap();

        let mut cursor: &[u8] = &buf;
        let frame = read_frame(&mut cursor).await.unwrap();

        assert_eq!(frame.type_id, MessageType::TextMessage as u16);
        assert_eq!(frame.payload.as_ref(), b"hi there".as_slice());
    }

    #[tokio::test]
    async fn read_frame_drains_multiple_queued_frames() {
        let mut buf: Vec<u8> = Vec::new();
        write_frame(&mut buf, 1, b"a").await.unwrap();
        write_frame(&mut buf, 2, b"bb").await.unwrap();

        let mut cursor: &[u8] = &buf;

        let first = read_frame(&mut cursor).await.unwrap();
        assert_eq!(first.type_id, 1);
        assert_eq!(first.payload.as_ref(), b"a".as_slice());

        let second = read_frame(&mut cursor).await.unwrap();
        assert_eq!(second.type_id, 2);
        assert_eq!(second.payload.as_ref(), b"bb".as_slice());
    }

    #[tokio::test]
    async fn read_frame_rejects_oversized_payload() {
        let mut header: Vec<u8> = Vec::new();
        header.extend_from_slice(&0u16.to_be_bytes());
        header.extend_from_slice(&(MAX_PAYLOAD_LEN + 1).to_be_bytes());

        let mut cursor: &[u8] = &header;
        let err = read_frame(&mut cursor).await.unwrap_err();

        assert!(matches!(err, FramingError::PayloadTooLarge(size) if size == MAX_PAYLOAD_LEN + 1));
    }

    #[tokio::test]
    async fn read_frame_reports_truncated_header_as_io_error() {
        let mut cursor: &[u8] = &[0u8, 1, 0];
        let err = read_frame(&mut cursor).await.unwrap_err();

        assert!(matches!(err, FramingError::Io(_)));
    }

    #[test]
    fn message_type_round_trips_known_ids() {
        for (id, expected) in [
            (0u16, MessageType::Version),
            (1, MessageType::UdpTunnel),
            (13, MessageType::Acl),
            (26, MessageType::PluginDataTransmission),
        ] {
            assert_eq!(MessageType::try_from(id).unwrap(), expected);
            assert_eq!(u16::from(expected), id);
        }
    }

    #[test]
    fn message_type_rejects_unknown_id() {
        assert_eq!(MessageType::try_from(27), Err(UnknownMessageType(27)));
    }
}
