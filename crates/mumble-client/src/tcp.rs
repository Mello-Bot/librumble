//! TCP control-channel wire framing (PORTING.md §4.1) and the message-type-ID table (§4.2).
//!
//! Transport-agnostic: `read_frame`/`write_frame` operate over any `AsyncRead`/`AsyncWrite`, so this
//! module is testable without sockets and is wrapped by a `tokio::net::TcpStream` or a TLS stream by
//! the connection state machine.
//!
//! # Frame size limits
//!
//! The largest payload upstream Mumble sends or accepts is [`PROTOCOL_MAX_PAYLOAD_LEN`] (`0x7fffff`, in
//! both directions). [`read_frame`] and [`write_frame`] use it. An application that wants a tighter
//! incoming bound for a process with many connections picks a [`FrameLimit`] and hands it to
//! `connection::ConnectionOptions`; a frame whose header announces more is refused before its payload
//! is buffered.
//!
//! # Buffered reading
//!
//! [`read_frame`] reads exactly one frame and hands the bare stream back, so a future dropped half-way
//! loses the bytes it had consumed. The connection types read through a crate-private `FrameReader` instead, which
//! owns a buffer: its only `.await` is a cancel-safe `read_buf`, so a dropped future loses nothing.

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

/// Every TCP frame is a 2-byte big-endian type ID + 4-byte big-endian payload length.
pub(crate) const HEADER_LEN: usize = 6;

/// Largest frame payload upstream Mumble sends or accepts: `0x7fffff` bytes (8 MiB - 1), checked in both
/// directions by the `Connection` class shared by the upstream client and server.
pub const PROTOCOL_MAX_PAYLOAD_LEN: u32 = 0x7f_ffff;

/// Bytes requested from the transport per read while no frame header is buffered.
const READ_CHUNK: usize = 8 * 1024;

/// Payloads up to this size are copied out of the read buffer, so small frames never pin it. A larger
/// payload is split off without a copy and the buffer is replaced.
const COPY_OUT_MAX: usize = 64 * 1024;

/// An incoming payload limit outside `FrameLimit::MIN..=PROTOCOL_MAX_PAYLOAD_LEN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameLimitError {
    /// The rejected value.
    pub requested: u32,
}

impl std::fmt::Display for FrameLimitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "frame limit of {} bytes is outside {}..={} bytes",
            self.requested,
            FrameLimit::MIN.0,
            PROTOCOL_MAX_PAYLOAD_LEN
        )
    }
}

impl std::error::Error for FrameLimitError {}

/// The largest incoming frame payload a connection accepts.
///
/// The default and the ceiling is [`PROTOCOL_MAX_PAYLOAD_LEN`]; the floor is [`FrameLimit::MIN`] (64 KiB),
/// below which real servers' handshakes could fail. A frame whose header announces more than the limit
/// ends the read with [`FramingError::PayloadTooLarge`] before its payload is buffered.
///
/// An application that lowers the limit loses the connection when a server relays something larger,
/// such as another user's image message (up to the announced `image_message_length`) or a texture. The
/// limit is not derived from the server's announced text limits, which are counted in UTF-16 code units
/// and say nothing about frame sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameLimit(u32);

impl FrameLimit {
    /// 64 KiB: the smallest accepted limit.
    pub const MIN: FrameLimit = FrameLimit(64 * 1024);

    /// [`PROTOCOL_MAX_PAYLOAD_LEN`]: every frame an upstream peer can send fits.
    pub const PROTOCOL_MAX: FrameLimit = FrameLimit(PROTOCOL_MAX_PAYLOAD_LEN);

    /// Builds a limit of `max_payload_len` bytes.
    ///
    /// # Errors
    ///
    /// [`FrameLimitError`] when the value is below [`FrameLimit::MIN`] or above
    /// [`PROTOCOL_MAX_PAYLOAD_LEN`].
    pub const fn new(max_payload_len: u32) -> Result<Self, FrameLimitError> {
        if max_payload_len < Self::MIN.0 || max_payload_len > PROTOCOL_MAX_PAYLOAD_LEN {
            Err(FrameLimitError { requested: max_payload_len })
        } else {
            Ok(FrameLimit(max_payload_len))
        }
    }

    /// The limit in bytes.
    pub const fn max_payload_len(self) -> u32 {
        self.0
    }
}

impl Default for FrameLimit {
    fn default() -> Self {
        Self::PROTOCOL_MAX
    }
}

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
#[non_exhaustive]
pub enum FramingError {
    Io(std::io::Error),
    /// The payload length announced in an incoming header exceeds the frame limit, or an outgoing
    /// payload exceeds [`PROTOCOL_MAX_PAYLOAD_LEN`].
    PayloadTooLarge(u32),
}

impl std::fmt::Display for FramingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FramingError::Io(e) => write!(f, "I/O error: {e}"),
            FramingError::PayloadTooLarge(size) => write!(f, "frame payload of {size} bytes exceeds the frame limit"),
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

/// An outgoing payload larger than [`PROTOCOL_MAX_PAYLOAD_LEN`]; nothing was encoded or written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PayloadTooLarge {
    /// Size of the refused payload in bytes.
    pub(crate) length: usize,
}

impl From<PayloadTooLarge> for FramingError {
    fn from(e: PayloadTooLarge) -> Self {
        FramingError::PayloadTooLarge(u32::try_from(e.length).unwrap_or(u32::MAX))
    }
}

/// Checks an outgoing payload size against the protocol maximum (upstream `messageToNetwork` refuses
/// anything larger).
pub(crate) fn check_outgoing_len(length: usize) -> Result<(), PayloadTooLarge> {
    if length > PROTOCOL_MAX_PAYLOAD_LEN as usize {
        Err(PayloadTooLarge { length })
    } else {
        Ok(())
    }
}

/// Reads exactly one frame: a 6-byte header, then `size` payload bytes. Callers wanting to drain a
/// buffer of multiple queued frames (as `Connection::process` does in the fork) simply call this in a
/// loop.
///
/// The payload limit is [`PROTOCOL_MAX_PAYLOAD_LEN`]; the payload buffer grows as bytes arrive, so a
/// header announcing a large frame allocates nothing up front. Reads exactly the frame and nothing
/// more, which makes it fit for a bare stream that is handed on afterwards, but it is **not
/// cancel-safe**: a future dropped half-way has consumed bytes that are gone. Use
/// `connection::Connection`, which reads through a buffer, where the read is raced against other events.
///
/// This function is for a peer that hands the stream on, a server, or a test fake; a client reads through
/// `connection::Connection`. It does **not** wipe what it reads: the payload grows in an ordinary `Vec` (and a
/// partial read goes through tokio's probe buffer), so a `CryptSetup` read here leaves key bytes in freed memory.
/// `Connection` reads through a frame reader that wipes them.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Frame, FramingError> {
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact(&mut header).await?;

    let type_id = u16::from_be_bytes([header[0], header[1]]);
    let size = u32::from_be_bytes([header[2], header[3], header[4], header[5]]);
    if size > PROTOCOL_MAX_PAYLOAD_LEN {
        return Err(FramingError::PayloadTooLarge(size));
    }

    let size = size as usize;
    let mut payload = Vec::with_capacity(size.min(COPY_OUT_MAX));
    (&mut *reader).take(size as u64).read_to_end(&mut payload).await?;
    if payload.len() != size {
        return Err(FramingError::Io(std::io::ErrorKind::UnexpectedEof.into()));
    }

    Ok(Frame { type_id, payload: Bytes::from(payload) })
}

/// Writes one frame: 6-byte header (big-endian type ID + big-endian payload length) followed by the
/// payload bytes verbatim.
///
/// Like [`read_frame`], this is for a peer that hands the stream on, a server, or a test fake; a client sends
/// through `connection::Connection`.
///
/// # Errors
///
/// [`FramingError::PayloadTooLarge`], with nothing written, when the payload is larger than
/// [`PROTOCOL_MAX_PAYLOAD_LEN`] (upstream refuses to send such a frame as well).
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    type_id: u16,
    payload: &[u8],
) -> Result<(), FramingError> {
    check_outgoing_len(payload.len())?;

    let mut header = [0u8; HEADER_LEN];
    header[0..2].copy_from_slice(&type_id.to_be_bytes());
    // The length was checked against the protocol maximum above, which fits a `u32`.
    header[2..6].copy_from_slice(&(payload.len() as u32).to_be_bytes());

    writer.write_all(&header).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;

    Ok(())
}

/// A cancel-safe, buffered frame reader that enforces a [`FrameLimit`] as soon as a header is buffered.
///
/// The only `.await` in [`FrameReader::read_frame`] is `AsyncReadExt::read_buf`, which is cancel-safe,
/// and decoding ([`FrameReader::try_decode`]) is synchronous and consumes whole frames only. A future
/// dropped at any point therefore loses no byte: what was read stays in the buffer for the next call.
///
/// # Memory
///
/// While no header is buffered the reader asks the transport for 8 KiB at a time. Once a header has
/// passed the limit, it reserves exactly the rest of that frame once, so the buffer never doubles its
/// way past the limit. A payload up to 64 KiB is copied out, so small frames (voice tunnel packets,
/// state updates) never pin the read buffer; a larger one is split off without a copy and the buffer
/// is replaced, so the big allocation is owned by that payload alone. The peak per connection is about
/// the limit plus the header and one read.
///
/// # Key material
///
/// A `CryptSetup` frame carries the voice key. Its payload is copied into a buffer that wipes itself when the last
/// handle of the returned `Bytes` drops, the bytes it occupied in the read buffer are overwritten before they are
/// consumed, and the read buffer is never grown (moved, or slid within its allocation) while such a frame is only
/// partly buffered. What stays outside this reader's reach is listed at [`SecretCryptSetup`](crate::message::SecretCryptSetup).
///
/// # End of stream
///
/// [`FrameReader::read_frame`] returns `Ok(None)` when the transport ends cleanly between two frames,
/// and `Err(Io(UnexpectedEof))` when it ends inside one. Transport errors pass through unchanged,
/// including the `UnexpectedEof` a TLS stream reports when the peer closes the TCP connection without a
/// `close_notify` (what a Mumble server does when it kicks or times out a client), which can happen
/// at a frame boundary. Callers map both shapes to "the connection ended".
#[derive(Debug)]
pub(crate) struct FrameReader {
    buf: BytesMut,
    limit: FrameLimit,
}

impl FrameReader {
    pub(crate) fn new(limit: FrameLimit) -> Self {
        Self { buf: BytesMut::with_capacity(READ_CHUNK), limit }
    }

    pub(crate) fn limit(&self) -> FrameLimit {
        self.limit
    }

    /// Changes the limit; it applies to the next decode, including a frame that is partly buffered.
    pub(crate) fn set_limit(&mut self, limit: FrameLimit) {
        self.limit = limit;
    }

    /// Number of bytes read from the transport but not yet returned as a frame.
    pub(crate) fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Splits one whole frame off the front of the buffer, if it is there.
    ///
    /// The limit is checked as soon as the 6-byte header is buffered; an over-limit header leaves the
    /// buffer untouched, so the error repeats on every call.
    pub(crate) fn try_decode(&mut self) -> Result<Option<Frame>, FramingError> {
        let Some((type_id, size)) = self.peek_header() else {
            return Ok(None);
        };
        if size > self.limit.0 {
            return Err(FramingError::PayloadTooLarge(size));
        }
        let size = size as usize;
        if self.buf.len() < HEADER_LEN + size {
            return Ok(None);
        }

        self.buf.advance(HEADER_LEN);
        let payload = if type_id == u16::from(MessageType::CryptSetup) {
            // The payload carries the voice key: copy it into a buffer that never grows and wipes itself when
            // its last `Bytes` handle drops, then overwrite the read buffer's copy before it is consumed.
            let mut secret = Zeroizing::new(Vec::with_capacity(size));
            secret.extend_from_slice(&self.buf[..size]);
            self.buf[..size].zeroize();
            self.buf.advance(size);
            Bytes::from_owner(secret)
        } else if size <= COPY_OUT_MAX {
            let payload = Bytes::copy_from_slice(&self.buf[..size]);
            self.buf.advance(size);
            payload
        } else {
            let payload = self.buf.split_to(size).freeze();
            // The remainder still shares the payload's allocation: move it into a fresh buffer so the
            // large allocation is released together with the payload. What follows a large frame can be the
            // start of a `CryptSetup`, so the remainder is zeroed once it is copied.
            let mut rest = std::mem::take(&mut self.buf);
            let mut fresh = BytesMut::with_capacity(READ_CHUNK.max(rest.len()));
            fresh.extend_from_slice(&rest);
            rest[..].zeroize();
            self.buf = fresh;
            payload
        };
        Ok(Some(Frame { type_id, payload }))
    }

    /// Makes room for `additional` more bytes the way [`BytesMut::reserve`] does, except that a buffer that has to
    /// move is replaced and the old one is zeroed first.
    ///
    /// Used while a partial `CryptSetup` frame sits at the front of the buffer: `BytesMut::reserve` would either
    /// free the old allocation with the partial key in it, or slide the bytes to the front of the same allocation
    /// and leave the source bytes in its spare capacity. A partial `CryptSetup` can only be at the front (a frame
    /// behind it would mean the front one is complete), so checking the buffered header is enough.
    fn grow_wiping(&mut self, additional: usize) {
        if self.buf.capacity() - self.buf.len() >= additional {
            return;
        }
        let mut grown = BytesMut::with_capacity(self.buf.len() + additional);
        grown.extend_from_slice(&self.buf);
        self.buf[..].zeroize();
        self.buf = grown;
    }

    /// The header at the front of the buffer, once all 6 bytes are there.
    fn peek_header(&self) -> Option<(u16, u32)> {
        let header = self.buf.get(..HEADER_LEN)?;
        Some((
            u16::from_be_bytes([header[0], header[1]]),
            u32::from_be_bytes([header[2], header[3], header[4], header[5]]),
        ))
    }

    /// Reads the next frame, or `Ok(None)` when the transport ended cleanly between frames.
    ///
    /// Cancel-safe: see the type docs.
    pub(crate) async fn read_frame<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<Frame>, FramingError> {
        loop {
            if let Some(frame) = self.try_decode()? {
                return Ok(Some(frame));
            }
            match self.peek_header() {
                // `try_decode` has validated the size against the limit, so this reserve is bounded.
                Some((type_id, size)) => {
                    let additional = HEADER_LEN + size as usize - self.buf.len();
                    if type_id == u16::from(MessageType::CryptSetup) {
                        self.grow_wiping(additional);
                    } else {
                        self.buf.reserve(additional);
                    }
                }
                None => self.buf.reserve(READ_CHUNK),
            }
            if reader.read_buf(&mut self.buf).await? == 0 {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(FramingError::Io(std::io::ErrorKind::UnexpectedEof.into()))
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::io;
    use std::pin::{pin, Pin};
    use std::task::{Context, Poll, Waker};

    use tokio::io::ReadBuf;

    use super::*;

    /// How a [`Trickle`] ends once its data is exhausted.
    enum End {
        Eof,
        Error(io::ErrorKind),
        /// Never ends: `Pending` forever (without waking).
        Stall,
    }

    /// An `AsyncRead` that yields one byte per successful poll and returns `Pending` (after waking)
    /// between bytes, so every byte boundary is a point where a future can be dropped. Records the
    /// largest spare capacity a reader offered and the bytes delivered, to bound buffer growth.
    struct Trickle {
        data: Vec<u8>,
        pos: usize,
        pending_next: bool,
        end: End,
    }

    impl Trickle {
        fn new(data: Vec<u8>, end: End) -> Self {
            Self { data, pos: 0, pending_next: false, end }
        }
    }

    impl AsyncRead for Trickle {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            if self.pos >= self.data.len() {
                return match self.end {
                    End::Eof => Poll::Ready(Ok(())),
                    End::Error(kind) => Poll::Ready(Err(kind.into())),
                    End::Stall => Poll::Pending,
                };
            }
            if std::mem::replace(&mut self.pending_next, true) {
                self.pending_next = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let byte = self.data[self.pos];
            self.pos += 1;
            buf.put_slice(&[byte]);
            Poll::Ready(Ok(()))
        }
    }

    /// Serves `data` in full-size reads like a cursor, and records the peak capacity the reader's buffer
    /// can have had (`delivered + spare capacity offered`) and the largest spare capacity offered.
    struct Probe<'a> {
        data: &'a [u8],
        delivered: usize,
        peak_capacity: usize,
        peak_request: usize,
        chunk: usize,
    }

    impl<'a> Probe<'a> {
        fn new(data: &'a [u8], chunk: usize) -> Self {
            Self { data, delivered: 0, peak_capacity: 0, peak_request: 0, chunk }
        }
    }

    impl AsyncRead for Probe<'_> {
        fn poll_read(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            let remaining = buf.remaining();
            self.peak_request = self.peak_request.max(remaining);
            self.peak_capacity = self.peak_capacity.max(self.delivered + remaining);
            let n = remaining.min(self.chunk).min(self.data.len() - self.delivered);
            let start = self.delivered;
            buf.put_slice(&self.data[start..start + n]);
            self.delivered += n;
            Poll::Ready(Ok(()))
        }
    }

    fn frame_bytes(type_id: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&type_id.to_be_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn header_only(type_id: u16, size: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&type_id.to_be_bytes());
        out.extend_from_slice(&size.to_be_bytes());
        out
    }

    /// Polls `future` `polls` times with a no-op waker and drops it, whatever state it is in. Returns the
    /// output if the future completed within those polls (the caller owns it then, as with any ready
    /// future).
    fn poll_n_times_then_drop<F: Future>(future: F, polls: usize) -> Option<F::Output> {
        let mut future = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..polls {
            if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
                return Some(output);
            }
        }
        None
    }

    #[test]
    fn protocol_max_matches_upstream() {
        assert_eq!(PROTOCOL_MAX_PAYLOAD_LEN, 0x7f_ffff);
        assert_eq!(FrameLimit::default().max_payload_len(), PROTOCOL_MAX_PAYLOAD_LEN);
        assert_eq!(FrameLimit::PROTOCOL_MAX, FrameLimit::default());
    }

    #[test]
    fn frame_limit_new_accepts_min_and_max_and_rejects_outside() {
        assert_eq!(FrameLimit::new(64 * 1024).unwrap(), FrameLimit::MIN);
        assert_eq!(FrameLimit::new(PROTOCOL_MAX_PAYLOAD_LEN).unwrap(), FrameLimit::PROTOCOL_MAX);
        assert_eq!(FrameLimit::new(1_000_000).unwrap().max_payload_len(), 1_000_000);
        assert_eq!(FrameLimit::new(0), Err(FrameLimitError { requested: 0 }));
        assert_eq!(FrameLimit::new(64 * 1024 - 1), Err(FrameLimitError { requested: 64 * 1024 - 1 }));
        assert_eq!(
            FrameLimit::new(PROTOCOL_MAX_PAYLOAD_LEN + 1),
            Err(FrameLimitError { requested: PROTOCOL_MAX_PAYLOAD_LEN + 1 })
        );
        assert!(FrameLimitError { requested: 7 }.to_string().contains('7'));
    }

    #[tokio::test]
    async fn read_frame_accepts_payload_above_64_kib() {
        let payload = vec![0x5a; 70_000];
        let bytes = frame_bytes(7, &payload);
        let mut cursor: &[u8] = &bytes;
        let frame = read_frame(&mut cursor).await.unwrap();
        assert_eq!(frame.payload.len(), 70_000);
        assert_eq!(frame.payload.as_ref(), payload.as_slice());
    }

    #[tokio::test]
    async fn read_frame_accepts_payload_at_protocol_max() {
        let payload = vec![1u8; PROTOCOL_MAX_PAYLOAD_LEN as usize];
        let bytes = frame_bytes(7, &payload);
        let mut cursor: &[u8] = &bytes;
        let frame = read_frame(&mut cursor).await.unwrap();
        assert_eq!(frame.payload.len(), PROTOCOL_MAX_PAYLOAD_LEN as usize);
    }

    #[tokio::test]
    async fn read_frame_rejects_protocol_max_plus_one_from_the_header_alone() {
        let header = header_only(0, PROTOCOL_MAX_PAYLOAD_LEN + 1);
        let mut cursor: &[u8] = &header;
        let err = read_frame(&mut cursor).await.unwrap_err();
        assert!(matches!(err, FramingError::PayloadTooLarge(size) if size == PROTOCOL_MAX_PAYLOAD_LEN + 1));
    }

    #[tokio::test]
    async fn read_frame_does_not_preallocate_the_announced_size() {
        let mut bytes = header_only(7, PROTOCOL_MAX_PAYLOAD_LEN);
        bytes.extend_from_slice(&[9u8; 10]);
        let mut probe = Probe::new(&bytes, usize::MAX);
        let err = read_frame(&mut probe).await.unwrap_err();
        assert!(matches!(err, FramingError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof));
        assert!(probe.peak_request <= 64 * 1024, "a reader was asked for {} bytes", probe.peak_request);
    }

    /// The `CryptSetup` type id, as the reader sees it.
    const CRYPT_SETUP: u16 = MessageType::CryptSetup as u16;

    #[tokio::test]
    async fn a_crypt_setup_payload_is_owned_by_a_wiping_buffer() {
        let secret = [0x5Au8; 48];
        let mut bytes = frame_bytes(CRYPT_SETUP, &secret);
        bytes.extend_from_slice(&frame_bytes(MessageType::Ping.into(), &[1, 2, 3]));
        let mut reader = FrameReader::new(FrameLimit::PROTOCOL_MAX);
        let mut cursor: &[u8] = &bytes;

        let crypt = reader.read_frame(&mut cursor).await.unwrap().unwrap();
        let ping = reader.read_frame(&mut cursor).await.unwrap().unwrap();

        assert_eq!(crypt.payload.as_ref(), secret.as_slice());
        // Owner-backed `Bytes` (the wiping buffer) is never unique; the copy of any other type is.
        assert!(!crypt.payload.is_unique());
        assert_eq!(ping.payload.as_ref(), [1, 2, 3].as_slice());
        assert!(ping.payload.is_unique());
    }

    #[tokio::test]
    async fn crypt_setup_frames_survive_every_split_and_every_size() {
        // Below, at and above the copy-out threshold, delivered one byte at a time and in one piece.
        for size in [0usize, 1, 54, COPY_OUT_MAX, COPY_OUT_MAX + 1, 100_000] {
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let mut bytes = frame_bytes(CRYPT_SETUP, &payload);
            bytes.extend_from_slice(&frame_bytes(MessageType::Ping.into(), &[7]));

            for trickle in [true, false] {
                let mut reader = FrameReader::new(FrameLimit::PROTOCOL_MAX);
                let mut source: Pin<Box<dyn AsyncRead + Send>> = if trickle {
                    Box::pin(Trickle::new(bytes.clone(), End::Eof))
                } else {
                    Box::pin(std::io::Cursor::new(bytes.clone()))
                };
                let crypt = reader.read_frame(&mut source).await.unwrap().unwrap();
                assert_eq!(crypt.type_id, CRYPT_SETUP);
                assert_eq!(crypt.payload.as_ref(), payload.as_slice(), "size {size}, trickle {trickle}");
                let ping = reader.read_frame(&mut source).await.unwrap().unwrap();
                assert_eq!(ping.payload.as_ref(), [7].as_slice());
                assert!(reader.read_frame(&mut source).await.unwrap().is_none());
            }
        }
    }

    #[tokio::test]
    async fn a_partial_crypt_setup_is_never_moved_by_a_plain_reserve() {
        // A buffer with no spare capacity left and a partial `CryptSetup` at its front must grow through
        // `grow_wiping`: the old allocation ends up zeroed, the data intact in the new one.
        let mut reader = FrameReader::new(FrameLimit::PROTOCOL_MAX);
        let secret = [0xC3u8; 40];
        let header = header_only(CRYPT_SETUP, secret.len() as u32);
        reader.buf = BytesMut::with_capacity(header.len() + 4);
        reader.buf.extend_from_slice(&header);
        reader.buf.extend_from_slice(&secret[..4]);
        assert_eq!(reader.buf.capacity() - reader.buf.len(), 0);

        let old_start = reader.buf.as_ptr();
        reader.grow_wiping(secret.len() - 4);

        assert_ne!(reader.buf.as_ptr(), old_start, "the buffer was replaced");
        assert!(reader.buf.capacity() - reader.buf.len() >= secret.len() - 4);
        assert_eq!(&reader.buf[HEADER_LEN..], &secret[..4]);
        // Enough room already: nothing moves.
        let start = reader.buf.as_ptr();
        reader.grow_wiping(1);
        assert_eq!(reader.buf.as_ptr(), start);
    }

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

    #[tokio::test]
    async fn write_frame_refuses_payload_above_protocol_max_and_writes_nothing() {
        let payload = vec![0u8; PROTOCOL_MAX_PAYLOAD_LEN as usize + 1];
        let mut sink: Vec<u8> = Vec::new();
        let err = write_frame(&mut sink, 1, &payload).await.unwrap_err();
        assert!(matches!(err, FramingError::PayloadTooLarge(size) if size == PROTOCOL_MAX_PAYLOAD_LEN + 1));
        assert!(sink.is_empty());

        write_frame(&mut sink, 1, &payload[..PROTOCOL_MAX_PAYLOAD_LEN as usize]).await.unwrap();
        assert_eq!(sink.len(), HEADER_LEN + PROTOCOL_MAX_PAYLOAD_LEN as usize);
    }

    #[test]
    fn check_outgoing_len_reports_the_refused_size() {
        assert_eq!(check_outgoing_len(PROTOCOL_MAX_PAYLOAD_LEN as usize), Ok(()));
        let err = check_outgoing_len(PROTOCOL_MAX_PAYLOAD_LEN as usize + 1).unwrap_err();
        assert_eq!(err.length, PROTOCOL_MAX_PAYLOAD_LEN as usize + 1);
        assert!(
            matches!(FramingError::from(err), FramingError::PayloadTooLarge(n) if n == PROTOCOL_MAX_PAYLOAD_LEN + 1)
        );
    }

    #[tokio::test]
    async fn frame_reader_reads_back_to_back_frames_from_one_chunk() {
        let mut bytes = frame_bytes(1, b"a");
        bytes.extend(frame_bytes(2, b""));
        bytes.extend(frame_bytes(3, b"ccc"));
        let mut cursor: &[u8] = &bytes;
        let mut reader = FrameReader::new(FrameLimit::default());

        let first = reader.read_frame(&mut cursor).await.unwrap().unwrap();
        assert_eq!((first.type_id, first.payload.as_ref()), (1, b"a".as_slice()));
        let second = reader.read_frame(&mut cursor).await.unwrap().unwrap();
        assert_eq!((second.type_id, second.payload.len()), (2, 0));
        let third = reader.read_frame(&mut cursor).await.unwrap().unwrap();
        assert_eq!((third.type_id, third.payload.as_ref()), (3, b"ccc".as_slice()));
        assert!(reader.read_frame(&mut cursor).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn frame_reader_keeps_bytes_across_a_dropped_future() {
        let mut bytes = frame_bytes(MessageType::TextMessage.into(), b"hello, cancellation");
        bytes.extend(frame_bytes(MessageType::Ping.into(), b"second"));

        // Drop the read future after every possible number of polls: whatever was consumed from the
        // transport must still be in the reader, so both frames arrive intact.
        for polls in 0..=(2 * bytes.len() + 2) {
            let mut source = Trickle::new(bytes.clone(), End::Eof);
            let mut reader = FrameReader::new(FrameLimit::default());

            let early = poll_n_times_then_drop(reader.read_frame(&mut source), polls);

            let first = match early {
                Some(frame) => frame.unwrap().unwrap(),
                None => reader.read_frame(&mut source).await.unwrap().unwrap(),
            };
            assert_eq!(first.type_id, MessageType::TextMessage as u16, "dropped after {polls} polls");
            assert_eq!(first.payload.as_ref(), b"hello, cancellation".as_slice(), "dropped after {polls} polls");
            let early = poll_n_times_then_drop(reader.read_frame(&mut source), polls % 7);
            let second = match early {
                Some(frame) => frame.unwrap().unwrap(),
                None => reader.read_frame(&mut source).await.unwrap().unwrap(),
            };
            assert_eq!(second.payload.as_ref(), b"second".as_slice(), "dropped after {polls} polls");
            assert!(reader.read_frame(&mut source).await.unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn frame_reader_keeps_a_large_payload_across_dropped_futures() {
        let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let bytes = frame_bytes(7, &payload);
        let mut reader = FrameReader::new(FrameLimit::default());
        let mut source = Trickle::new(bytes, End::Eof);
        // Cancel repeatedly while the payload trickles in.
        for _ in 0..300 {
            assert!(poll_n_times_then_drop(reader.read_frame(&mut source), 3).is_none());
        }
        assert!(reader.buffered_len() > 0, "the cancelled reads must have buffered bytes");
        let frame = reader.read_frame(&mut source).await.unwrap().unwrap();
        assert_eq!(frame.payload.as_ref(), payload.as_slice());
    }

    #[tokio::test]
    async fn frame_reader_rejects_an_oversized_header_before_the_payload_arrives() {
        // The source stalls after the header: the error must come without waiting for the payload.
        let mut source = Trickle::new(header_only(7, 70_000), End::Stall);
        let mut reader = FrameReader::new(FrameLimit::MIN);
        let err = reader.read_frame(&mut source).await.unwrap_err();
        assert!(matches!(err, FramingError::PayloadTooLarge(70_000)));
        // The buffer is untouched, so the error is sticky.
        assert_eq!(reader.buffered_len(), HEADER_LEN);
        let err = reader.read_frame(&mut source).await.unwrap_err();
        assert!(matches!(err, FramingError::PayloadTooLarge(70_000)));

        let mut source = Trickle::new(header_only(7, PROTOCOL_MAX_PAYLOAD_LEN + 1), End::Stall);
        let mut reader = FrameReader::new(FrameLimit::default());
        assert!(matches!(
            reader.read_frame(&mut source).await.unwrap_err(),
            FramingError::PayloadTooLarge(n) if n == PROTOCOL_MAX_PAYLOAD_LEN + 1
        ));
    }

    #[tokio::test]
    async fn frame_reader_accepts_exactly_the_limit() {
        let payload = vec![3u8; 70_000];
        let bytes = frame_bytes(7, &payload);
        let mut cursor: &[u8] = &bytes;
        let mut reader = FrameReader::new(FrameLimit::new(70_000).unwrap());
        assert_eq!(reader.read_frame(&mut cursor).await.unwrap().unwrap().payload.len(), 70_000);

        let mut cursor: &[u8] = &bytes;
        let mut reader = FrameReader::new(FrameLimit::new(69_999).unwrap());
        assert_eq!(reader.limit().max_payload_len(), 69_999);
        assert!(matches!(reader.read_frame(&mut cursor).await.unwrap_err(), FramingError::PayloadTooLarge(70_000)));
    }

    #[tokio::test]
    async fn frame_reader_eof_cases() {
        // Clean EOF at a boundary.
        let mut empty: &[u8] = &[];
        let mut reader = FrameReader::new(FrameLimit::default());
        assert!(reader.read_frame(&mut empty).await.unwrap().is_none());

        // Clean EOF inside a header.
        let mut cut_header: &[u8] = &[0, 1, 0];
        let mut reader = FrameReader::new(FrameLimit::default());
        let err = reader.read_frame(&mut cut_header).await.unwrap_err();
        assert!(matches!(err, FramingError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof));

        // Clean EOF inside a payload.
        let bytes = frame_bytes(7, b"0123456789");
        let mut cut_payload: &[u8] = &bytes[..bytes.len() - 3];
        let mut reader = FrameReader::new(FrameLimit::default());
        let err = reader.read_frame(&mut cut_payload).await.unwrap_err();
        assert!(matches!(err, FramingError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof));

        // A transport `UnexpectedEof` error at a boundary (TLS without close_notify) passes through.
        let mut aborted = Trickle::new(frame_bytes(7, b"x"), End::Error(io::ErrorKind::UnexpectedEof));
        let mut reader = FrameReader::new(FrameLimit::default());
        assert!(reader.read_frame(&mut aborted).await.unwrap().is_some());
        let err = reader.read_frame(&mut aborted).await.unwrap_err();
        assert!(matches!(err, FramingError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof));

        // Any other transport error passes through unchanged.
        let mut reset = Trickle::new(Vec::new(), End::Error(io::ErrorKind::ConnectionReset));
        let mut reader = FrameReader::new(FrameLimit::default());
        let err = reader.read_frame(&mut reset).await.unwrap_err();
        assert!(matches!(err, FramingError::Io(e) if e.kind() == io::ErrorKind::ConnectionReset));
    }

    #[tokio::test]
    async fn frame_reader_reserves_at_most_one_frame() {
        let payload = vec![7u8; PROTOCOL_MAX_PAYLOAD_LEN as usize];
        let bytes = frame_bytes(7, &payload);
        // 16 KiB per read, like a TLS record: the worst case for a buffer that grows by doubling.
        let mut probe = Probe::new(&bytes, 16 * 1024);
        let mut reader = FrameReader::new(FrameLimit::default());

        let frame = reader.read_frame(&mut probe).await.unwrap().unwrap();

        assert_eq!(frame.payload.len(), PROTOCOL_MAX_PAYLOAD_LEN as usize);
        let bound = PROTOCOL_MAX_PAYLOAD_LEN as usize + HEADER_LEN + 64 * 1024;
        assert!(probe.peak_capacity < bound, "peak buffer capacity {} reached the bound {bound}", probe.peak_capacity);
        // The large allocation now belongs to the payload alone.
        assert!(reader.buf.capacity() <= READ_CHUNK);
    }

    #[test]
    fn frame_reader_copies_small_payloads_and_releases_large_buffers() {
        let mut reader = FrameReader::new(FrameLimit::default());

        // A small payload is copied: it does not point into the read buffer.
        let small = frame_bytes(1, &[5u8; 100]);
        let trailing = frame_bytes(2, b"next");
        reader.buf.extend_from_slice(&small);
        reader.buf.extend_from_slice(&trailing);
        let range = reader.buf.as_ptr() as usize..reader.buf.as_ptr() as usize + reader.buf.len();
        let frame = reader.try_decode().unwrap().unwrap();
        assert!(!range.contains(&(frame.payload.as_ptr() as usize)), "a small payload must not pin the buffer");
        assert_eq!(frame.payload.as_ref(), [5u8; 100].as_slice());

        // A large payload is split off without a copy, and the reader moves to a fresh buffer that keeps
        // the bytes read past the frame.
        let big = frame_bytes(3, &vec![6u8; 100_000]);
        let mut reader = FrameReader::new(FrameLimit::default());
        reader.buf.extend_from_slice(&big);
        reader.buf.extend_from_slice(&trailing);
        let range = reader.buf.as_ptr() as usize..reader.buf.as_ptr() as usize + reader.buf.len();
        let frame = reader.try_decode().unwrap().unwrap();
        assert!(range.contains(&(frame.payload.as_ptr() as usize)), "a large payload is not copied");
        assert!(!range.contains(&(reader.buf.as_ptr() as usize)), "the buffer must be replaced");
        assert_eq!(&reader.buf[..], trailing.as_slice());
        assert!(reader.buf.capacity() <= 2 * READ_CHUNK);
        let next = reader.try_decode().unwrap().unwrap();
        assert_eq!((next.type_id, next.payload.as_ref()), (2, b"next".as_slice()));
        assert!(reader.try_decode().unwrap().is_none());
    }

    #[test]
    fn try_decode_waits_for_a_whole_frame_and_changes_nothing_meanwhile() {
        let mut reader = FrameReader::new(FrameLimit::default());
        let bytes = frame_bytes(9, b"payload");
        for cut in 0..bytes.len() {
            reader.buf.clear();
            reader.buf.extend_from_slice(&bytes[..cut]);
            assert!(reader.try_decode().unwrap().is_none(), "cut at {cut}");
            assert_eq!(reader.buffered_len(), cut);
        }
        reader.buf.clear();
        reader.buf.extend_from_slice(&bytes);
        assert_eq!(reader.try_decode().unwrap().unwrap().payload.as_ref(), b"payload".as_slice());
        assert_eq!(reader.buffered_len(), 0);
    }
}
