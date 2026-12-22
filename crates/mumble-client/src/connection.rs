//! The public client API surface (PORTING.md §10), finalizing STEP 8: ties the handshake (STEP 3),
//! TLS (STEP 4), and the message layer (STEP 2) into one ongoing connection type. UDP/voice (STEP 5-7)
//! are exposed as independent, transport-agnostic pieces (`udp`, `voice_crypto`, `codec`) rather than
//! folded into `Connection` itself, since — unlike the TCP control channel, which is inherently one
//! ordered byte stream this type must own to sequence correctly — the UDP path has no analogous single
//! stateful resource to own: a real socket, its `VoiceCryptState`, and the `codec::{Encoder,Decoder}`
//! are three independently-lived pieces a caller wires together over whatever UDP transport it has
//! (`tokio::net::UdpSocket`, or the TCP `UDPTunnel` fallback of §5.1), and forcing them into this type
//! would mean re-inventing socket ownership `Connection` has no need to take on.
//!
//! Per §10's redesign mandate (not a translation): this collapses `Peer`+`Connection`'s PIMPL pairs
//! into one type, replaces every `Feedback` struct-of-callbacks with `async fn`s the caller awaits
//! directly (`from_stream`, `send_*`) plus one pull-based `next_event` for the ongoing message stream,
//! and returns `Result<T, Error>` everywhere the fork returned a `Code`/`bool`. There is deliberately no
//! `Event::Opened`/`Event::Failed` variant (unlike §10's own `enum Event` sketch) — `from_stream`'s
//! `Result` already signals open-vs-failed for the one-shot connect step, and `next_event`'s own
//! `Result` does the same per read, so a redundant success-carrying `Event` variant would just be
//! `Result` reinvented one layer up.
//!
//! # Reading, writing and splitting
//!
//! Reading goes through a buffer: [`Connection::next_event`] and [`ConnectionReader::next_event`] are
//! **cancel-safe**, so a `select!` arm that drops the future loses no byte. Incoming frames are bounded
//! by a [`FrameLimit`] (default: the protocol maximum). Writing encodes each message into one reused
//! buffer and writes it with a single call. Dropping a `send_*` future half-way leaves the unwritten
//! tail in that buffer; the next `send_*`, [`Connection::flush_pending`] or [`Connection::shutdown`]
//! writes it first, so the stream never carries a torn frame. Consequences, which every `send_*` repeats:
//! a send that was cancelled may still be delivered later, and each further cancellation while the peer
//! is slow adds one more frame to the backlog ([`Connection::pending_len`]). Send from a task that never
//! cancels a send where that matters.
//!
//! # Server limits and rejected sends
//!
//! The connection tracks the text and image limits of the server itself ([`ServerTextLimits`]): it starts
//! at [`ServerTextLimits::CLIENT_DEFAULT`] and every `ServerConfig` it reads, full or partial, before
//! `ServerSync` as well as after, updates the fields it carries, before the event reaches the caller.
//! The two halves of a split connection share the tracker, so a `ServerConfig` read by the
//! [`ConnectionReader`] applies to the [`ConnectionWriter`]. [`Connection::server_limits`] returns a
//! snapshot, e.g. to split a long message before sending it.
//!
//! Every `send_*` returns `Result<(), SendError>`. A message over a limit (or an encoded payload above the
//! protocol maximum) is refused with [`SendError::Rejected`]: **nothing is written, the connection is
//! intact and fully usable**. Only [`SendError::Failed`] (an I/O or encoding failure) means the
//! connection is broken; [`SendError::is_fatal`] tells the two apart. Between `ServerSync` and the
//! `ServerConfig` that follows it the stricter client defaults apply, so a send issued in that window can be
//! refused locally although the server would take it.
//!
//! [`Connection::into_split`] turns the connection into a [`ConnectionReader`] and a
//! [`ConnectionWriter`] that can live in separate tasks. This crate spawns nothing itself.
//!
//! # Lenient decoding
//!
//! A control message is decoded strictly first. Only when that fails is the payload repaired the way the
//! C++ protobuf runtime of the official client and of Murmur reads it, and decoded again: a `string` with
//! invalid UTF-8 gets U+FFFD in place of the invalid bytes, and a known field with an unexpected wire type
//! is ignored. (An unknown group is skipped by the strict decoder as well, so it never needs a repair.)
//! Without this, one such field in a message that a server forwards from another user would end the
//! connection of every recipient. Murmur itself discards unknown
//! fields before forwarding, so through it only invalid UTF-8 can arrive. A payload that is structurally
//! malformed (truncated, an unbalanced group) is not repaired and stays a decode error.
//! [`Connection::repaired_decodes`] counts the repaired messages, the handshake included.
//!
//! # End of the connection
//!
//! `next_event` returns [`Event::Closed`] when the transport ends, whatever its shape: a clean EOF
//! between frames, an EOF inside a frame, or the `UnexpectedEof` a TLS stream reports when the server
//! drops the TCP connection without a `close_notify` (a kick, a ban or a timeout does this).

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use zeroize::Zeroizing;

use crate::connect::{ConnectError, ConnectStage, Timeouts};
use crate::handshake::{self, ClientInfo, Credentials, HandshakeError, HandshakeLimits, HandshakeOutcome};
use crate::limits::{LimitExceeded, OutgoingMessage, ServerTextLimits};
use crate::message::{self, Message, MessageError};
use crate::ping::{self, PingStats};
use crate::tcp::{FrameLimit, FrameReader, FramingError, MessageType, PayloadTooLarge};

/// Errors a `Connection` can produce after the handshake has already completed successfully — every
/// such failure is a `MessageError` (framing or decode), so this is a plain alias rather than a
/// single-variant wrapper enum. `HandshakeError` (which subsumes framing/decode errors *during* the
/// handshake, plus §6.2's `Reject`) stays a genuinely separate type, because a caller must be able to
/// match on `Rejected` at the connect call site specifically — folding it in here would force every
/// later `next_event`/`send_*` call site to also handle a variant that can, by construction, never
/// occur there.
pub type Error = MessageError;

/// One item from the ongoing per-connection event stream (§10's `Event` sketch, minus the
/// `Opened`/`Failed` variants — see the module docs).
///
/// Exhaustive on purpose: a new kind of connection event needs the consumer to act, so the compiler shows every
/// `match` that needs a new arm.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// A decoded control-channel message (`message::Message` — reused directly rather than
    /// re-invented as a parallel struct family, per §10's explicit instruction). Boxed since some
    /// `Message` variants (e.g. `ChannelState`) are much larger than the rest of `Event`, and this
    /// type is moved around on every `next_event` call.
    Message(Box<Message>),
    /// The server ended the connection: a clean EOF, an EOF inside a frame, or a TLS stream closed
    /// without `close_notify`. Not an error; see the module docs.
    Closed,
}

/// What kind of client the server is told this connection is (`Authenticate.client_type`).
///
/// A server counts [`ClientType::Bot`] clients separately and leaves them out of the user count it
/// reports to UDP pings; that count is the only observable difference.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientType {
    /// An ordinary client. The `Authenticate` message carries no `client_type` field, so the handshake
    /// is byte-identical to one of a client that predates the option.
    #[default]
    Regular,
    /// A bot: `Authenticate.client_type` is sent as `1`.
    Bot,
}

/// Settings of a [`Connection`] chosen by the application.
///
/// Build it with `ConnectionOptions::default()` and the `with_*` methods; the struct is
/// `#[non_exhaustive]` so options can be added without breaking callers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConnectionOptions {
    /// The largest incoming frame payload (default: [`FrameLimit::PROTOCOL_MAX`]).
    pub frame_limit: FrameLimit,
    /// The client type announced in `Authenticate` (default: [`ClientType::Regular`]).
    pub client_type: ClientType,
    /// The bounds on the state the handshake collects before `ServerSync` (default:
    /// [`HandshakeLimits::default`]).
    pub handshake_limits: HandshakeLimits,
}

impl ConnectionOptions {
    /// Sets the largest incoming frame payload. See [`FrameLimit`] for what lowering it costs.
    pub fn with_frame_limit(mut self, limit: FrameLimit) -> Self {
        self.frame_limit = limit;
        self
    }

    /// Sets the client type announced to the server in `Authenticate`.
    pub fn with_client_type(mut self, client_type: ClientType) -> Self {
        self.client_type = client_type;
        self
    }

    /// Sets the bounds on the state the handshake collects before `ServerSync`; a server that passes one ends the
    /// handshake with [`HandshakeError::LimitExceeded`].
    pub fn with_handshake_limits(mut self, limits: HandshakeLimits) -> Self {
        self.handshake_limits = limits;
        self
    }
}

/// Why [`Connection::establish`] failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum EstablishError {
    /// The handshake did not complete within `after`: the handshake bound ([`Timeouts::handshake_bound`]),
    /// or less when the overall deadline ([`Timeouts::deadline`]) came first, which `overall` says.
    TimedOut {
        /// The time the handshake was given.
        after: Duration,
        /// Whether the overall deadline ended the handshake.
        overall: bool,
    },
    /// The handshake failed: a `Reject`, a framing or decode error, or the stream ending.
    Handshake(HandshakeError),
}

impl std::fmt::Display for EstablishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EstablishError::TimedOut { after, overall: false } => {
                write!(f, "{} timed out: no answer within {after:?}", ConnectStage::MumbleHandshake)
            }
            EstablishError::TimedOut { after, overall: true } => {
                write!(f, "{} timed out: the overall deadline passed after {after:?}", ConnectStage::MumbleHandshake)
            }
            EstablishError::Handshake(e) => write!(f, "{} failed: {e}", ConnectStage::MumbleHandshake),
        }
    }
}

impl std::error::Error for EstablishError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            EstablishError::TimedOut { .. } => None,
            EstablishError::Handshake(e) => Some(e),
        }
    }
}

impl From<EstablishError> for ConnectError {
    /// [`EstablishError::TimedOut`] becomes a timeout of [`ConnectStage::MumbleHandshake`].
    fn from(e: EstablishError) -> Self {
        match e {
            EstablishError::TimedOut { after, overall } => {
                ConnectError::TimedOut { stage: ConnectStage::MumbleHandshake, after, overall }
            }
            EstablishError::Handshake(e) => ConnectError::Handshake(e),
        }
    }
}

/// Capacity above which the write buffer is released once it has been drained.
const WRITE_BUFFER_RELEASE_ABOVE: usize = 64 * 1024;

/// Capacity of a fresh write buffer.
const WRITE_BUFFER_INITIAL: usize = 8 * 1024;

fn io_error(e: std::io::Error) -> Error {
    MessageError::Framing(FramingError::Io(e))
}

fn frame_too_large(e: PayloadTooLarge) -> SendError {
    SendError::Rejected(LimitExceeded::FrameTooLarge { length: e.length })
}

/// Why a `send_*` did not send.
///
/// The rule for callers: only [`SendError::Failed`] ends the connection. A [`SendError::Rejected`]
/// message was refused before anything was encoded or written, so the connection carries on exactly as
/// before and the caller may report the rejection and continue.
#[derive(Debug)]
#[non_exhaustive]
pub enum SendError {
    /// Refused before anything was written: the message is over a limit the server announced, or its
    /// encoded payload is above the protocol maximum. The connection is intact and fully usable. Not
    /// fatal.
    Rejected(LimitExceeded),
    /// An I/O or encoding failure: the connection must be considered broken.
    Failed(MessageError),
}

impl SendError {
    /// Whether the connection is broken. `false` for [`SendError::Rejected`], `true` for
    /// [`SendError::Failed`].
    pub fn is_fatal(&self) -> bool {
        matches!(self, SendError::Failed(_))
    }
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SendError::Rejected(e) => write!(f, "message refused locally, nothing was sent: {e}"),
            SendError::Failed(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SendError::Rejected(e) => Some(e),
            SendError::Failed(e) => Some(e),
        }
    }
}

impl From<MessageError> for SendError {
    fn from(e: MessageError) -> Self {
        SendError::Failed(e)
    }
}

impl From<LimitExceeded> for SendError {
    fn from(e: LimitExceeded) -> Self {
        SendError::Rejected(e)
    }
}

/// The server limits a connection tracks, shared between the halves of a split connection.
///
/// The lock is held only to copy or update the limits, never across a check or an `.await`. The critical
/// sections do not panic, so a poisoned lock cannot hold a torn value and is recovered.
#[derive(Debug, Clone)]
struct SharedLimits(Arc<Mutex<ServerTextLimits>>);

impl SharedLimits {
    fn new(limits: ServerTextLimits) -> Self {
        Self(Arc::new(Mutex::new(limits)))
    }

    fn lock(&self) -> MutexGuard<'_, ServerTextLimits> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn snapshot(&self) -> ServerTextLimits {
        *self.lock()
    }

    /// Applies a `ServerConfig` event to the limits; other messages are ignored.
    fn observe(&self, message: &Message) {
        if let Message::ServerConfig(config) = message {
            self.lock().apply_server_config(config);
        }
    }

    /// Checks `message` against a copy of the limits, so the lock is never held while the check runs
    /// (a long text count, or code of a caller's own [`OutgoingMessage`]).
    fn check<M: OutgoingMessage>(&self, message: &M) -> Result<(), LimitExceeded> {
        message.check_limits(&self.snapshot())
    }
}

/// Decodes the next frame of `reader` into an [`Event`], applying a `ServerConfig` to `limits` before
/// returning it, and counting a message that had to be repaired in `repaired_decodes`. Cancel-safe: the
/// only `.await` is the reader's own, and the counter is updated in the synchronous part after it.
async fn next_event_from<R: AsyncRead + Unpin>(
    reader: &mut FrameReader,
    stream: &mut R,
    limits: &SharedLimits,
    repaired_decodes: &mut u64,
) -> Result<Event, Error> {
    match reader.read_frame(stream).await {
        Ok(Some(frame)) => {
            let (message, repaired) = message::decode_frame_reporting(frame)?;
            *repaired_decodes += u64::from(repaired);
            limits.observe(&message);
            Ok(Event::Message(Box::new(message)))
        }
        Ok(None) => Ok(Event::Closed),
        Err(FramingError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(Event::Closed),
        Err(e) => Err(e.into()),
    }
}

/// The reused output buffer of a writer, with the write discipline shared by [`Connection`] and
/// [`ConnectionWriter`]: encode (synchronously) into the buffer, then drain it with one
/// `write_all_buf` and one flush.
///
/// Cancel-safety: encoding happens before the first `.await` and `write_all_buf` advances the buffer
/// by what was written, so a dropped future leaves a prefix-consistent tail that the next drain writes
/// first.
#[derive(Debug)]
struct WriteBuffer {
    out: BytesMut,
    /// A frame with secrets, kept apart because `out` is reused and never wiped.
    secret: Option<SecretFrame>,
}

/// A whole frame that is zeroed once it is written or dropped.
struct SecretFrame {
    bytes: Zeroizing<Vec<u8>>,
    written: usize,
}

impl SecretFrame {
    fn remaining(&self) -> &[u8] {
        &self.bytes[self.written..]
    }
}

impl std::fmt::Debug for SecretFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretFrame").field("remaining", &self.remaining().len()).finish_non_exhaustive()
    }
}

impl WriteBuffer {
    fn new() -> Self {
        Self { out: BytesMut::with_capacity(WRITE_BUFFER_INITIAL), secret: None }
    }

    fn len(&self) -> usize {
        self.out.len() + self.secret.as_ref().map_or(0, |frame| frame.remaining().len())
    }

    /// Writes the secret frame, if there is one, and wipes it. Cancel-safe: `written` follows every write.
    async fn drain_secret<W: AsyncWrite + Unpin>(&mut self, stream: &mut W) -> Result<(), Error> {
        while let Some(frame) = self.secret.as_mut().filter(|frame| !frame.remaining().is_empty()) {
            let n = stream.write(frame.remaining()).await.map_err(io_error)?;
            if n == 0 {
                return Err(io_error(std::io::ErrorKind::WriteZero.into()));
            }
            frame.written += n;
        }
        self.secret = None;
        Ok(())
    }

    /// Sends a frame that carries secrets, after any pending tail.
    async fn send_secret<W: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut W,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<(), SendError> {
        // A secret frame that a cancelled send left behind goes out first.
        self.drain(stream).await?;
        self.secret = Some(SecretFrame { bytes, written: 0 });
        Ok(self.drain(stream).await?)
    }

    /// Writes everything buffered, then flushes. Releases a buffer grown past 64 KiB once it is empty.
    ///
    /// The size is read before writing: advancing the buffer over written bytes lowers `capacity()` by
    /// that count, so a fully written large frame would report almost no capacity while the allocation
    /// is still held.
    async fn drain<W: AsyncWrite + Unpin>(&mut self, stream: &mut W) -> Result<(), Error> {
        // A secret frame is stored only while `out` is empty, so whatever `out` holds now came later.
        self.drain_secret(stream).await?;
        let oversized = self.out.capacity() > WRITE_BUFFER_RELEASE_ABOVE;
        if !self.out.is_empty() {
            stream.write_all_buf(&mut self.out).await.map_err(io_error)?;
        }
        if oversized && self.out.is_empty() {
            self.out = BytesMut::with_capacity(WRITE_BUFFER_INITIAL);
        }
        stream.flush().await.map_err(io_error)
    }

    /// Checks `message` against the tracked limits, encodes it after any pending tail and writes it.
    /// A rejection happens before anything is encoded: `out` and the stream stay untouched.
    async fn send<W: AsyncWrite + Unpin, M: OutgoingMessage>(
        &mut self,
        stream: &mut W,
        limits: &SharedLimits,
        message_type: MessageType,
        message: &M,
    ) -> Result<(), SendError> {
        limits.check(message)?;
        message::encode_frame_into(&mut self.out, message_type, message).map_err(frame_too_large)?;
        Ok(self.drain(stream).await?)
    }

    /// Like [`WriteBuffer::send`] for an opaque payload, which carries no text limit.
    async fn send_payload<W: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut W,
        type_id: u16,
        payload: &[u8],
    ) -> Result<(), SendError> {
        message::encode_raw_frame_into(&mut self.out, type_id, payload).map_err(frame_too_large)?;
        Ok(self.drain(stream).await?)
    }

    /// Writes the pending tail, then shuts the write side down (for TLS: `close_notify`).
    async fn shutdown<W: AsyncWrite + Unpin>(&mut self, stream: &mut W) -> Result<(), Error> {
        self.drain(stream).await?;
        stream.shutdown().await.map_err(io_error)
    }
}

/// An established Mumble control connection: the handshake (§6.1) has already completed, and the
/// underlying stream is ready for the ongoing message exchange (§6.1 point 3's "not a one-shot burst"
/// state-update stream, periodic `Ping` keepalives, and outgoing control messages like `TextMessage`).
///
/// Generic over the transport for the same testability reason as every earlier step's transport-facing
/// type (DEV-6/DEV-8 and friends): a `tokio::io::duplex` half satisfies the bound for tests, and a
/// `tokio_rustls::client::TlsStream<tokio::net::TcpStream>` satisfies it unchanged for real use. Such a
/// stream comes from `connect_host` or `connect_address` of the [`connect`](crate::connect) module (feature
/// `rustls`), which apply the connect timeout, or from any connect the caller runs itself.
///
/// The connection runs no timer: [`Connection::establish`] bounds the handshake, and the keep-alive timer
/// and dead-connection rule are a separate [`ping::KeepAlive`] the caller polls next to
/// [`Connection::next_event`].
///
/// `Debug` prints buffer lengths and the frame limit, never buffered contents (they can hold message
/// text).
pub struct Connection<S> {
    stream: S,
    reader: FrameReader,
    write: WriteBuffer,
    limits: SharedLimits,
    repaired_decodes: u64,
}

impl<S> std::fmt::Debug for Connection<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("buffered_len", &self.reader.buffered_len())
            .field("pending_len", &self.write.len())
            .field("frame_limit", &self.reader.limit())
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<S> {
    /// Runs the handshake (§6.1) over an already-connected (and, in practice, already-TLS-wrapped)
    /// stream, and returns the live connection alongside whatever the handshake produced (session ID,
    /// initial `CryptSetup`/`ChannelState`/`UserState` burst — §6.1 point 3).
    ///
    /// Incoming frames are limited to the protocol maximum; see [`Connection::from_stream_with_options`].
    pub async fn from_stream(
        stream: S,
        client_info: &ClientInfo,
        credentials: &Credentials,
    ) -> Result<(Self, HandshakeOutcome), HandshakeError> {
        Self::from_stream_with_options(stream, client_info, credentials, ConnectionOptions::default()).await
    }

    /// Like [`Connection::from_stream`] with application-chosen [`ConnectionOptions`]. The frame limit
    /// applies from the first frame on, handshake included, and the handshake reads through the same
    /// buffer as the connection, so bytes the server sent right after `ServerSync` are not lost.
    pub async fn from_stream_with_options(
        mut stream: S,
        client_info: &ClientInfo,
        credentials: &Credentials,
        options: ConnectionOptions,
    ) -> Result<(Self, HandshakeOutcome), HandshakeError> {
        let mut reader = FrameReader::new(options.frame_limit);
        let mut limits = ServerTextLimits::CLIENT_DEFAULT;
        let mut repaired_decodes = 0;
        let outcome = handshake::perform_buffered_handshake(
            &mut stream,
            &mut reader,
            &mut limits,
            client_info,
            credentials,
            &options,
            &mut repaired_decodes,
        )
        .await?;
        let limits = SharedLimits::new(limits);
        Ok((Connection { stream, reader, write: WriteBuffer::new(), limits, repaired_decodes }, outcome))
    }

    /// Like [`Connection::from_stream_with_options`], bounded by [`Timeouts::handshake_bound`] from the
    /// call on and by [`Timeouts::deadline`] when it is set: the official client's rule for a server that
    /// does not complete the handshake (no answer to a keep-alive ping can arrive before `ServerSync`).
    ///
    /// Needs a Tokio runtime with the time driver enabled ([`Connection::from_stream`] does not). Not
    /// resumable: dropping the future, or the timeout, drops the stream, which ends the connection. The
    /// credentials stay the caller's.
    ///
    /// # Errors
    ///
    /// [`EstablishError::TimedOut`] when the bound or the deadline passes first, otherwise
    /// [`EstablishError::Handshake`] with the error [`Connection::from_stream_with_options`] reports.
    /// Both convert into [`ConnectError`] for callers that also use `connect_host`.
    pub async fn establish(
        stream: S,
        client_info: &ClientInfo,
        credentials: &Credentials,
        options: ConnectionOptions,
        timeouts: &Timeouts,
    ) -> Result<(Self, HandshakeOutcome), EstablishError> {
        let end = timeouts.stage_end(timeouts.handshake_bound());
        let handshake = Self::from_stream_with_options(stream, client_info, credentials, options);
        match tokio::time::timeout_at(end.at, handshake).await {
            Ok(result) => result.map_err(EstablishError::Handshake),
            Err(_) => Err(EstablishError::TimedOut { after: end.after, overall: end.overall }),
        }
    }

    /// Reads and decodes exactly one incoming item: either the next control message, or `Closed` if
    /// the server ended the connection (see the module docs for what counts). A caller wanting the
    /// ongoing state-update stream (§6.1 point 3) simply calls this in a loop.
    ///
    /// **Cancel-safe**: dropping the future (a `select!` arm losing, a timeout) loses nothing; the
    /// bytes already read stay buffered for the next call.
    ///
    /// # Errors
    ///
    /// A [`FramingError::PayloadTooLarge`] when a frame header announces more than the frame limit
    /// (the error repeats on every further call), other I/O errors, and decode errors.
    ///
    /// A `ServerConfig` updates [`Connection::server_limits`] before it is returned.
    pub async fn next_event(&mut self) -> Result<Event, Error> {
        next_event_from(&mut self.reader, &mut self.stream, &self.limits, &mut self.repaired_decodes).await
    }

    /// How many received messages, the handshake included, had to be repaired to decode: they held invalid
    /// UTF-8 in a string or a known field with an unexpected wire type (see the module docs). An unknown
    /// group is not a reason: the strict decoder skips it, so such a message is neither repaired nor
    /// counted. A count that keeps rising points at a peer that does not follow the protocol.
    pub fn repaired_decodes(&self) -> u64 {
        self.repaired_decodes
    }

    /// A snapshot of the text and image limits the connection tracks: the client defaults until the
    /// server's `ServerConfig`, then what the server announced. See the module docs.
    pub fn server_limits(&self) -> ServerTextLimits {
        self.limits.snapshot()
    }

    /// The largest incoming frame payload accepted.
    pub fn frame_limit(&self) -> FrameLimit {
        self.reader.limit()
    }

    /// Changes the frame limit. It applies to the next frame, including one that is already partly
    /// buffered.
    pub fn set_frame_limit(&mut self, limit: FrameLimit) {
        self.reader.set_limit(limit);
    }

    /// Sends one TCP keepalive `Ping` (§6.1 point 6). A caller on a real connection sends one at every
    /// [`Tick::Ping`](ping::Tick::Ping) of a [`ping::KeepAlive`] polled next to `next_event` in a
    /// `select!` loop (see the [`ping`] module docs); `Connection` runs no timer of its own.
    ///
    /// Cancellation: see the module docs; a cancelled send may still be delivered later.
    ///
    /// # Errors
    ///
    /// [`SendError::Rejected`] (not fatal, nothing written) or [`SendError::Failed`] (fatal).
    pub async fn send_ping(&mut self, timestamp: u64, stats: &PingStats) -> Result<(), SendError> {
        let ping = ping::build_ping_message(timestamp, stats);
        self.write.send(&mut self.stream, &self.limits, MessageType::Ping, &ping).await
    }

    /// Sends a `TextMessage` (§4.3) — one of the handful of actions this port treats as always
    /// read-only-safe-adjacent (chat), unlike channel/user state mutation which this crate doesn't
    /// build convenience wrappers for at all (§10: no business-logic layer beyond the wire protocol
    /// itself; a caller sends any other outgoing message type via `send_raw`).
    ///
    /// The text is checked against [`Connection::server_limits`] first; an over-limit message is refused
    /// with [`SendError::Rejected`] and nothing is written.
    ///
    /// Cancellation: see the module docs; a cancelled send may still be delivered later.
    ///
    /// # Errors
    ///
    /// [`SendError::Rejected`] (not fatal, nothing written) or [`SendError::Failed`] (fatal).
    pub async fn send_text_message(&mut self, message: &mumble_proto::tcp::TextMessage) -> Result<(), SendError> {
        self.write.send(&mut self.stream, &self.limits, MessageType::TextMessage, message).await
    }

    /// Replaces the access tokens given at login, without connecting again; none removes them all.
    ///
    /// The server answers with a `ChannelState` for every channel, whose `can_enter` follows the new tokens. The
    /// frame is wiped once written; rustls keeps copies of its own (see [`SecretCryptSetup`](message::SecretCryptSetup)).
    ///
    /// Cancellation: see the module docs; a cancelled send may still be delivered later.
    ///
    /// # Errors
    ///
    /// [`SendError::Rejected`] (not fatal, nothing written) or [`SendError::Failed`] (fatal).
    pub async fn send_access_tokens(&mut self, tokens: &[Zeroizing<String>]) -> Result<(), SendError> {
        let frame = handshake::access_tokens_frame(tokens).map_err(frame_too_large)?;
        self.write.send_secret(&mut self.stream, frame).await
    }

    /// Encodes and sends any other outgoing control message by its wire type — the escape hatch for
    /// every message this type has no dedicated `send_*` helper for, so `Connection` never needs to
    /// grow one-off wrappers for the rest of the 27-entry catalog (§4.3) to stay a complete client.
    ///
    /// The message is checked with [`OutgoingMessage::check_limits`] against
    /// [`Connection::server_limits`] before it is encoded (a `UserState` comment or texture, a
    /// `ChannelState` description); an over-limit message is refused with [`SendError::Rejected`] and
    /// nothing is written.
    ///
    /// Cancellation: see the module docs; a cancelled send may still be delivered later.
    ///
    /// # Errors
    ///
    /// [`SendError::Rejected`] (not fatal, nothing written) or [`SendError::Failed`] (fatal).
    pub async fn send_raw<M: OutgoingMessage>(
        &mut self,
        message_type: MessageType,
        message: &M,
    ) -> Result<(), SendError> {
        self.write.send(&mut self.stream, &self.limits, message_type, message).await
    }

    /// Sends `payload` as a TCP `UDPTunnel` message (§4.2 ID 1, `MessageType::UdpTunnel`): the payload
    /// bytes verbatim, wrapped in the ordinary TCP frame header. The tunnel payload is not a protobuf
    /// message, so this bypasses `send_raw`'s `M: OutgoingMessage` bound and writes the frame directly.
    ///
    /// **The payload is a plaintext UDP-format packet**, as produced by
    /// [`VoiceSession::encode_tunnel_audio_frame_into`](crate::voice::VoiceSession::encode_tunnel_audio_frame_into),
    /// not the OCB2-encrypted output of `encode_audio_frame` (TCP is already inside TLS, and the server
    /// decodes tunnel payloads without decryption). The server silently drops a payload larger than
    /// [`MAX_UDP_PACKET_SIZE`](crate::voice::MAX_UDP_PACKET_SIZE) or of one byte or less.
    ///
    /// How the server picks the path of the voice it sends back (`Server.cpp:1093, 1032, 1789`):
    /// - it uses UDP only if it knows a UDP address of the client and its UDP flag is set;
    /// - the UDP address is unknown until the client's first UDP packet;
    /// - one tunnelled audio packet from the client clears the UDP flag, after which the server tunnels
    ///   voice to the client as well;
    /// - only UDP *audio* from the client sets the flag again; UDP pings do not.
    ///
    /// Deciding *when* to tunnel instead of using UDP is the caller's job, with
    /// [`TransportPolicy`](crate::transport::TransportPolicy); this only performs whichever transport it
    /// decides on. While voice is on the tunnel, the policy also asks for a tunnelled ping at each keep-alive
    /// tick ([`VoiceSession::encode_tunnel_ping_into`](crate::voice::VoiceSession::encode_tunnel_ping_into)),
    /// so that the server tunnels its voice too.
    ///
    /// A payload above [`crate::tcp::PROTOCOL_MAX_PAYLOAD_LEN`] is refused with
    /// [`SendError::Rejected`] with [`LimitExceeded::FrameTooLarge`] and nothing is written.
    ///
    /// Cancellation: see the module docs; a cancelled send may still be delivered later.
    ///
    /// # Errors
    ///
    /// [`SendError::Rejected`] (not fatal, nothing written) or [`SendError::Failed`] (fatal).
    pub async fn send_udp_tunnel(&mut self, payload: &[u8]) -> Result<(), SendError> {
        self.write.send_payload(&mut self.stream, MessageType::UdpTunnel.into(), payload).await
    }

    /// Writes whatever a cancelled `send_*` left unwritten, then flushes the stream.
    pub async fn flush_pending(&mut self) -> Result<(), Error> {
        self.write.drain(&mut self.stream).await
    }

    /// Bytes encoded but not yet written to the stream: the tail of a cancelled `send_*`, or the
    /// backlog when several were cancelled. Zero after every send that completed.
    pub fn pending_len(&self) -> usize {
        self.write.len()
    }

    /// Writes the pending tail, then shuts the write side down: for a TLS stream this sends
    /// `close_notify`, and the peer reads a clean EOF.
    pub async fn shutdown(&mut self) -> Result<(), Error> {
        self.write.shutdown(&mut self.stream).await
    }

    /// Splits the connection into a reader and a writer half that can be used from separate tasks.
    ///
    /// Bytes already buffered for reading stay with the reader, and a pending write tail stays with
    /// the writer. The halves share the stream through `tokio::io::split`: **the stream is closed only
    /// when both halves are dropped**, so dropping one of them closes nothing. A supervisor must drop
    /// or abort both tasks when either ends, or call [`ConnectionWriter::shutdown`] to end the write
    /// side. The halves share the tracked server limits.
    pub fn into_split(self) -> (ConnectionReader<ReadHalf<S>>, ConnectionWriter<WriteHalf<S>>) {
        let (read_half, write_half) = tokio::io::split(self.stream);
        (
            ConnectionReader {
                stream: read_half,
                reader: self.reader,
                limits: self.limits.clone(),
                repaired_decodes: self.repaired_decodes,
            },
            ConnectionWriter { stream: write_half, write: self.write, limits: self.limits },
        )
    }

    /// Unwraps back to the underlying stream (e.g. to shut it down explicitly, or hand it off).
    /// Bytes read from the stream but not yet returned by `next_event`, and bytes of a cancelled send
    /// not yet written, are discarded. Dropping a `Connection` instead simply drops the stream, which
    /// is a clean disconnect for both `tokio::net::TcpStream` and `TlsStream`.
    pub fn into_inner(self) -> S {
        self.stream
    }
}

/// The reading half of a split [`Connection`]; see [`Connection::into_split`].
///
/// `Debug` prints the buffered length and the frame limit, never contents.
pub struct ConnectionReader<R> {
    stream: R,
    reader: FrameReader,
    limits: SharedLimits,
    repaired_decodes: u64,
}

impl<R> std::fmt::Debug for ConnectionReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionReader")
            .field("buffered_len", &self.reader.buffered_len())
            .field("frame_limit", &self.reader.limit())
            .finish_non_exhaustive()
    }
}

impl<R: AsyncRead + Unpin> ConnectionReader<R> {
    /// Reads and decodes exactly one incoming item; see [`Connection::next_event`].
    ///
    /// **Cancel-safe**: dropping the future loses nothing.
    ///
    /// A `ServerConfig` updates the limits shared with the [`ConnectionWriter`] before it is returned.
    pub async fn next_event(&mut self) -> Result<Event, Error> {
        next_event_from(&mut self.reader, &mut self.stream, &self.limits, &mut self.repaired_decodes).await
    }

    /// How many received messages had to be repaired to decode, counted from the start of the
    /// connection; see [`Connection::repaired_decodes`].
    pub fn repaired_decodes(&self) -> u64 {
        self.repaired_decodes
    }

    /// A snapshot of the tracked server limits; see [`Connection::server_limits`].
    pub fn server_limits(&self) -> ServerTextLimits {
        self.limits.snapshot()
    }

    /// The largest incoming frame payload accepted.
    pub fn frame_limit(&self) -> FrameLimit {
        self.reader.limit()
    }

    /// Changes the frame limit; see [`Connection::set_frame_limit`].
    pub fn set_frame_limit(&mut self, limit: FrameLimit) {
        self.reader.set_limit(limit);
    }
}

/// The writing half of a split [`Connection`]; see [`Connection::into_split`].
///
/// Every `send_*` behaves as on [`Connection`], including the cancellation semantics of the module
/// docs. `Debug` prints the pending length, never contents.
pub struct ConnectionWriter<W> {
    stream: W,
    write: WriteBuffer,
    limits: SharedLimits,
}

impl<W> std::fmt::Debug for ConnectionWriter<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionWriter").field("pending_len", &self.write.len()).finish_non_exhaustive()
    }
}

impl<W: AsyncWrite + Unpin> ConnectionWriter<W> {
    /// Sends one TCP keepalive `Ping`; see [`Connection::send_ping`].
    pub async fn send_ping(&mut self, timestamp: u64, stats: &PingStats) -> Result<(), SendError> {
        let ping = ping::build_ping_message(timestamp, stats);
        self.write.send(&mut self.stream, &self.limits, MessageType::Ping, &ping).await
    }

    /// Sends a `TextMessage`; see [`Connection::send_text_message`].
    pub async fn send_text_message(&mut self, message: &mumble_proto::tcp::TextMessage) -> Result<(), SendError> {
        self.write.send(&mut self.stream, &self.limits, MessageType::TextMessage, message).await
    }

    /// Replaces the access tokens given at login; see [`Connection::send_access_tokens`].
    pub async fn send_access_tokens(&mut self, tokens: &[Zeroizing<String>]) -> Result<(), SendError> {
        let frame = handshake::access_tokens_frame(tokens).map_err(frame_too_large)?;
        self.write.send_secret(&mut self.stream, frame).await
    }

    /// Encodes and sends any other outgoing control message; see [`Connection::send_raw`].
    pub async fn send_raw<M: OutgoingMessage>(
        &mut self,
        message_type: MessageType,
        message: &M,
    ) -> Result<(), SendError> {
        self.write.send(&mut self.stream, &self.limits, message_type, message).await
    }

    /// Sends `payload` as a TCP `UDPTunnel` message; the payload is a plaintext packet, see
    /// [`Connection::send_udp_tunnel`].
    pub async fn send_udp_tunnel(&mut self, payload: &[u8]) -> Result<(), SendError> {
        self.write.send_payload(&mut self.stream, MessageType::UdpTunnel.into(), payload).await
    }

    /// A snapshot of the tracked server limits, kept current by the [`ConnectionReader`]; see
    /// [`Connection::server_limits`].
    pub fn server_limits(&self) -> ServerTextLimits {
        self.limits.snapshot()
    }

    /// Writes whatever a cancelled `send_*` left unwritten, then flushes the stream.
    pub async fn flush_pending(&mut self) -> Result<(), Error> {
        self.write.drain(&mut self.stream).await
    }

    /// Bytes encoded but not yet written; see [`Connection::pending_len`].
    pub fn pending_len(&self) -> usize {
        self.write.len()
    }

    /// Writes the pending tail, then shuts the write side down (for TLS: `close_notify`). The read side
    /// of the stream stays open until the reader half is dropped as well.
    pub async fn shutdown(&mut self) -> Result<(), Error> {
        self.write.shutdown(&mut self.stream).await
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::pin::{pin, Pin};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, DuplexStream, ReadBuf};

    use super::*;
    use crate::tcp;
    use crate::test_support::{client_info, credentials};

    /// A stream wrapper over a duplex half that counts write calls and can be switched to accept one
    /// byte per successful `poll_write` with a `Pending` (after waking) in between, so a send future
    /// can be dropped at every byte boundary of a frame.
    struct Wire {
        inner: DuplexStream,
        trickle: Arc<AtomicBool>,
        write_calls: Arc<AtomicUsize>,
        stall_next: bool,
    }

    #[derive(Clone)]
    struct Controls {
        trickle: Arc<AtomicBool>,
        write_calls: Arc<AtomicUsize>,
    }

    impl Controls {
        fn trickle(&self, on: bool) {
            self.trickle.store(on, Ordering::SeqCst);
        }

        fn write_calls(&self) -> usize {
            self.write_calls.load(Ordering::SeqCst)
        }
    }

    impl Wire {
        fn new(inner: DuplexStream) -> (Self, Controls) {
            let controls = Controls { trickle: Arc::default(), write_calls: Arc::default() };
            let wire = Self {
                inner,
                trickle: Arc::clone(&controls.trickle),
                write_calls: Arc::clone(&controls.write_calls),
                stall_next: false,
            };
            (wire, controls)
        }
    }

    impl AsyncRead for Wire {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Wire {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            if self.trickle.load(Ordering::SeqCst) {
                if std::mem::take(&mut self.stall_next) {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                self.stall_next = true;
                self.write_calls.fetch_add(1, Ordering::SeqCst);
                let one = &buf[..buf.len().min(1)];
                return Pin::new(&mut self.inner).poll_write(cx, one);
            }
            self.write_calls.fetch_add(1, Ordering::SeqCst);
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// A frame as the wire carries it, built without the crate's own encoder.
    fn encoded<M: prost::Message>(message_type: MessageType, message: &M) -> Vec<u8> {
        let payload = message.encode_to_vec();
        let mut out = Vec::new();
        out.extend_from_slice(&u16::from(message_type).to_be_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&payload);
        out
    }

    fn channel_state(id: u32, name: &str) -> mumble_proto::tcp::ChannelState {
        mumble_proto::tcp::ChannelState { channel_id: Some(id), name: Some(name.into()), ..Default::default() }
    }

    fn server_sync_frame() -> Vec<u8> {
        encoded(MessageType::ServerSync, &mumble_proto::tcp::ServerSync { session: Some(42), ..Default::default() })
    }

    /// Plays the server's side of the handshake: reads `Version` and `Authenticate`, then writes
    /// `ServerSync` followed by `after_sync` in one `write_all`. Returns the decoded `Authenticate`.
    async fn serve_handshake(server: &mut DuplexStream, after_sync: &[u8]) -> mumble_proto::tcp::Authenticate {
        let version = tcp::read_frame(server).await.unwrap();
        assert_eq!(version.type_id, MessageType::Version as u16);
        let auth = tcp::read_frame(server).await.unwrap();
        assert_eq!(auth.type_id, MessageType::Authenticate as u16);
        let mut reply = server_sync_frame();
        reply.extend_from_slice(after_sync);
        server.write_all(&reply).await.unwrap();
        server.flush().await.unwrap();
        prost::Message::decode(auth.payload).unwrap()
    }

    /// A handshaken connection over a duplex of `capacity` bytes, with the server end.
    async fn handshaken(capacity: usize) -> (Connection<DuplexStream>, DuplexStream) {
        let (client_io, mut server_io) = tokio::io::duplex(capacity);
        let server = tokio::spawn(async move {
            serve_handshake(&mut server_io, &[]).await;
            server_io
        });
        let (connection, _) = Connection::from_stream(client_io, &client_info(), &credentials()).await.unwrap();
        (connection, server.await.unwrap())
    }

    /// Like [`handshaken`] over a [`Wire`] so writes can be counted and trickled.
    async fn handshaken_wire() -> (Connection<Wire>, DuplexStream, Controls) {
        let (client_io, mut server_io) = tokio::io::duplex(1 << 20);
        let (wire, controls) = Wire::new(client_io);
        let server = tokio::spawn(async move {
            serve_handshake(&mut server_io, &[]).await;
            server_io
        });
        let (connection, _) = Connection::from_stream(wire, &client_info(), &credentials()).await.unwrap();
        (connection, server.await.unwrap(), controls)
    }

    /// Polls `future` `polls` times with a no-op waker, then drops it.
    fn poll_then_drop<F: std::future::Future>(future: F, polls: usize) {
        let mut future = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..polls {
            if future.as_mut().poll(&mut cx).is_ready() {
                return;
            }
        }
    }

    fn text(message: &str) -> mumble_proto::tcp::TextMessage {
        mumble_proto::tcp::TextMessage { channel_id: vec![0], message: message.into(), ..Default::default() }
    }

    fn expect_channel_state(event: Event) -> mumble_proto::tcp::ChannelState {
        match event {
            Event::Message(message) => match *message {
                Message::ChannelState(state) => state,
                other => panic!("expected ChannelState, got {other:?}"),
            },
            other => panic!("expected a message, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn from_stream_runs_the_handshake_and_returns_a_live_connection() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);

        let server = tokio::spawn(async move {
            let version = tcp::read_frame(&mut server_io).await.unwrap();
            assert_eq!(version.type_id, MessageType::Version as u16);
            let auth = tcp::read_frame(&mut server_io).await.unwrap();
            assert_eq!(auth.type_id, MessageType::Authenticate as u16);

            message::write_message(
                &mut server_io,
                MessageType::ServerSync,
                &mumble_proto::tcp::ServerSync { session: Some(42), ..Default::default() },
            )
            .await
            .unwrap();

            server_io
        });

        let (mut connection, outcome) =
            Connection::from_stream(client_io, &client_info(), &credentials()).await.unwrap();
        assert_eq!(outcome.session, 42);

        let mut server_io = server.await.unwrap();

        connection.send_ping(1000, &PingStats::default()).await.unwrap();
        let ping = tcp::read_frame(&mut server_io).await.unwrap();
        assert_eq!(ping.type_id, MessageType::Ping as u16);

        message::write_message(
            &mut server_io,
            MessageType::ChannelState,
            &mumble_proto::tcp::ChannelState { channel_id: Some(3), name: Some("Lobby".into()), ..Default::default() },
        )
        .await
        .unwrap();

        match connection.next_event().await.unwrap() {
            Event::Message(message) => match *message {
                Message::ChannelState(state) => {
                    assert_eq!(state.channel_id, Some(3));
                    assert_eq!(state.name.as_deref(), Some("Lobby"));
                }
                other => panic!("expected ChannelState, got {other:?}"),
            },
            other => panic!("expected Event::Message, got {other:?}"),
        }

        drop(server_io);
        assert_eq!(connection.next_event().await.unwrap(), Event::Closed);
    }

    /// Runs a handshake with `options` against a scripted server and returns the `Authenticate` it saw.
    async fn authenticate_seen_with(options: ConnectionOptions) -> mumble_proto::tcp::Authenticate {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let _version = tcp::read_frame(&mut server_io).await.unwrap();
            let auth = tcp::read_frame(&mut server_io).await.unwrap();
            message::write_message(
                &mut server_io,
                MessageType::ServerSync,
                &mumble_proto::tcp::ServerSync { session: Some(1), ..Default::default() },
            )
            .await
            .unwrap();
            prost::Message::decode(auth.payload).unwrap()
        });
        Connection::from_stream_with_options(client_io, &client_info(), &credentials(), options).await.unwrap();
        server.await.unwrap()
    }

    #[tokio::test]
    async fn client_type_option_reaches_the_authenticate_message() {
        let bot = authenticate_seen_with(ConnectionOptions::default().with_client_type(ClientType::Bot)).await;
        assert_eq!(bot.client_type, Some(1));

        let regular = authenticate_seen_with(ConnectionOptions::default()).await;
        assert_eq!(regular.client_type, None);
        assert_eq!(ConnectionOptions::default().client_type, ClientType::Regular);
    }

    /// Raw `ChannelState` / `TextMessage` payloads with `68 ff fe` (invalid UTF-8) as the name / the text.
    const BAD_CHANNEL_NAME: [u8; 7] = [0x08, 0x01, 0x1a, 0x03, 0x68, 0xff, 0xfe];
    const BAD_TEXT: [u8; 5] = [0x2a, 0x03, 0x68, 0xff, 0xfe];

    async fn next_text(connection: &mut Connection<DuplexStream>) -> String {
        match connection.next_event().await.unwrap() {
            Event::Message(message) => match *message {
                Message::TextMessage(text) => text.message,
                other => panic!("expected TextMessage, got {other:?}"),
            },
            other => panic!("expected Event::Message, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn next_event_counts_repairs_and_split_keeps_them() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let _version = tcp::read_frame(&mut server_io).await.unwrap();
            let _auth = tcp::read_frame(&mut server_io).await.unwrap();
            // One repaired message in the handshake, then ServerSync.
            tcp::write_frame(&mut server_io, MessageType::ChannelState.into(), &BAD_CHANNEL_NAME).await.unwrap();
            message::write_message(
                &mut server_io,
                MessageType::ServerSync,
                &mumble_proto::tcp::ServerSync { session: Some(1), ..Default::default() },
            )
            .await
            .unwrap();
            server_io
        });
        let (mut connection, outcome) =
            Connection::from_stream(client_io, &client_info(), &credentials()).await.unwrap();
        let mut server_io = server.await.unwrap();
        assert_eq!(outcome.channel_states[0].name.as_deref(), Some("h\u{FFFD}\u{FFFD}"));
        assert_eq!(connection.repaired_decodes(), 1, "the handshake counts");

        // A valid message does not count; a repaired one does; a malformed one fails and does not count.
        let text = |payload: &[u8]| {
            let mut frame = Vec::new();
            message::encode_raw_frame_into(&mut frame, MessageType::TextMessage.into(), payload).unwrap();
            frame
        };
        server_io.write_all(&text(&[0x2a, 0x02, b'o', b'k'])).await.unwrap();
        assert_eq!(next_text(&mut connection).await, "ok");
        assert_eq!(connection.repaired_decodes(), 1);

        server_io.write_all(&text(&BAD_TEXT)).await.unwrap();
        assert_eq!(next_text(&mut connection).await, "h\u{FFFD}\u{FFFD}");
        assert_eq!(connection.repaired_decodes(), 2);

        server_io.write_all(&text(&[0x2a, 0x05, 0x68])).await.unwrap();
        assert!(connection.next_event().await.is_err());
        assert_eq!(connection.repaired_decodes(), 2);

        // The halves of a split connection carry the count on.
        let (mut reader, _writer) = connection.into_split();
        assert_eq!(reader.repaired_decodes(), 2);
        server_io.write_all(&text(&BAD_TEXT)).await.unwrap();
        match reader.next_event().await.unwrap() {
            Event::Message(message) => assert!(matches!(*message, Message::TextMessage(_))),
            other => panic!("expected Event::Message, got {other:?}"),
        }
        assert_eq!(reader.repaired_decodes(), 3);
    }

    #[tokio::test]
    async fn from_stream_surfaces_reject_as_a_handshake_error() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);

        tokio::spawn(async move {
            message::write_message(
                &mut server_io,
                MessageType::Reject,
                &mumble_proto::tcp::Reject { reason: Some("server full".into()), ..Default::default() },
            )
            .await
            .unwrap();
        });

        let err = Connection::from_stream(client_io, &client_info(), &credentials()).await.unwrap_err();
        assert!(matches!(err, HandshakeError::Rejected(reject) if reject.reason.as_deref() == Some("server full")));
    }

    /// Reads `Version` and `Authenticate`, then stays silent with the stream open.
    async fn silent_server(mut server_io: DuplexStream) -> DuplexStream {
        tcp::read_frame(&mut server_io).await.unwrap();
        tcp::read_frame(&mut server_io).await.unwrap();
        server_io
    }

    #[tokio::test(start_paused = true)]
    async fn establish_times_out_on_a_silent_server() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let server_io = silent_server(server_io).await;
            std::future::pending::<()>().await;
            drop(server_io);
        });
        let start = tokio::time::Instant::now();
        let timeouts = Timeouts::default();
        let err =
            Connection::establish(client_io, &client_info(), &credentials(), ConnectionOptions::default(), &timeouts)
                .await
                .unwrap_err();
        assert!(matches!(err, EstablishError::TimedOut { after, overall: false } if after == Duration::from_secs(25)));
        assert_eq!(start.elapsed(), Duration::from_secs(25));
        assert_eq!(err.to_string(), "Mumble handshake timed out: no answer within 25s");
        server.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn establish_stops_at_the_overall_deadline() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let server_io = silent_server(server_io).await;
            std::future::pending::<()>().await;
            drop(server_io);
        });
        let start = tokio::time::Instant::now();
        let timeouts = Timeouts::default().with_deadline(start + Duration::from_secs(10));
        let err =
            Connection::establish(client_io, &client_info(), &credentials(), ConnectionOptions::default(), &timeouts)
                .await
                .unwrap_err();
        assert!(matches!(err, EstablishError::TimedOut { after, overall: true } if after == Duration::from_secs(10)));
        assert_eq!(start.elapsed(), Duration::from_secs(10));
        let converted = ConnectError::from(err);
        assert!(matches!(
            converted,
            ConnectError::TimedOut { stage: ConnectStage::MumbleHandshake, overall: true, after }
                if after == Duration::from_secs(10)
        ));
        server.abort();
    }

    #[tokio::test]
    async fn establish_reports_a_reject() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let reject = mumble_proto::tcp::Reject { reason: Some("server full".into()), ..Default::default() };
            message::write_message(&mut server_io, MessageType::Reject, &reject).await.unwrap();
        });
        let err = Connection::establish(
            client_io,
            &client_info(),
            &credentials(),
            ConnectionOptions::default(),
            &Timeouts::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            &err,
            EstablishError::Handshake(HandshakeError::Rejected(reject)) if reject.reason.as_deref() == Some("server full")
        ));
        assert!(std::error::Error::source(&err).is_some());
        assert!(matches!(ConnectError::from(err), ConnectError::Handshake(HandshakeError::Rejected(_))));
    }

    #[tokio::test]
    async fn establish_equals_from_stream_with_options() {
        let (client_io, mut server_io) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            // `ServerSync` and the next message leave in one write, as in one TLS record.
            let auth =
                serve_handshake(&mut server_io, &encoded(MessageType::ChannelState, &channel_state(9, "after sync")))
                    .await;
            (auth, server_io)
        });
        let limit = FrameLimit::MIN;
        let options = ConnectionOptions::default().with_frame_limit(limit).with_client_type(ClientType::Bot);
        let (mut connection, outcome) =
            Connection::establish(client_io, &client_info(), &credentials(), options, &Timeouts::default())
                .await
                .unwrap();
        let (auth, _server_io) = server.await.unwrap();
        assert_eq!(outcome.session, 42);
        assert_eq!(auth.client_type, Some(1));
        assert_eq!(connection.frame_limit(), limit);
        let event = tokio::time::timeout(Duration::from_secs(5), connection.next_event()).await.unwrap().unwrap();
        assert_eq!(expect_channel_state(event).name.as_deref(), Some("after sync"));
    }

    #[tokio::test]
    async fn send_text_message_writes_a_decodable_frame() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);

        let server = tokio::spawn(async move {
            tcp::read_frame(&mut server_io).await.unwrap(); // Version
            tcp::read_frame(&mut server_io).await.unwrap(); // Authenticate
            message::write_message(
                &mut server_io,
                MessageType::ServerSync,
                &mumble_proto::tcp::ServerSync { session: Some(1), ..Default::default() },
            )
            .await
            .unwrap();
            server_io
        });

        let (mut connection, _) = Connection::from_stream(client_io, &client_info(), &credentials()).await.unwrap();
        let mut server_io = server.await.unwrap();

        let text =
            mumble_proto::tcp::TextMessage { channel_id: vec![0], message: "hello".into(), ..Default::default() };
        connection.send_text_message(&text).await.unwrap();

        match message::read_message(&mut server_io).await.unwrap() {
            Message::TextMessage(received) => assert_eq!(received.message, "hello"),
            other => panic!("expected TextMessage, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn send_udp_tunnel_writes_the_payload_verbatim_as_a_udp_tunnel_frame() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);

        let server = tokio::spawn(async move {
            tcp::read_frame(&mut server_io).await.unwrap(); // Version
            tcp::read_frame(&mut server_io).await.unwrap(); // Authenticate
            message::write_message(
                &mut server_io,
                MessageType::ServerSync,
                &mumble_proto::tcp::ServerSync { session: Some(1), ..Default::default() },
            )
            .await
            .unwrap();
            server_io
        });

        let (mut connection, _) = Connection::from_stream(client_io, &client_info(), &credentials()).await.unwrap();
        let mut server_io = server.await.unwrap();

        let voice_bytes = [0u8, 1, 2, 3, 255];
        connection.send_udp_tunnel(&voice_bytes).await.unwrap();

        let frame = tcp::read_frame(&mut server_io).await.unwrap();
        assert_eq!(frame.type_id, MessageType::UdpTunnel as u16);
        assert_eq!(
            &frame.payload[..],
            &voice_bytes[..],
            "the tunnel payload must be the raw bytes, not protobuf-wrapped"
        );
    }

    // ---- frame limit and cancel-safe reading (L1, L5) ------------------------------------------

    #[tokio::test]
    async fn from_stream_with_options_enforces_the_limit_after_the_handshake() {
        let (client_io, mut server_io) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            serve_handshake(&mut server_io, &[]).await;
            let big = channel_state(1, &"x".repeat(70_000));
            server_io.write_all(&encoded(MessageType::ChannelState, &big)).await.unwrap();
            server_io
        });
        let options = ConnectionOptions::default().with_frame_limit(FrameLimit::MIN);
        let (mut connection, _) =
            Connection::from_stream_with_options(client_io, &client_info(), &credentials(), options).await.unwrap();
        assert_eq!(connection.frame_limit(), FrameLimit::MIN);

        let err = connection.next_event().await.unwrap_err();
        assert!(matches!(err, MessageError::Framing(FramingError::PayloadTooLarge(n)) if n > 64 * 1024));
        // Sticky: the same error again, not a desynchronised read.
        assert!(matches!(
            connection.next_event().await.unwrap_err(),
            MessageError::Framing(FramingError::PayloadTooLarge(_))
        ));
        let _server_io = server.await.unwrap();
    }

    #[tokio::test]
    async fn the_limit_also_applies_to_presync_frames() {
        let (client_io, mut server_io) = tokio::io::duplex(1 << 20);
        tokio::spawn(async move {
            tcp::read_frame(&mut server_io).await.unwrap();
            tcp::read_frame(&mut server_io).await.unwrap();
            let big = channel_state(1, &"x".repeat(70_000));
            server_io.write_all(&encoded(MessageType::ChannelState, &big)).await.unwrap();
            server_io.write_all(&server_sync_frame()).await.unwrap();
            server_io
        });
        let options = ConnectionOptions::default().with_frame_limit(FrameLimit::MIN);
        let err =
            Connection::from_stream_with_options(client_io, &client_info(), &credentials(), options).await.unwrap_err();
        assert!(matches!(
            err,
            HandshakeError::Message(MessageError::Framing(FramingError::PayloadTooLarge(n))) if n > 64 * 1024
        ));
    }

    #[tokio::test]
    async fn lowering_the_limit_applies_to_a_partly_buffered_frame() {
        let (mut connection, mut server_io) = handshaken(1 << 20).await;
        // The header of a 100 000-byte frame and the first 1 000 bytes of its payload.
        let mut partial = Vec::new();
        partial.extend_from_slice(&u16::from(MessageType::ChannelState).to_be_bytes());
        partial.extend_from_slice(&100_000u32.to_be_bytes());
        partial.extend_from_slice(&[0u8; 1000]);
        server_io.write_all(&partial).await.unwrap();

        // The read waits for the rest (and is dropped by the timeout) with the partial frame buffered.
        let waited = tokio::time::timeout(Duration::from_millis(100), connection.next_event()).await;
        assert!(waited.is_err());
        assert_eq!(connection.reader.buffered_len(), partial.len());

        connection.set_frame_limit(FrameLimit::MIN);
        let err = tokio::time::timeout(Duration::from_secs(5), connection.next_event()).await.unwrap().unwrap_err();
        assert!(matches!(err, MessageError::Framing(FramingError::PayloadTooLarge(100_000))));
    }

    #[tokio::test]
    async fn large_blob_reply_is_delivered_with_the_default_limit() {
        // The `RequestBlob` reply for an avatar: a 200 KiB texture.
        let (mut connection, mut server_io) = handshaken(1 << 20).await;
        let texture = vec![0xAB; 200 * 1024];
        let user =
            mumble_proto::tcp::UserState { session: Some(5), texture: Some(texture.clone()), ..Default::default() };
        server_io.write_all(&encoded(MessageType::UserState, &user)).await.unwrap();

        match connection.next_event().await.unwrap() {
            Event::Message(message) => match *message {
                Message::UserState(state) => assert_eq!(state.texture, Some(texture)),
                other => panic!("expected UserState, got {other:?}"),
            },
            other => panic!("expected a message, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn next_event_survives_select_cancellation_mid_frame() {
        let (mut connection, mut server_io) = handshaken(1 << 16).await;
        let first = channel_state(1, &"a".repeat(3000));
        let second = channel_state(2, "second");
        let server = tokio::spawn(async move {
            let bytes = encoded(MessageType::ChannelState, &first);
            let (head, tail) = bytes.split_at(bytes.len() / 2);
            server_io.write_all(head).await.unwrap();
            server_io.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            server_io.write_all(tail).await.unwrap();
            server_io.write_all(&encoded(MessageType::ChannelState, &second)).await.unwrap();
            server_io
        });

        let mut interval = tokio::time::interval(Duration::from_millis(10));
        let mut ticks = 0usize;
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            while received.len() < 2 {
                tokio::select! {
                    event = connection.next_event() => received.push(expect_channel_state(event.unwrap())),
                    _ = interval.tick() => ticks += 1,
                }
            }
        })
        .await
        .expect("both messages must arrive");

        assert!(ticks >= 3, "the next_event future must have been dropped mid-frame ({ticks} ticks)");
        assert_eq!(received[0].name.as_deref(), Some("a".repeat(3000).as_str()));
        assert_eq!(received[1].channel_id, Some(2));
        let _server_io = server.await.unwrap();
    }

    #[tokio::test]
    async fn bytes_read_past_server_sync_are_not_lost() {
        let (client_io, mut server_io) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            // `ServerSync` and the next message leave in one write, as in one TLS record.
            serve_handshake(&mut server_io, &encoded(MessageType::ChannelState, &channel_state(9, "after sync"))).await;
            server_io
        });
        let (mut connection, outcome) =
            Connection::from_stream(client_io, &client_info(), &credentials()).await.unwrap();
        assert_eq!(outcome.session, 42);
        let _server_io = server.await.unwrap();

        let event = tokio::time::timeout(Duration::from_secs(5), connection.next_event()).await.unwrap().unwrap();
        assert_eq!(expect_channel_state(event).name.as_deref(), Some("after sync"));
    }

    #[tokio::test]
    async fn eof_inside_a_frame_is_still_reported_as_closed() {
        let (mut connection, mut server_io) = handshaken(4096).await;
        let bytes = encoded(MessageType::ChannelState, &channel_state(1, "cut short"));
        server_io.write_all(&bytes[..bytes.len() - 2]).await.unwrap();
        drop(server_io);
        assert_eq!(connection.next_event().await.unwrap(), Event::Closed);
    }

    #[tokio::test]
    async fn eof_between_frames_is_closed() {
        let (mut connection, mut server_io) = handshaken(4096).await;
        server_io.write_all(&encoded(MessageType::ChannelState, &channel_state(1, "last"))).await.unwrap();
        drop(server_io);
        expect_channel_state(connection.next_event().await.unwrap());
        assert_eq!(connection.next_event().await.unwrap(), Event::Closed);
        // And stays closed.
        assert_eq!(connection.next_event().await.unwrap(), Event::Closed);
    }

    #[tokio::test]
    async fn eof_before_server_sync_is_a_handshake_error() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            tcp::read_frame(&mut server_io).await.unwrap();
            tcp::read_frame(&mut server_io).await.unwrap();
            // Dropped without a `ServerSync`.
        });
        let err = Connection::from_stream(client_io, &client_info(), &credentials()).await.unwrap_err();
        assert!(matches!(
            err,
            HandshakeError::Message(MessageError::Framing(FramingError::Io(e))) if e.kind() == io::ErrorKind::UnexpectedEof
        ));
    }

    #[tokio::test]
    async fn debug_shows_lengths_not_contents() {
        let (client_io, mut server_io) = tokio::io::duplex(1 << 16);
        let (wire, controls) = Wire::new(client_io);
        let server = tokio::spawn(async move {
            serve_handshake(&mut server_io, &[]).await;
            server_io
        });
        let (mut connection, _) = Connection::from_stream(wire, &client_info(), &credentials()).await.unwrap();
        let mut server_io = server.await.unwrap();

        // Buffered input: a partial frame whose bytes contain a marker.
        let bytes = encoded(MessageType::TextMessage, &text("SECRET-INBOUND-MARKER"));
        server_io.write_all(&bytes[..bytes.len() - 1]).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(50), connection.next_event()).await;
        // Pending output: a cancelled send holding another marker.
        controls.trickle(true);
        poll_then_drop(connection.send_text_message(&text("SECRET-OUTBOUND-MARKER")), 1);

        let shown = format!("{connection:?}");
        assert!(shown.contains(&format!("buffered_len: {}", bytes.len() - 1)), "{shown}");
        assert!(shown.contains(&format!("pending_len: {}", connection.pending_len())), "{shown}");
        assert!(shown.contains("frame_limit"), "{shown}");
        assert!(!shown.contains("MARKER") && !shown.contains("83, 69, 67"), "{shown}");

        let (reader, writer) = connection.into_split();
        let (shown_reader, shown_writer) = (format!("{reader:?}"), format!("{writer:?}"));
        assert!(shown_reader.contains(&format!("buffered_len: {}", bytes.len() - 1)), "{shown_reader}");
        assert!(shown_writer.contains(&format!("pending_len: {}", writer.pending_len())), "{shown_writer}");
        assert!(!shown_reader.contains("MARKER") && !shown_writer.contains("MARKER"));
    }

    #[test]
    fn options_default_to_the_protocol_maximum_and_chain() {
        let options = ConnectionOptions::default();
        assert_eq!(options.frame_limit, FrameLimit::PROTOCOL_MAX);
        let options = options.with_frame_limit(FrameLimit::MIN);
        assert_eq!(options, ConnectionOptions::default().with_frame_limit(FrameLimit::MIN));
        assert_ne!(options, ConnectionOptions::default());
    }

    // ---- buffered writer (L6) ------------------------------------------------------------------

    #[tokio::test]
    async fn each_message_is_written_with_a_single_write_call() {
        let (mut connection, mut server_io, controls) = handshaken_wire().await;
        let before = controls.write_calls();

        connection.send_ping(1, &PingStats::default()).await.unwrap();
        assert_eq!(controls.write_calls() - before, 1);
        connection.send_text_message(&text("hello")).await.unwrap();
        assert_eq!(controls.write_calls() - before, 2);
        connection.send_udp_tunnel(&[1, 2, 3]).await.unwrap();
        assert_eq!(controls.write_calls() - before, 3);
        connection.send_raw(MessageType::Ping, &mumble_proto::tcp::Ping::default()).await.unwrap();
        assert_eq!(controls.write_calls() - before, 4);
        assert_eq!(connection.pending_len(), 0);

        let types: Vec<u16> = [
            tcp::read_frame(&mut server_io).await.unwrap().type_id,
            tcp::read_frame(&mut server_io).await.unwrap().type_id,
            tcp::read_frame(&mut server_io).await.unwrap().type_id,
            tcp::read_frame(&mut server_io).await.unwrap().type_id,
        ]
        .into();
        assert_eq!(types, [3, 11, 1, 3]);
    }

    #[tokio::test]
    async fn the_handshake_sends_the_password_in_authenticate() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let auth = serve_handshake(&mut server_io, &[]).await;
            (server_io, auth)
        });
        let credentials = Credentials::new("alice")
            .with_password(String::from("hunter2-secret"))
            .with_token(String::from("token-secret"));
        let (connection, _) = Connection::from_stream(client_io, &client_info(), &credentials).await.unwrap();
        let (_server_io, auth) = server.await.unwrap();

        assert_eq!(auth.password.as_deref(), Some("hunter2-secret"));
        assert_eq!(auth.tokens, ["token-secret"]);
        assert_eq!(auth.opus, Some(true));
        // The handshake writes through its own exact-size buffer, never through the reused one, which
        // therefore has never grown or held anything.
        assert_eq!(connection.pending_len(), 0);
        assert_eq!(connection.write.out.capacity(), WRITE_BUFFER_INITIAL);
    }

    #[tokio::test]
    async fn a_cancelled_send_does_not_tear_the_stream() {
        let (mut connection, mut server_io, controls) = handshaken_wire().await;
        let long = text(&"long text ".repeat(20));

        controls.trickle(true);
        poll_then_drop(connection.send_text_message(&long), 1);
        let tail = connection.pending_len();
        assert!(tail > 0, "the first byte per poll leaves a tail");

        // The next send writes the tail first, then its own frame.
        connection.send_ping(77, &PingStats::default()).await.unwrap();
        assert_eq!(connection.pending_len(), 0);

        match message::read_message(&mut server_io).await.unwrap() {
            Message::TextMessage(received) => assert_eq!(received, long),
            other => panic!("expected TextMessage, got {other:?}"),
        }
        match message::read_message(&mut server_io).await.unwrap() {
            Message::Ping(ping) => assert_eq!(ping.timestamp, Some(77)),
            other => panic!("expected Ping, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_send_cancelled_at_any_byte_boundary_never_tears_the_stream() {
        let long = text("cancel me anywhere");
        let frame_len = encoded(MessageType::TextMessage, &long).len();
        for polls in 1..=(2 * frame_len + 2) {
            let (mut connection, mut server_io, controls) = handshaken_wire().await;
            controls.trickle(true);
            poll_then_drop(connection.send_text_message(&long), polls);
            connection.send_ping(5, &PingStats::default()).await.unwrap();

            // Whatever prefix of the first frame was written, both frames decode in order.
            assert!(matches!(message::read_message(&mut server_io).await.unwrap(), Message::TextMessage(_)));
            assert!(matches!(message::read_message(&mut server_io).await.unwrap(), Message::Ping(_)));
        }
    }

    fn tokens(tokens: &[&str]) -> Vec<Zeroizing<String>> {
        tokens.iter().map(|token| Zeroizing::new((*token).to_owned())).collect()
    }

    #[tokio::test]
    async fn access_tokens_are_replaced_by_an_authenticate_with_nothing_else() {
        let (mut connection, mut server_io) = handshaken(1 << 16).await;
        connection.send_access_tokens(&tokens(&["blue", "red"])).await.unwrap();
        connection.send_access_tokens(&[]).await.unwrap();
        assert!(connection.write.secret.is_none(), "wiped once written");

        for expected in [vec!["blue".to_owned(), "red".to_owned()], vec![]] {
            match message::read_message(&mut server_io).await.unwrap() {
                Message::Authenticate(received) => {
                    assert_eq!(received, mumble_proto::tcp::Authenticate { tokens: expected, ..Default::default() })
                }
                other => panic!("expected Authenticate, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn access_tokens_cancelled_at_any_byte_boundary_never_tear_the_stream() {
        for polls in 1..=80 {
            let (mut connection, mut server_io, controls) = handshaken_wire().await;
            controls.trickle(true);
            // Something is already pending, then the tokens are cancelled, then two more messages follow.
            poll_then_drop(connection.send_text_message(&text("before")), 1);
            poll_then_drop(connection.send_access_tokens(&tokens(&["blue"])), polls);
            let stored = connection.write.secret.is_some();
            let debug = format!("{:?}", connection.write);
            assert!(!debug.contains("98, 108, 117, 101") && !debug.contains("blue"), "{debug}");
            connection.send_text_message(&text("after")).await.unwrap();
            connection.send_ping(5, &PingStats::default()).await.unwrap();
            assert_eq!(connection.pending_len(), 0);

            let mut kinds = Vec::new();
            loop {
                match message::read_message(&mut server_io).await.unwrap() {
                    Message::TextMessage(received) => kinds.push(received.message),
                    Message::Authenticate(received) => kinds.push(received.tokens.concat()),
                    Message::Ping(_) => break,
                    other => panic!("unexpected {other:?}"),
                }
            }
            if stored {
                assert_eq!(kinds, ["before", "blue", "after"], "after {polls} polls");
            } else {
                // Cancelled before the frame was taken over, or after it was written.
                assert!(kinds == ["before", "after"] || kinds == ["before", "blue", "after"], "{kinds:?}");
            }
        }
    }

    #[tokio::test]
    async fn flush_pending_writes_a_cancelled_tail() {
        let (mut connection, mut server_io, controls) = handshaken_wire().await;
        controls.trickle(true);
        poll_then_drop(connection.send_text_message(&text("flush me")), 1);
        assert!(connection.pending_len() > 0);

        connection.flush_pending().await.unwrap();
        assert_eq!(connection.pending_len(), 0);
        match message::read_message(&mut server_io).await.unwrap() {
            Message::TextMessage(received) => assert_eq!(received.message, "flush me"),
            other => panic!("expected TextMessage, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn send_refuses_payload_above_protocol_max_and_writes_nothing() {
        let (mut connection, _server_io, controls) = handshaken_wire().await;
        let before = controls.write_calls();

        let too_big = vec![0u8; tcp::PROTOCOL_MAX_PAYLOAD_LEN as usize + 1];
        let err = connection.send_udp_tunnel(&too_big).await.unwrap_err();
        assert!(matches!(err, SendError::Rejected(LimitExceeded::FrameTooLarge { length }) if length == too_big.len()));
        assert!(!err.is_fatal());
        // A message without a text limit, so only the frame cap can refuse it.
        let big_data = mumble_proto::tcp::PluginDataTransmission { data: Some(too_big), ..Default::default() };
        let err = connection.send_raw(MessageType::PluginDataTransmission, &big_data).await.unwrap_err();
        assert!(matches!(err, SendError::Rejected(LimitExceeded::FrameTooLarge { .. })));

        assert_eq!(controls.write_calls(), before, "nothing may reach the stream");
        assert_eq!(connection.pending_len(), 0, "nothing may be left in the buffer");
        connection.send_ping(1, &PingStats::default()).await.unwrap();
    }

    #[tokio::test]
    async fn the_write_buffer_is_released_after_a_large_frame() {
        let (mut connection, mut server_io) = handshaken(1 << 20).await;
        let payload = vec![7u8; 200 * 1024];
        connection.send_udp_tunnel(&payload).await.unwrap();

        assert_eq!(connection.pending_len(), 0);
        // Equality: a fresh buffer. An advanced-out buffer reports a capacity of about 0 while it still
        // owns the large allocation, so an upper bound alone cannot tell the two apart.
        assert_eq!(connection.write.out.capacity(), WRITE_BUFFER_INITIAL, "a large buffer must not be kept");
        assert_eq!(tcp::read_frame(&mut server_io).await.unwrap().payload.len(), payload.len());
        // A small frame reuses the buffer without regrowing it.
        connection.send_ping(1, &PingStats::default()).await.unwrap();
        // The written prefix has been advanced over, so the capacity is the initial one minus the ping.
        assert!(connection.write.out.capacity() <= WRITE_BUFFER_INITIAL);
    }

    /// A message whose limit check reports whether the shared lock is free while the check runs.
    #[derive(Clone, PartialEq, prost::Message)]
    struct LockProbe {
        #[prost(uint32, optional, tag = "1")]
        value: Option<u32>,
    }

    thread_local! {
        static PROBE_LIMITS: std::cell::RefCell<Option<SharedLimits>> = const { std::cell::RefCell::new(None) };
        static LOCK_FREE_DURING_CHECK: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    }

    impl OutgoingMessage for LockProbe {
        fn check_limits(&self, _limits: &ServerTextLimits) -> Result<(), LimitExceeded> {
            let free = PROBE_LIMITS.with(|l| l.borrow().as_ref().is_some_and(|l| l.0.try_lock().is_ok()));
            LOCK_FREE_DURING_CHECK.with(|c| c.set(Some(free)));
            Ok(())
        }
    }

    #[tokio::test]
    async fn the_limit_check_runs_without_holding_the_shared_lock() {
        let (mut connection, _server_io) = handshaken(1 << 12).await;
        PROBE_LIMITS.with(|l| *l.borrow_mut() = Some(connection.limits.clone()));

        connection.send_raw(MessageType::Ping, &LockProbe { value: Some(1) }).await.unwrap();

        assert_eq!(LOCK_FREE_DURING_CHECK.with(|c| c.get()), Some(true), "the check must run outside the lock");
    }

    #[tokio::test]
    async fn sending_on_a_closed_stream_is_an_io_error() {
        let (mut connection, server_io) = handshaken(4096).await;
        drop(server_io);
        let err = connection.send_ping(1, &PingStats::default()).await.unwrap_err();
        assert!(matches!(err, SendError::Failed(MessageError::Framing(FramingError::Io(_)))));
        assert!(err.is_fatal());
    }

    // ---- split (L7) ----------------------------------------------------------------------------

    #[test]
    fn split_halves_are_send() {
        fn assert_send<T: Send>() {}
        assert_send::<Connection<DuplexStream>>();
        assert_send::<ConnectionReader<ReadHalf<DuplexStream>>>();
        assert_send::<ConnectionWriter<WriteHalf<DuplexStream>>>();
    }

    #[tokio::test]
    async fn split_halves_read_and_write_from_separate_tasks() {
        let (connection, server_io) = handshaken(1 << 12).await;
        let (mut reader, mut writer) = connection.into_split();
        let (mut server_read, mut server_write) = tokio::io::split(server_io);

        let reader_task = tokio::spawn(async move {
            let mut names = Vec::new();
            loop {
                match reader.next_event().await.unwrap() {
                    Event::Message(message) => match *message {
                        Message::ChannelState(state) => names.push(state.name.unwrap()),
                        other => panic!("unexpected {other:?}"),
                    },
                    Event::Closed => return names,
                }
            }
        });
        let writer_task = tokio::spawn(async move {
            for i in 0..20u64 {
                writer.send_ping(i, &PingStats::default()).await.unwrap();
                writer.send_text_message(&text(&format!("message {i}"))).await.unwrap();
            }
            writer
        });
        let server_reader = tokio::spawn(async move {
            let mut pings = 0;
            let mut texts = 0;
            for _ in 0..40 {
                match message::read_message(&mut server_read).await.unwrap() {
                    Message::Ping(_) => pings += 1,
                    Message::TextMessage(_) => texts += 1,
                    other => panic!("unexpected {other:?}"),
                }
            }
            (pings, texts)
        });
        let server_writer = tokio::spawn(async move {
            for i in 0..20u32 {
                let state = channel_state(i, &format!("channel {i}"));
                server_write.write_all(&encoded(MessageType::ChannelState, &state)).await.unwrap();
            }
            server_write.shutdown().await.unwrap();
        });

        assert_eq!(server_reader.await.unwrap(), (20, 20));
        server_writer.await.unwrap();
        let names = reader_task.await.unwrap();
        assert_eq!(names.len(), 20);
        assert_eq!(names[19], "channel 19");
        let _writer = writer_task.await.unwrap();
    }

    #[tokio::test]
    async fn split_keeps_bytes_buffered_before_the_split() {
        let (mut connection, mut server_io) = handshaken(1 << 16).await;
        let mut both = encoded(MessageType::ChannelState, &channel_state(1, "first"));
        both.extend(encoded(MessageType::ChannelState, &channel_state(2, "second")));
        server_io.write_all(&both).await.unwrap();

        expect_channel_state(connection.next_event().await.unwrap());
        assert!(connection.reader.buffered_len() > 0, "the second frame was read ahead");

        // The server stays silent from here on: the second frame can only come from the buffer.
        let (mut reader, _writer) = connection.into_split();
        let event = tokio::time::timeout(Duration::from_secs(5), reader.next_event()).await.unwrap().unwrap();
        assert_eq!(expect_channel_state(event).name.as_deref(), Some("second"));
        assert_eq!(reader.frame_limit(), FrameLimit::PROTOCOL_MAX);
        reader.set_frame_limit(FrameLimit::MIN);
        assert_eq!(reader.frame_limit(), FrameLimit::MIN);
    }

    #[tokio::test]
    async fn split_keeps_a_pending_write_tail() {
        let (mut connection, mut server_io, controls) = handshaken_wire().await;
        controls.trickle(true);
        poll_then_drop(connection.send_text_message(&text("tail survives the split")), 1);
        let pending = connection.pending_len();
        assert!(pending > 0);

        let (_reader, mut writer) = connection.into_split();
        assert_eq!(writer.pending_len(), pending);
        writer.send_ping(3, &PingStats::default()).await.unwrap();

        match message::read_message(&mut server_io).await.unwrap() {
            Message::TextMessage(received) => assert_eq!(received.message, "tail survives the split"),
            other => panic!("expected TextMessage, got {other:?}"),
        }
        assert!(matches!(message::read_message(&mut server_io).await.unwrap(), Message::Ping(_)));
    }

    #[tokio::test]
    async fn dropping_one_half_keeps_the_stream_open() {
        let (connection, mut server_io) = handshaken(4096).await;
        let (reader, mut writer) = connection.into_split();

        // The reader half goes away; the writer still works and the server sees no EOF.
        drop(reader);
        writer.send_ping(1, &PingStats::default()).await.unwrap();
        assert!(matches!(message::read_message(&mut server_io).await.unwrap(), Message::Ping(_)));
        let eof = tokio::time::timeout(Duration::from_millis(100), message::read_message(&mut server_io)).await;
        assert!(eof.is_err(), "the stream must stay open while one half lives");

        // Only when the last half is dropped does the server read EOF.
        drop(writer);
        let err = message::read_message(&mut server_io).await.unwrap_err();
        assert!(matches!(err, MessageError::Framing(FramingError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof));
    }

    #[tokio::test]
    async fn dropping_the_writer_half_keeps_reading_possible() {
        let (connection, mut server_io) = handshaken(4096).await;
        let (mut reader, writer) = connection.into_split();
        drop(writer);
        server_io.write_all(&encoded(MessageType::ChannelState, &channel_state(4, "still readable"))).await.unwrap();
        let event = reader.next_event().await.unwrap();
        assert_eq!(expect_channel_state(event).name.as_deref(), Some("still readable"));
    }

    #[tokio::test]
    async fn shutdown_writes_the_pending_tail_then_ends_the_stream() {
        let (mut connection, mut server_io, controls) = handshaken_wire().await;
        controls.trickle(true);
        poll_then_drop(connection.send_text_message(&text("last words")), 1);
        assert!(connection.pending_len() > 0);

        connection.shutdown().await.unwrap();
        assert_eq!(connection.pending_len(), 0);

        match message::read_message(&mut server_io).await.unwrap() {
            Message::TextMessage(received) => assert_eq!(received.message, "last words"),
            other => panic!("expected TextMessage, got {other:?}"),
        }
        let mut rest = Vec::new();
        assert_eq!(server_io.read_to_end(&mut rest).await.unwrap(), 0, "a clean end of stream follows the tail");
    }

    #[tokio::test]
    async fn writer_shutdown_ends_the_write_side_only() {
        let (connection, mut server_io) = handshaken(4096).await;
        let (mut reader, mut writer) = connection.into_split();
        writer.shutdown().await.unwrap();

        let mut rest = Vec::new();
        assert_eq!(server_io.read_to_end(&mut rest).await.unwrap(), 0);
        // The server can still talk to the reader half.
        server_io.write_all(&encoded(MessageType::ChannelState, &channel_state(8, "reply"))).await.unwrap();
        assert_eq!(expect_channel_state(reader.next_event().await.unwrap()).name.as_deref(), Some("reply"));
    }

    // ---- server limits and rejected sends (L2b) ------------------------------------------------

    fn server_config_frame(config: mumble_proto::tcp::ServerConfig) -> Vec<u8> {
        encoded(MessageType::ServerConfig, &config)
    }

    fn limits_config(
        allow_html: Option<bool>,
        message_length: Option<u32>,
        image_message_length: Option<u32>,
    ) -> mumble_proto::tcp::ServerConfig {
        mumble_proto::tcp::ServerConfig { allow_html, message_length, image_message_length, ..Default::default() }
    }

    async fn expect_server_config(event: Event) -> mumble_proto::tcp::ServerConfig {
        match event {
            Event::Message(message) => match *message {
                Message::ServerConfig(config) => config,
                other => panic!("expected ServerConfig, got {other:?}"),
            },
            other => panic!("expected a message, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn limits_start_at_the_client_defaults() {
        let (connection, _server_io) = handshaken(4096).await;
        assert_eq!(connection.server_limits(), ServerTextLimits::CLIENT_DEFAULT);
        let (reader, writer) = connection.into_split();
        assert_eq!(reader.server_limits(), ServerTextLimits::CLIENT_DEFAULT);
        assert_eq!(writer.server_limits(), ServerTextLimits::CLIENT_DEFAULT);
    }

    #[tokio::test]
    async fn a_server_config_after_server_sync_updates_the_limits() {
        let (mut connection, mut server_io) = handshaken(4096).await;
        let config = limits_config(Some(false), Some(100), Some(1_048_576));
        server_io.write_all(&server_config_frame(config.clone())).await.unwrap();

        // The event is delivered unchanged, and the limits are already updated when it is.
        assert_eq!(expect_server_config(connection.next_event().await.unwrap()).await, config);
        let mut expected = ServerTextLimits::CLIENT_DEFAULT;
        expected.apply_server_config(&config);
        assert_eq!(connection.server_limits(), expected);
        assert!(!connection.server_limits().allow_html());
        assert_eq!(connection.server_limits().message_length().map(std::num::NonZeroU32::get), Some(100));
    }

    #[tokio::test]
    async fn a_partial_live_server_config_updates_only_its_fields() {
        let (mut connection, mut server_io) = handshaken(4096).await;
        server_io.write_all(&server_config_frame(limits_config(Some(false), Some(100), Some(2000)))).await.unwrap();
        connection.next_event().await.unwrap();
        let full = connection.server_limits();

        let partial = mumble_proto::tcp::ServerConfig { message_length: Some(300), ..Default::default() };
        server_io.write_all(&server_config_frame(partial.clone())).await.unwrap();
        assert_eq!(expect_server_config(connection.next_event().await.unwrap()).await, partial);

        let updated = connection.server_limits();
        assert_eq!(updated.message_length().map(std::num::NonZeroU32::get), Some(300));
        assert_eq!(updated.allow_html(), full.allow_html());
        assert_eq!(updated.image_message_length(), full.image_message_length());
    }

    #[tokio::test]
    async fn a_server_config_before_server_sync_is_applied() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            tcp::read_frame(&mut server_io).await.unwrap();
            tcp::read_frame(&mut server_io).await.unwrap();
            let mut reply = server_config_frame(limits_config(Some(false), Some(64), Some(0)));
            reply.extend(server_sync_frame());
            server_io.write_all(&reply).await.unwrap();
            server_io
        });
        let (connection, outcome) = Connection::from_stream(client_io, &client_info(), &credentials()).await.unwrap();
        let _server_io = server.await.unwrap();

        assert_eq!(outcome.session, 42);
        let limits = connection.server_limits();
        assert!(!limits.allow_html());
        assert_eq!(limits.message_length().map(std::num::NonZeroU32::get), Some(64));
        assert_eq!(limits.image_message_length(), None);
    }

    #[tokio::test]
    async fn an_over_limit_text_message_is_rejected_and_nothing_is_written() {
        let (mut connection, _server_io, controls) = handshaken_wire().await;
        let before = controls.write_calls();

        // 6000 units over the client default of 5000, no markup.
        let err = connection.send_text_message(&text(&"x".repeat(6000))).await.unwrap_err();
        assert!(matches!(err, SendError::Rejected(LimitExceeded::TextTooLong { length: 6000, limit: 5000 })));
        assert!(!err.is_fatal());
        assert_eq!(controls.write_calls(), before, "nothing may reach the stream");
        assert_eq!(connection.pending_len(), 0);
    }

    #[tokio::test]
    async fn the_connection_stays_usable_after_a_rejection() {
        let (mut connection, mut server_io) = handshaken(1 << 16).await;
        connection.send_text_message(&text(&"x".repeat(6000))).await.unwrap_err();

        connection.send_ping(7, &PingStats::default()).await.unwrap();
        match message::read_message(&mut server_io).await.unwrap() {
            Message::Ping(ping) => assert_eq!(ping.timestamp, Some(7)),
            other => panic!("the rejected message must not have been written, got {other:?}"),
        }

        server_io.write_all(&encoded(MessageType::ChannelState, &channel_state(5, "still here"))).await.unwrap();
        assert_eq!(expect_channel_state(connection.next_event().await.unwrap()).name.as_deref(), Some("still here"));
        connection.send_text_message(&text("short")).await.unwrap();
    }

    #[tokio::test]
    async fn a_rejection_leaves_a_pending_tail_untouched() {
        let (mut connection, mut server_io, controls) = handshaken_wire().await;
        controls.trickle(true);
        poll_then_drop(connection.send_text_message(&text("tail")), 1);
        let pending = connection.pending_len();
        assert!(pending > 0);

        connection.send_text_message(&text(&"x".repeat(6000))).await.unwrap_err();
        assert_eq!(connection.pending_len(), pending, "a rejection neither drains nor extends the buffer");

        controls.trickle(false);
        connection.flush_pending().await.unwrap();
        match message::read_message(&mut server_io).await.unwrap() {
            Message::TextMessage(received) => assert_eq!(received.message, "tail"),
            other => panic!("expected TextMessage, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn the_limits_announced_by_the_server_decide_what_is_rejected() {
        let (mut connection, mut server_io) = handshaken(1 << 16).await;
        server_io.write_all(&server_config_frame(limits_config(Some(false), Some(10), None))).await.unwrap();
        connection.next_event().await.unwrap();

        connection.send_text_message(&text("0123456789")).await.unwrap();
        assert!(matches!(
            connection.send_text_message(&text("01234567890")).await.unwrap_err(),
            SendError::Rejected(LimitExceeded::TextTooLong { length: 11, limit: 10 })
        ));

        // Lifting the limit live makes the same text acceptable.
        server_io.write_all(&server_config_frame(limits_config(None, Some(0), Some(0)))).await.unwrap();
        connection.next_event().await.unwrap();
        connection.send_text_message(&text("01234567890")).await.unwrap();
    }

    #[tokio::test]
    async fn send_raw_rejects_an_over_limit_comment_texture_and_description() {
        let (mut connection, _server_io, controls) = handshaken_wire().await;
        let before = controls.write_calls();

        let comment = mumble_proto::tcp::UserState { comment: Some("x".repeat(6000)), ..Default::default() };
        let err = connection.send_raw(MessageType::UserState, &comment).await.unwrap_err();
        assert!(matches!(err, SendError::Rejected(LimitExceeded::TextTooLong { .. })));

        let texture = mumble_proto::tcp::UserState { texture: Some(vec![0; 131_073]), ..Default::default() };
        let err = connection.send_raw(MessageType::UserState, &texture).await.unwrap_err();
        assert!(matches!(err, SendError::Rejected(LimitExceeded::TextureTooLarge { length: 131_073, limit: 131_072 })));

        let description = mumble_proto::tcp::ChannelState { description: Some("x".repeat(6000)), ..Default::default() };
        let err = connection.send_raw(MessageType::ChannelState, &description).await.unwrap_err();
        assert!(matches!(err, SendError::Rejected(LimitExceeded::TextTooLong { .. })));

        assert_eq!(controls.write_calls(), before, "nothing may reach the stream");

        // Within the limits the same messages go out.
        let ok = mumble_proto::tcp::UserState { comment: Some("fine".into()), ..Default::default() };
        connection.send_raw(MessageType::UserState, &ok).await.unwrap();
        assert!(controls.write_calls() > before);
    }

    #[tokio::test]
    async fn a_server_config_read_by_the_reader_half_applies_to_the_writer_half() {
        let (connection, mut server_io) = handshaken(1 << 16).await;
        let (mut reader, mut writer) = connection.into_split();

        let long = "x".repeat(6000);
        assert!(matches!(
            writer.send_text_message(&text(&long)).await.unwrap_err(),
            SendError::Rejected(LimitExceeded::TextTooLong { .. })
        ));

        server_io.write_all(&server_config_frame(limits_config(None, Some(7000), None))).await.unwrap();
        // The reader runs in its own task; the writer judges by what it announced.
        let reader_task = tokio::spawn(async move {
            reader.next_event().await.unwrap();
            reader
        });
        let reader = reader_task.await.unwrap();
        assert_eq!(writer.server_limits(), reader.server_limits());

        let writer_task = tokio::spawn(async move {
            writer.send_text_message(&text(&long)).await.unwrap();
            writer
        });
        let _writer = writer_task.await.unwrap();
        match message::read_message(&mut server_io).await.unwrap() {
            Message::TextMessage(received) => assert_eq!(received.message.len(), 6000),
            other => panic!("expected TextMessage, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_io_failure_is_fatal() {
        let (connection, server_io) = handshaken(4096).await;
        let (_reader, mut writer) = connection.into_split();
        drop(server_io);
        let err = writer.send_text_message(&text("hello")).await.unwrap_err();
        assert!(matches!(err, SendError::Failed(MessageError::Framing(FramingError::Io(_)))));
        assert!(err.is_fatal());
    }

    #[test]
    fn rejection_display_names_the_limit() {
        let rejected = SendError::Rejected(LimitExceeded::TextTooLong { length: 6000, limit: 5000 });
        let shown = rejected.to_string();
        assert!(shown.contains("6000") && shown.contains("5000"), "{shown}");
        assert!(shown.contains("nothing was sent"), "{shown}");

        let frame = SendError::Rejected(LimitExceeded::FrameTooLarge { length: 9_000_000 });
        assert!(frame.to_string().contains("9000000"));

        let failed = SendError::Failed(MessageError::Framing(FramingError::Io(io::ErrorKind::BrokenPipe.into())));
        assert!(!failed.to_string().contains("refused locally"));
        assert!(std::error::Error::source(&failed).is_some());
    }
}
