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
//! # Reading
//!
//! Reading goes through a buffer: [`Connection::next_event`] is **cancel-safe**, so a `select!` arm that
//! drops the future loses no byte. Incoming frames are bounded by a [`FrameLimit`] (default: the protocol
//! maximum).
//!
//! # End of the connection
//!
//! `next_event` returns [`Event::Closed`] when the transport ends, whatever its shape: a clean EOF
//! between frames, an EOF inside a frame, or the `UnexpectedEof` a TLS stream reports when the server
//! drops the TCP connection without a `close_notify` (a kick, a ban or a timeout does this).

use tokio::io::{AsyncRead, AsyncWrite};

use crate::handshake::{self, ClientInfo, Credentials, HandshakeError, HandshakeOutcome};
use crate::message::{self, Message, MessageError};
use crate::ping::{self, PingStats};
use crate::tcp::{FrameLimit, FrameReader, FramingError, MessageType};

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

/// Settings of a [`Connection`] chosen by the application.
///
/// Build it with `ConnectionOptions::default()` and the `with_*` methods; the struct is
/// `#[non_exhaustive]` so options can be added without breaking callers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConnectionOptions {
    /// The largest incoming frame payload (default: [`FrameLimit::PROTOCOL_MAX`]).
    pub frame_limit: FrameLimit,
}

impl ConnectionOptions {
    /// Sets the largest incoming frame payload. See [`FrameLimit`] for what lowering it costs.
    pub fn with_frame_limit(mut self, limit: FrameLimit) -> Self {
        self.frame_limit = limit;
        self
    }
}

/// Decodes the next frame of `reader` into an [`Event`]. Cancel-safe: the only `.await` is the
/// reader's own.
async fn next_event_from<R: AsyncRead + Unpin>(reader: &mut FrameReader, stream: &mut R) -> Result<Event, Error> {
    match reader.read_frame(stream).await {
        Ok(Some(frame)) => Ok(Event::Message(Box::new(message::decode_frame(frame)?))),
        Ok(None) => Ok(Event::Closed),
        Err(FramingError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(Event::Closed),
        Err(e) => Err(e.into()),
    }
}

/// An established Mumble control connection: the handshake (§6.1) has already completed, and the
/// underlying stream is ready for the ongoing message exchange (§6.1 point 3's "not a one-shot burst"
/// state-update stream, periodic `Ping` keepalives, and outgoing control messages like `TextMessage`).
///
/// Generic over the transport for the same testability reason as every earlier step's transport-facing
/// type (DEV-6/DEV-8 and friends): a `tokio::io::duplex` half satisfies the bound for tests, and a
/// `tokio_rustls::client::TlsStream<tokio::net::TcpStream>` satisfies it unchanged for real use — this
/// crate deliberately never calls `TcpStream::connect` itself (see the `live_compat` example, which
/// owns that step), keeping `mumble-client`'s own dependency footprint transport-agnostic.
///
/// `Debug` prints the buffered length and the frame limit, never buffered contents (they can hold message
/// text).
pub struct Connection<S> {
    stream: S,
    reader: FrameReader,
}

impl<S> std::fmt::Debug for Connection<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("buffered_len", &self.reader.buffered_len())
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
        let outcome = handshake::perform_buffered_handshake(&mut stream, &mut reader, client_info, credentials).await?;
        Ok((Connection { stream, reader }, outcome))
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
    pub async fn next_event(&mut self) -> Result<Event, Error> {
        next_event_from(&mut self.reader, &mut self.stream).await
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

    /// Sends one TCP keepalive `Ping` (§6.1 point 6). Callers on a real connection should call this
    /// every [`ping::PING_INTERVAL`], e.g. via a `tokio::time::interval` alongside `next_event` in a
    /// `select!` loop — `Connection` doesn't run its own timer, per §10's point that timeout/interval
    /// concerns become plain caller-side `Duration`s in an async model, not callbacks this type polls.
    pub async fn send_ping(&mut self, timestamp: u64, stats: &PingStats) -> Result<(), Error> {
        ping::send_ping(&mut self.stream, timestamp, stats).await
    }

    /// Sends a `TextMessage` (§4.3) — one of the handful of actions this port treats as always
    /// read-only-safe-adjacent (chat), unlike channel/user state mutation which this crate doesn't
    /// build convenience wrappers for at all (§10: no business-logic layer beyond the wire protocol
    /// itself; a caller sends any other outgoing message type via `send_raw`).
    pub async fn send_text_message(&mut self, message: &mumble_proto::tcp::TextMessage) -> Result<(), Error> {
        message::write_message(&mut self.stream, MessageType::TextMessage, message).await
    }

    /// Encodes and sends any other outgoing control message by its wire type — the escape hatch for
    /// every message this type has no dedicated `send_*` helper for, so `Connection` never needs to
    /// grow one-off wrappers for the rest of the 27-entry catalog (§4.3) to stay a complete client.
    pub async fn send_raw<M: prost::Message>(&mut self, message_type: MessageType, message: &M) -> Result<(), Error> {
        message::write_message(&mut self.stream, message_type, message).await
    }

    /// Sends `payload` as a TCP `UDPTunnel` message (§4.2 ID 1, `MessageType::UdpTunnel`) — the raw
    /// encrypted voice packet bytes verbatim, byte-for-byte identical to what would go out over a real
    /// UDP socket (§5.1's `voice`/`udp` modules already produce transport-agnostic bytes for exactly
    /// this reason), wrapped in the ordinary TCP frame header instead of sent as a datagram. Unlike
    /// every other outgoing message this type sends, the tunnel payload is not a protobuf message at
    /// all, so this bypasses `send_raw`'s `M: prost::Message` bound and calls the lower-level frame
    /// writer directly. Deciding *when* to tunnel instead of using UDP (`udp::UdpFallbackPolicy`) is the
    /// caller's job — this only performs whichever transport it decides on.
    ///
    /// A payload above [`crate::tcp::PROTOCOL_MAX_PAYLOAD_LEN`] is refused with
    /// [`FramingError::PayloadTooLarge`] and nothing is written.
    pub async fn send_udp_tunnel(&mut self, payload: &[u8]) -> Result<(), Error> {
        Ok(crate::tcp::write_frame(&mut self.stream, MessageType::UdpTunnel.into(), payload).await?)
    }

    /// Unwraps back to the underlying stream (e.g. to shut it down explicitly, or hand it off).
    /// Bytes read from the stream but not yet returned by `next_event` are discarded. Dropping a `Connection` instead simply drops the stream, which
    /// is a clean disconnect for both `tokio::net::TcpStream` and `TlsStream`.
    pub fn into_inner(self) -> S {
        self.stream
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::time::Duration;

    use tokio::io::{AsyncWriteExt, DuplexStream};

    use super::*;
    use crate::tcp;
    use crate::test_support::{client_info, credentials};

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

    #[tokio::test]
    async fn send_text_message_writes_a_decodable_frame() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);

        let server = tokio::spawn(async move {
            tcp::read_frame(&mut server_io).await.unwrap(); // Version
            tcp::read_frame(&mut server_io).await.unwrap(); // Authenticate
            message::write_message(&mut server_io, MessageType::ServerSync, &mumble_proto::tcp::ServerSync::default())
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
            message::write_message(&mut server_io, MessageType::ServerSync, &mumble_proto::tcp::ServerSync::default())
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
        let (mut connection, mut server_io) = handshaken(1 << 16).await;

        // Buffered input: a partial frame whose bytes contain a marker.
        let bytes = encoded(MessageType::TextMessage, &text("SECRET-INBOUND-MARKER"));
        server_io.write_all(&bytes[..bytes.len() - 1]).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(50), connection.next_event()).await;

        let shown = format!("{connection:?}");
        assert!(shown.contains(&format!("buffered_len: {}", bytes.len() - 1)), "{shown}");
        assert!(shown.contains("frame_limit"), "{shown}");
        assert!(!shown.contains("MARKER") && !shown.contains("83, 69, 67"), "{shown}");
    }

    #[test]
    fn options_default_to_the_protocol_maximum_and_chain() {
        let options = ConnectionOptions::default();
        assert_eq!(options.frame_limit, FrameLimit::PROTOCOL_MAX);
        let options = options.with_frame_limit(FrameLimit::MIN);
        assert_eq!(options, ConnectionOptions::default().with_frame_limit(FrameLimit::MIN));
        assert_ne!(options, ConnectionOptions::default());
    }
}
