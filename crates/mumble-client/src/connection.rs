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

use tokio::io::{AsyncRead, AsyncWrite};

use crate::handshake::{self, ClientInfo, Credentials, HandshakeError, HandshakeOutcome};
use crate::message::{self, Message, MessageError};
use crate::ping::{self, PingStats};
use crate::tcp::{FramingError, MessageType};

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
    /// The server closed the TCP connection (clean EOF, not an error).
    Closed,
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
#[derive(Debug)]
pub struct Connection<S> {
    stream: S,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<S> {
    /// Runs the handshake (§6.1) over an already-connected (and, in practice, already-TLS-wrapped)
    /// stream, and returns the live connection alongside whatever the handshake produced (session ID,
    /// initial `CryptSetup`/`ChannelState`/`UserState` burst — §6.1 point 3).
    pub async fn from_stream(
        mut stream: S,
        client_info: &ClientInfo,
        credentials: &Credentials,
    ) -> Result<(Self, HandshakeOutcome), HandshakeError> {
        let outcome = handshake::perform_handshake(&mut stream, client_info, credentials).await?;
        Ok((Connection { stream }, outcome))
    }

    /// Reads and decodes exactly one incoming item: either the next control message, or `Closed` if
    /// the server ended the connection cleanly. A caller wanting the ongoing state-update stream
    /// (§6.1 point 3) simply calls this in a loop.
    pub async fn next_event(&mut self) -> Result<Event, Error> {
        match message::read_message(&mut self.stream).await {
            Ok(message) => Ok(Event::Message(Box::new(message))),
            Err(MessageError::Framing(FramingError::Io(e))) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                Ok(Event::Closed)
            }
            Err(e) => Err(e),
        }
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
    pub async fn send_udp_tunnel(&mut self, payload: &[u8]) -> Result<(), Error> {
        Ok(crate::tcp::write_frame(&mut self.stream, MessageType::UdpTunnel.into(), payload).await?)
    }

    /// Unwraps back to the underlying stream (e.g. to shut it down explicitly, or hand it off).
    /// Dropping a `Connection` instead simply drops the stream, which is a clean disconnect for both
    /// `tokio::net::TcpStream` and `TlsStream`.
    pub fn into_inner(self) -> S {
        self.stream
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp;
    use crate::test_support::{client_info, credentials};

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
}
