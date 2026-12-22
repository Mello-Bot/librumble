//! Bridges `tcp::Frame`'s raw bytes into typed protobuf messages (PORTING.md §4.3's catalog),
//! dispatched by the `MessageType` wire ID (§4.2).
//!
//! Every wire type in the 0..=26 catalog decodes into its own `Message` variant — there used to be a
//! narrower "only decode what's called" policy here, but that meant each not-yet-decoded type was
//! only discovered missing when a downstream consumer (`rumble`) hit it live against a real server
//! (`PermissionDenied`, then `ServerConfig`), one at a time. Decoding the full catalog up front is
//! mechanical and has no real cost — `MessageType::try_from` already enumerates every valid ID, and
//! every proto message here is a plain `prost::Message` impl — so there is no reason to keep
//! rationing it out reactively. `Other(Frame)` remains only for a wire ID *outside* the known 0..=26
//! range (a future protocol extension neither this port nor the reference sources know about yet).
//!
//! `UdpTunnel` is the one entry that deliberately does **not** follow the same
//! decode-via-`prost::Message` pattern as everything else — see its variant doc for why.

use bytes::{Buf, BufMut, Bytes};
use prost::Message as _;
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::lenient;
use crate::tcp::{self, Frame, FramingError, MessageType, PayloadTooLarge};

/// A decoded TCP control message.
///
/// `Debug` redacts the secrets carried by `Authenticate` (password, tokens) and `CryptSetup` (voice
/// key and nonces); every other variant prints its payload.
///
/// Exhaustive on purpose: this is the protocol catalog, and a message type that the protocol adds is a new
/// variant that
/// every consumer must handle (unknown ids already arrive as `Other(Frame)`), so the compiler shows each `match`
/// that needs an arm.
///
/// # Generated types
///
/// The payloads are the generated `mumble_proto` types (the protocol, locked to this crate's version), except where
/// the library adds meaning or where a value that a client receives carries a secret: [`SecretCryptSetup`] here.
/// One written exception is `Authenticate`: a decoded one keeps the password and the tokens in plain strings, because
/// only a server receives it and this is a client library.
#[derive(Clone, PartialEq)]
pub enum Message {
    Version(mumble_proto::tcp::Version),
    /// The raw UDP-format bytes (§5.1's `udp::NetHeader`-tagged protobuf `Audio`/`Ping`, or the
    /// legacy varint format) tunneled inside a TCP frame — deliberately **not** decoded via
    /// `mumble_proto::tcp::UdpTunnel::decode`, even though that struct exists in the generated proto
    /// code. Confirmed directly: the proto's own doc comment on `UDPTunnel` reads "Not used. Not even
    /// for tunneling UDP through TCP," and PORTING.md §5.1 confirms a real server puts the raw
    /// UDP-format bytes directly as this TCP frame's payload, not wrapped in a serialized
    /// `UdpTunnel { packet: bytes }` message. Decoding it as that protobuf struct would attempt to
    /// protobuf-parse bytes that were never protobuf-encoded in that shape. Pass this straight to
    /// `udp::decode` (or `udp::legacy`), exactly as a real UDP-socket payload would be.
    UdpTunnel(Bytes),
    Authenticate(mumble_proto::tcp::Authenticate),
    Ping(mumble_proto::tcp::Ping),
    Reject(mumble_proto::tcp::Reject),
    ServerSync(mumble_proto::tcp::ServerSync),
    ChannelRemove(mumble_proto::tcp::ChannelRemove),
    ChannelState(mumble_proto::tcp::ChannelState),
    UserRemove(mumble_proto::tcp::UserRemove),
    UserState(mumble_proto::tcp::UserState),
    BanList(mumble_proto::tcp::BanList),
    TextMessage(mumble_proto::tcp::TextMessage),
    PermissionDenied(mumble_proto::tcp::PermissionDenied),
    Acl(mumble_proto::tcp::Acl),
    QueryUsers(mumble_proto::tcp::QueryUsers),
    /// Carries the voice key when it has one. The payload wipes itself when dropped (see [`SecretCryptSetup`]);
    /// the enum has no `Drop`, which would stop a `match` moving a payload out.
    CryptSetup(SecretCryptSetup),
    ContextActionModify(mumble_proto::tcp::ContextActionModify),
    ContextAction(mumble_proto::tcp::ContextAction),
    UserList(mumble_proto::tcp::UserList),
    VoiceTarget(mumble_proto::tcp::VoiceTarget),
    PermissionQuery(mumble_proto::tcp::PermissionQuery),
    CodecVersion(mumble_proto::tcp::CodecVersion),
    UserStats(mumble_proto::tcp::UserStats),
    RequestBlob(mumble_proto::tcp::RequestBlob),
    ServerConfig(mumble_proto::tcp::ServerConfig),
    SuggestConfig(mumble_proto::tcp::SuggestConfig),
    PluginDataTransmission(mumble_proto::tcp::PluginDataTransmission),
    /// A wire ID outside the known 0..=26 range (§4.2) — carries the raw frame through unchanged.
    Other(Frame),
}

impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Message::Version(m) => f.debug_tuple("Version").field(m).finish(),
            Message::UdpTunnel(m) => f.debug_tuple("UdpTunnel").field(m).finish(),
            Message::Authenticate(m) => f
                .debug_tuple("Authenticate")
                .field(&format_args!(
                    "Authenticate {{ username: {:?}, password: {}, tokens: <{} redacted>, opus: {:?}, .. }}",
                    m.username,
                    if m.password.is_some() { "Some(<redacted>)" } else { "None" },
                    m.tokens.len(),
                    m.opus
                ))
                .finish(),
            Message::Ping(m) => f.debug_tuple("Ping").field(m).finish(),
            Message::Reject(m) => f.debug_tuple("Reject").field(m).finish(),
            Message::ServerSync(m) => f.debug_tuple("ServerSync").field(m).finish(),
            Message::ChannelRemove(m) => f.debug_tuple("ChannelRemove").field(m).finish(),
            Message::ChannelState(m) => f.debug_tuple("ChannelState").field(m).finish(),
            Message::UserRemove(m) => f.debug_tuple("UserRemove").field(m).finish(),
            Message::UserState(m) => f.debug_tuple("UserState").field(m).finish(),
            Message::BanList(m) => f.debug_tuple("BanList").field(m).finish(),
            Message::TextMessage(m) => f.debug_tuple("TextMessage").field(m).finish(),
            Message::PermissionDenied(m) => f.debug_tuple("PermissionDenied").field(m).finish(),
            Message::Acl(m) => f.debug_tuple("Acl").field(&without_tokens(m)).finish(),
            Message::QueryUsers(m) => f.debug_tuple("QueryUsers").field(m).finish(),
            Message::CryptSetup(_) => f.debug_tuple("CryptSetup").field(&format_args!("<redacted>")).finish(),
            Message::ContextActionModify(m) => f.debug_tuple("ContextActionModify").field(m).finish(),
            Message::ContextAction(m) => f.debug_tuple("ContextAction").field(m).finish(),
            Message::UserList(m) => f.debug_tuple("UserList").field(m).finish(),
            Message::VoiceTarget(m) => f.debug_tuple("VoiceTarget").field(m).finish(),
            Message::PermissionQuery(m) => f.debug_tuple("PermissionQuery").field(m).finish(),
            Message::CodecVersion(m) => f.debug_tuple("CodecVersion").field(m).finish(),
            Message::UserStats(m) => f.debug_tuple("UserStats").field(m).finish(),
            Message::RequestBlob(m) => f.debug_tuple("RequestBlob").field(m).finish(),
            Message::ServerConfig(m) => f.debug_tuple("ServerConfig").field(m).finish(),
            Message::SuggestConfig(m) => f.debug_tuple("SuggestConfig").field(m).finish(),
            Message::PluginDataTransmission(m) => f.debug_tuple("PluginDataTransmission").field(m).finish(),
            Message::Other(m) => f.debug_tuple("Other").field(m).finish(),
        }
    }
}

/// The rules without the access tokens they name: the password of a channel is one of them.
fn without_tokens(acl: &mumble_proto::tcp::Acl) -> mumble_proto::tcp::Acl {
    let mut acl = acl.clone();
    for group in acl.acls.iter_mut().filter_map(|rule| rule.group.as_mut()) {
        // The server skips any of these in front of a name, and `#` among them makes the name a token.
        let prefix = group.len() - group.trim_start_matches(['!', '~', '#', '$']).len();
        if group[..prefix].contains('#') {
            group.replace_range(prefix.., "<redacted>");
        }
    }
    acl
}

/// A `CryptSetup` message received from the server: the OCB2 key and nonces, or a nonce resync.
///
/// The generated message lives inside a [`Zeroizing`] wrapper, so it is wiped when dropped (and each clone on its
/// own drop) without a hand-written `Drop`: a later edit cannot delete the wiping, and the field's type is asserted
/// to be [`ZeroizeOnDrop`] at compile time. `Debug` prints which fields are present, never their bytes; there is no
/// `Display`. Equality compares the key material **without** a constant-time guarantee: it exists so that
/// [`Message`] stays comparable in tests, and no code path of this crate compares keys.
///
/// Read the fields through [`key`](Self::key), [`client_nonce`](Self::client_nonce) and
/// [`server_nonce`](Self::server_nonce), or let [`VoiceSession`](crate::voice::VoiceSession) consume the value. A
/// server, or a test fake, that sends a `CryptSetup` builds one with `SecretCryptSetup::from(message)` and encodes
/// [`as_proto`](Self::as_proto).
///
/// # What stays unwiped
///
/// The copies that this type cannot reach: the plaintext buffers of rustls; the exact-read functions
/// ([`tcp::read_frame`], [`read_message`]), which are not the client's path and do not wipe; a `bytes` field that
/// appears twice in one payload (prost frees the first allocation when the second value is longer); stack copies
/// made by moves of values and by `Copy` arrays; copies a consumer makes itself (`key().to_vec()`,
/// `as_proto().clone()`); and pages swapped out before a wipe.
#[derive(Clone, Default, PartialEq)]
pub struct SecretCryptSetup(Zeroizing<mumble_proto::tcp::CryptSetup>);

// Compile-time proof that the field wipes itself on drop: the assertion stops building if the field's type changes
// to one that does not.
const _: () = {
    const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<Zeroizing<mumble_proto::tcp::CryptSetup>>();
};

impl SecretCryptSetup {
    /// The OCB2 key, when the message carries one.
    pub fn key(&self) -> Option<&[u8]> {
        self.0.key.as_deref()
    }

    /// The client nonce (the server's view of the client's encrypt IV), when present.
    pub fn client_nonce(&self) -> Option<&[u8]> {
        self.0.client_nonce.as_deref()
    }

    /// The server nonce (the client's decrypt IV), when present.
    pub fn server_nonce(&self) -> Option<&[u8]> {
        self.0.server_nonce.as_deref()
    }

    /// The generated message, borrowed: for a peer that sends one (a server, a test fake) through [`write_message`]
    /// or an encoder. A clone of it is a plain prost value that does not wipe itself.
    pub fn as_proto(&self) -> &mumble_proto::tcp::CryptSetup {
        &self.0
    }
}

impl From<mumble_proto::tcp::CryptSetup> for SecretCryptSetup {
    /// Moves the message into the wiping wrapper; nothing is copied.
    fn from(message: mumble_proto::tcp::CryptSetup) -> Self {
        Self(Zeroizing::new(message))
    }
}

impl Zeroize for SecretCryptSetup {
    /// Overwrites the key and nonces in place and leaves the fields absent.
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SecretCryptSetup {}

impl std::fmt::Debug for SecretCryptSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let presence = |field: Option<&[u8]>| if field.is_some() { "present" } else { "absent" };
        f.debug_struct("SecretCryptSetup")
            .field("key", &format_args!("{}", presence(self.key())))
            .field("client_nonce", &format_args!("{}", presence(self.client_nonce())))
            .field("server_nonce", &format_args!("{}", presence(self.server_nonce())))
            .finish()
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum MessageError {
    Framing(FramingError),
    Decode(prost::DecodeError),
}

impl std::fmt::Display for MessageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MessageError::Framing(e) => write!(f, "{e}"),
            MessageError::Decode(e) => write!(f, "failed to decode message payload: {e}"),
        }
    }
}

impl std::error::Error for MessageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            MessageError::Framing(e) => Some(e),
            MessageError::Decode(e) => Some(e),
        }
    }
}

impl From<FramingError> for MessageError {
    fn from(e: FramingError) -> Self {
        MessageError::Framing(e)
    }
}

impl From<prost::DecodeError> for MessageError {
    fn from(e: prost::DecodeError) -> Self {
        MessageError::Decode(e)
    }
}

/// Reads and decodes exactly one message.
///
/// Reads through [`tcp::read_frame`], so it carries the same limit, is not cancel-safe and does not wipe what it
/// reads. It is for a peer that hands the stream on, a server, or a test fake; a client reads through
/// [`Connection`](crate::connection::Connection).
pub async fn read_message<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Message, MessageError> {
    decode_frame(tcp::read_frame(reader).await?)
}

/// Decodes one frame into its typed message; a wire ID outside the known range becomes
/// [`Message::Other`].
///
/// Decoding is strict first. Only when that fails, the payload is repaired the way the C++ protobuf runtime
/// reads it (see the `lenient` module) and decoded again; the original error is returned if that does not
/// help either.
pub(crate) fn decode_frame(frame: Frame) -> Result<Message, MessageError> {
    decode_frame_reporting(frame).map(|(message, _repaired)| message)
}

/// Like [`decode_frame`], also telling whether the payload had to be repaired to decode.
pub(crate) fn decode_frame_reporting(frame: Frame) -> Result<(Message, bool), MessageError> {
    let message_type = match MessageType::try_from(frame.type_id) {
        Ok(MessageType::UdpTunnel) => return Ok((Message::UdpTunnel(frame.payload), false)),
        Ok(message_type) => message_type,
        Err(_) => return Ok((Message::Other(frame), false)),
    };

    match decode_typed(message_type, &frame.payload) {
        Ok(message) => Ok((message, false)),
        Err(error) => match decode_repaired(message_type, &frame.payload) {
            Some(message) => Ok((message, true)),
            None => Err(error.into()),
        },
    }
}

/// Decodes `payload` again after repairing it; `None` when there is nothing to repair or the repaired
/// payload still does not decode.
fn decode_repaired(message_type: MessageType, payload: &[u8]) -> Option<Message> {
    let fields = lenient::fields_for(message_type)?;
    let repaired = lenient::repair(fields, payload, 0)?;
    decode_typed(message_type, &repaired).ok()
}

/// Strictly decodes `payload` as the message `message_type` names.
fn decode_typed(message_type: MessageType, payload: &[u8]) -> Result<Message, prost::DecodeError> {
    use mumble_proto::tcp as t;
    Ok(match message_type {
        MessageType::Version => Message::Version(t::Version::decode(payload)?),
        // Not a protobuf message; the frame decoder never asks for it.
        MessageType::UdpTunnel => Message::UdpTunnel(Bytes::copy_from_slice(payload)),
        MessageType::Authenticate => Message::Authenticate(t::Authenticate::decode(payload)?),
        MessageType::Ping => Message::Ping(t::Ping::decode(payload)?),
        MessageType::Reject => Message::Reject(t::Reject::decode(payload)?),
        MessageType::ServerSync => Message::ServerSync(t::ServerSync::decode(payload)?),
        MessageType::ChannelRemove => Message::ChannelRemove(t::ChannelRemove::decode(payload)?),
        MessageType::ChannelState => Message::ChannelState(t::ChannelState::decode(payload)?),
        MessageType::UserRemove => Message::UserRemove(t::UserRemove::decode(payload)?),
        MessageType::UserState => Message::UserState(t::UserState::decode(payload)?),
        MessageType::BanList => Message::BanList(t::BanList::decode(payload)?),
        MessageType::TextMessage => Message::TextMessage(t::TextMessage::decode(payload)?),
        MessageType::PermissionDenied => Message::PermissionDenied(t::PermissionDenied::decode(payload)?),
        MessageType::Acl => Message::Acl(t::Acl::decode(payload)?),
        MessageType::QueryUsers => Message::QueryUsers(t::QueryUsers::decode(payload)?),
        MessageType::CryptSetup => {
            // Decoded straight into the wiping wrapper: a payload that fails half-way is wiped as well.
            let mut target = Zeroizing::new(t::CryptSetup::default());
            target.merge(WipingSlice(payload))?;
            Message::CryptSetup(SecretCryptSetup(target))
        }
        MessageType::ContextActionModify => Message::ContextActionModify(t::ContextActionModify::decode(payload)?),
        MessageType::ContextAction => Message::ContextAction(t::ContextAction::decode(payload)?),
        MessageType::UserList => Message::UserList(t::UserList::decode(payload)?),
        MessageType::VoiceTarget => Message::VoiceTarget(t::VoiceTarget::decode(payload)?),
        MessageType::PermissionQuery => Message::PermissionQuery(t::PermissionQuery::decode(payload)?),
        MessageType::CodecVersion => Message::CodecVersion(t::CodecVersion::decode(payload)?),
        MessageType::UserStats => Message::UserStats(t::UserStats::decode(payload)?),
        MessageType::RequestBlob => Message::RequestBlob(t::RequestBlob::decode(payload)?),
        MessageType::ServerConfig => Message::ServerConfig(t::ServerConfig::decode(payload)?),
        MessageType::SuggestConfig => Message::SuggestConfig(t::SuggestConfig::decode(payload)?),
        MessageType::PluginDataTransmission => {
            Message::PluginDataTransmission(t::PluginDataTransmission::decode(payload)?)
        }
    })
}

/// A slice read for a message that carries secrets: it behaves as the slice does, except that `copy_to_bytes` copies
/// into a buffer that wipes itself when its last handle drops.
///
/// prost reads a `bytes` field with `copy_to_bytes` and copies the result into the field's `Vec`. For a slice that
/// intermediate is an ordinary `Bytes` that frees its copy of the field unwiped.
struct WipingSlice<'a>(&'a [u8]);

impl Buf for WipingSlice<'_> {
    fn remaining(&self) -> usize {
        self.0.len()
    }

    fn chunk(&self) -> &[u8] {
        self.0
    }

    fn advance(&mut self, count: usize) {
        // The `Buf` contract panics past the end; prost never asks for more than `remaining`, so saturate.
        self.0 = self.0.get(count..).unwrap_or_default();
    }

    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        let len = len.min(self.0.len());
        let mut copy = Zeroizing::new(Vec::with_capacity(len));
        copy.extend_from_slice(&self.0[..len]);
        self.advance(len);
        Bytes::from_owner(copy)
    }
}

/// Appends one frame (header, then `message` encoded in place) to `out`.
///
/// Nothing is appended when the encoded payload is larger than the protocol maximum. `out` grows as
/// needed; a caller that must not leave stray copies behind (a buffer holding a password) reserves the
/// exact size first, `tcp::HEADER_LEN + message.encoded_len()`.
pub(crate) fn encode_frame_into<B: BufMut, M: prost::Message>(
    out: &mut B,
    message_type: MessageType,
    message: &M,
) -> Result<(), PayloadTooLarge> {
    let length = message.encoded_len();
    tcp::check_outgoing_len(length)?;
    out.put_u16(message_type.into());
    // The length was checked against the protocol maximum above, which fits a `u32`.
    out.put_u32(length as u32);
    // `prost::Message::encode` fails only when `remaining_mut()` is smaller than `encoded_len()`; every
    // `BufMut` this crate passes (`BytesMut`, `Vec<u8>`) grows without bound, so it cannot fail.
    message.encode(out).expect("BytesMut and Vec<u8> grow on demand, so encoding cannot run out of space");
    Ok(())
}

/// Appends one frame with an opaque payload (the `UdpTunnel` voice packets) to `out`.
///
/// Nothing is appended when the payload is larger than the protocol maximum.
pub(crate) fn encode_raw_frame_into<B: BufMut>(
    out: &mut B,
    type_id: u16,
    payload: &[u8],
) -> Result<(), PayloadTooLarge> {
    tcp::check_outgoing_len(payload.len())?;
    out.put_u16(type_id);
    // The length was checked against the protocol maximum above, which fits a `u32`.
    out.put_u32(payload.len() as u32);
    out.put_slice(payload);
    Ok(())
}

/// Encodes `message` and writes it as one frame tagged `message_type`.
///
/// For a peer that hands the stream on, a server, or a test fake; a client sends through
/// [`Connection`](crate::connection::Connection). It encodes into an ordinary buffer that is not wiped.
pub async fn write_message<W: AsyncWrite + Unpin, M: prost::Message>(
    writer: &mut W,
    message_type: MessageType,
    message: &M,
) -> Result<(), MessageError> {
    let payload = message.encode_to_vec();
    tcp::write_frame(writer, message_type.into(), &payload).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn write_then_read_round_trips_a_typed_message() {
        let mut buf: Vec<u8> = Vec::new();
        let sent = mumble_proto::tcp::Ping { timestamp: Some(123), good: Some(4), ..Default::default() };
        write_message(&mut buf, MessageType::Ping, &sent).await.unwrap();

        let mut cursor: &[u8] = &buf;
        let received = read_message(&mut cursor).await.unwrap();

        assert_eq!(received, Message::Ping(sent));
    }

    #[tokio::test]
    async fn write_then_read_round_trips_permission_denied() {
        let mut buf: Vec<u8> = Vec::new();
        let sent = mumble_proto::tcp::PermissionDenied {
            r#type: Some(mumble_proto::tcp::permission_denied::DenyType::Permission as i32),
            reason: Some("no".to_string()),
            ..Default::default()
        };
        write_message(&mut buf, MessageType::PermissionDenied, &sent).await.unwrap();

        let mut cursor: &[u8] = &buf;
        let received = read_message(&mut cursor).await.unwrap();

        assert_eq!(received, Message::PermissionDenied(sent));
    }

    /// Round-trips `message` through `write_message`/`read_message` and asserts it comes back as
    /// `wrap(message)` — `wrap` is a `Message` tuple-variant constructor (e.g. `Message::BanList`),
    /// which Rust lets us pass directly as a `fn(M) -> Message`. Shared by every "does this wire ID
    /// decode to its own variant, not `Other`" test below, so each one stays a one-liner.
    async fn round_trip<M: prost::Message + Clone + PartialEq + std::fmt::Debug + Default>(
        message_type: MessageType,
        wrap: fn(M) -> Message,
    ) {
        let mut buf: Vec<u8> = Vec::new();
        write_message(&mut buf, message_type, &M::default()).await.unwrap();

        let mut cursor: &[u8] = &buf;
        let received = read_message(&mut cursor).await.unwrap();

        assert_eq!(received, wrap(M::default()));
    }

    // The rest of the 27-entry catalog (§4.3) that STEP_8's original pass left as `Message::Other`,
    // and that a downstream consumer (`rumble`) then discovered missing one at a time in real use
    // (`PermissionDenied`, then `ServerConfig`) -- decoding the full catalog up front (see this
    // module's doc comment) means there's nothing left for a third such discovery to find.
    #[tokio::test]
    async fn write_then_read_round_trips_the_remaining_catalog_entries() {
        round_trip(MessageType::BanList, Message::BanList).await;
        round_trip(MessageType::Acl, Message::Acl).await;
        round_trip(MessageType::QueryUsers, Message::QueryUsers).await;
        round_trip(MessageType::ContextActionModify, Message::ContextActionModify).await;
        round_trip(MessageType::ContextAction, Message::ContextAction).await;
        round_trip(MessageType::UserList, Message::UserList).await;
        round_trip(MessageType::VoiceTarget, Message::VoiceTarget).await;
        round_trip(MessageType::PermissionQuery, Message::PermissionQuery).await;
        round_trip(MessageType::CodecVersion, Message::CodecVersion).await;
        round_trip(MessageType::UserStats, Message::UserStats).await;
        round_trip(MessageType::RequestBlob, Message::RequestBlob).await;
        round_trip(MessageType::ServerConfig, Message::ServerConfig).await;
        round_trip(MessageType::SuggestConfig, Message::SuggestConfig).await;
        round_trip(MessageType::PluginDataTransmission, Message::PluginDataTransmission).await;
    }

    #[tokio::test]
    async fn udp_tunnel_is_passed_through_as_raw_bytes_not_decoded_as_a_protobuf_message() {
        // Deliberately NOT valid protobuf encoding of `mumble_proto::tcp::UdpTunnel` -- these are the
        // kind of bytes a real UDP-format payload (§5.1's 1-byte `NetHeader` tag + protobuf `Audio`/
        // `Ping`) actually looks like. If this ever decoded via `UdpTunnel::decode` instead of a raw
        // passthrough, this specific input would either fail to parse or -- worse -- silently
        // "succeed" with meaningless field values, which is exactly the failure mode this variant's
        // docs warn about.
        let raw_udp_format_bytes: &[u8] = &[0x00, 0xAB, 0xCD, 0xEF];

        let mut buf: Vec<u8> = Vec::new();
        tcp::write_frame(&mut buf, MessageType::UdpTunnel.into(), raw_udp_format_bytes).await.unwrap();

        let mut cursor: &[u8] = &buf;
        let received = read_message(&mut cursor).await.unwrap();

        assert_eq!(received, Message::UdpTunnel(Bytes::from_static(raw_udp_format_bytes)));
    }

    #[tokio::test]
    async fn every_known_message_type_id_decodes_to_a_named_variant_never_other() {
        // Guards the property this whole module was reorganized around: every valid wire ID (0..=26)
        // must decode to *some* named `Message` variant, never silently fall through to `Other` --
        // `Other` is reserved for wire IDs outside the known range entirely (§4.2). An empty payload
        // decodes fine for every catalog entry (every field is `optional`/`repeated`, or a `required`
        // field that prost defaults rather than rejects when absent), so this only needs to check
        // which variant came back, not any particular field value -- that's what the round-trip tests
        // above are for.
        for id in 0..=26u16 {
            let mut buf: Vec<u8> = Vec::new();
            tcp::write_frame(&mut buf, id, &[]).await.unwrap();

            let mut cursor: &[u8] = &buf;
            let received = read_message(&mut cursor).await.unwrap();

            assert!(!matches!(received, Message::Other(_)), "wire ID {id} decoded to Other, expected a named variant");
        }
    }

    #[tokio::test]
    async fn read_message_passes_through_unrecognized_type_ids_as_other() {
        let mut buf: Vec<u8> = Vec::new();
        tcp::write_frame(&mut buf, 200, b"opaque").await.unwrap();

        let mut cursor: &[u8] = &buf;
        let received = read_message(&mut cursor).await.unwrap();

        match received {
            Message::Other(frame) => {
                assert_eq!(frame.type_id, 200);
                assert_eq!(frame.payload.as_ref(), b"opaque".as_slice());
            }
            other => panic!("expected Message::Other, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn crypt_setup_round_trips_into_the_secret_type() {
        let sent = mumble_proto::tcp::CryptSetup {
            key: Some(vec![1; 16]),
            client_nonce: Some(vec![2; 16]),
            server_nonce: Some(vec![3; 16]),
        };
        let mut buf: Vec<u8> = Vec::new();
        write_message(&mut buf, MessageType::CryptSetup, &sent).await.unwrap();

        let mut cursor: &[u8] = &buf;
        let received = read_message(&mut cursor).await.unwrap();

        assert_eq!(received, Message::CryptSetup(SecretCryptSetup::from(sent)));
    }

    #[test]
    fn a_malformed_crypt_setup_is_not_repaired() {
        // Field 1 (`key`) is a `bytes` field: a varint where the length-delimited value belongs is the wrong wire
        // type. The C++ runtime keeps such a field as unknown and the repair would drop it; for a `CryptSetup` there
        // is no repair at all, because it would rebuild key material in buffers that are never wiped.
        let wrong_wire_type = [0x08, 0x05];
        let frame = |type_id: u16, payload: &[u8]| Frame { type_id, payload: Bytes::copy_from_slice(payload) };

        assert!(matches!(
            decode_frame(frame(MessageType::CryptSetup.into(), &wrong_wire_type)),
            Err(MessageError::Decode(_))
        ));
        // The same defect in a message that can carry another user's text is still repaired: `TextMessage.message`
        // (field 5, a string) sent as a varint.
        let text_with_wrong_wire_type = [0x28, 0x05];
        let (message, repaired) =
            decode_frame_reporting(frame(MessageType::TextMessage.into(), &text_with_wrong_wire_type)).unwrap();
        assert!(repaired);
        assert!(matches!(message, Message::TextMessage(_)));
    }

    #[tokio::test]
    async fn read_message_surfaces_decode_errors_for_known_types() {
        let mut buf: Vec<u8> = Vec::new();
        // Field-1 varint tag followed by a truncated (continuation-bit-set) varint: not a valid
        // encoding of any message, so `Ping::decode` must fail rather than silently defaulting.
        tcp::write_frame(&mut buf, MessageType::Ping.into(), &[0x08, 0xFF]).await.unwrap();

        let mut cursor: &[u8] = &buf;
        let err = read_message(&mut cursor).await.unwrap_err();

        assert!(matches!(err, MessageError::Decode(_)));
    }

    #[test]
    fn message_debug_redacts_the_tokens_of_acl() {
        let shown = |group: &str| {
            let rule = mumble_proto::tcp::acl::ChanAcl { group: Some(group.into()), ..Default::default() };
            format!("{:?}", Message::Acl(mumble_proto::tcp::Acl { acls: vec![rule], ..Default::default() }))
        };
        for (group, expected) in
            [("#secret", "\"#<redacted>\""), ("!~#secret", "\"!~#<redacted>\""), ("#$secret", "\"#$<redacted>\"")]
        {
            let shown = shown(group);
            assert!(shown.contains(expected) && !shown.contains("secret"), "{shown}");
        }
        assert!(shown("~sub,0,1").contains("~sub,0,1"));
        assert!(shown("admin").contains("admin"));
    }

    #[test]
    fn message_debug_redacts_crypt_setup_and_authenticate() {
        let crypt = Message::CryptSetup(SecretCryptSetup::from(mumble_proto::tcp::CryptSetup {
            key: Some(vec![0xAB; 16]),
            client_nonce: Some(vec![0xCD; 16]),
            server_nonce: Some(vec![0xEF; 16]),
        }));
        let shown = format!("{crypt:?}");
        for byte in ["171", "205", "239"] {
            assert!(!shown.contains(byte), "{byte} leaked: {shown}");
        }
        assert!(shown.contains("CryptSetup"));

        let auth = Message::Authenticate(mumble_proto::tcp::Authenticate {
            username: Some("alice".into()),
            password: Some("hunter2-secret".into()),
            tokens: vec!["token-secret".into()],
            opus: Some(true),
            ..Default::default()
        });
        let shown = format!("{auth:?}");
        assert!(shown.contains("alice"));
        assert!(!shown.contains("hunter2-secret"));
        assert!(!shown.contains("token-secret"));
        assert!(shown.contains("<redacted>"));

        let channel =
            Message::ChannelState(mumble_proto::tcp::ChannelState { name: Some("Lobby".into()), ..Default::default() });
        assert!(format!("{channel:?}").contains("Lobby"));
        assert!(format!("{:?}", Message::Ping(Default::default())).starts_with("Ping("));
    }

    #[tokio::test]
    async fn encode_frame_into_matches_write_message_byte_for_byte() {
        let sent =
            mumble_proto::tcp::TextMessage { channel_id: vec![0, 4], message: "hello".into(), ..Default::default() };
        let mut expected: Vec<u8> = Vec::new();
        write_message(&mut expected, MessageType::TextMessage, &sent).await.unwrap();

        let mut into_bytes_mut = bytes::BytesMut::new();
        encode_frame_into(&mut into_bytes_mut, MessageType::TextMessage, &sent).unwrap();
        let mut into_vec: Vec<u8> = Vec::with_capacity(tcp::HEADER_LEN + sent.encoded_len());
        encode_frame_into(&mut into_vec, MessageType::TextMessage, &sent).unwrap();

        assert_eq!(&into_bytes_mut[..], expected.as_slice());
        assert_eq!(into_vec, expected);
        assert_eq!(into_vec.capacity(), tcp::HEADER_LEN + sent.encoded_len(), "an exact reserve must not regrow");
    }

    #[test]
    fn encode_frame_into_appends_after_existing_bytes() {
        let mut out = bytes::BytesMut::from(&b"tail"[..]);
        encode_frame_into(&mut out, MessageType::Ping, &mumble_proto::tcp::Ping::default()).unwrap();
        assert_eq!(&out[..4], b"tail".as_slice());
        assert_eq!(&out[4..6], 3u16.to_be_bytes().as_slice());
    }

    #[test]
    fn encode_raw_frame_into_writes_the_payload_verbatim() {
        let mut out = bytes::BytesMut::new();
        encode_raw_frame_into(&mut out, MessageType::UdpTunnel.into(), &[0, 1, 2, 255]).unwrap();
        assert_eq!(&out[..2], 1u16.to_be_bytes().as_slice());
        assert_eq!(&out[2..6], 4u32.to_be_bytes().as_slice());
        assert_eq!(&out[6..], [0u8, 1, 2, 255].as_slice());
    }

    #[test]
    fn encoding_a_payload_above_the_protocol_maximum_appends_nothing() {
        let payload = vec![0u8; tcp::PROTOCOL_MAX_PAYLOAD_LEN as usize + 1];
        let mut out = bytes::BytesMut::from(&b"keep"[..]);
        let err = encode_raw_frame_into(&mut out, 1, &payload).unwrap_err();
        assert_eq!(err.length, payload.len());
        assert_eq!(&out[..], b"keep".as_slice());

        let big = mumble_proto::tcp::TextMessage { message: "x".repeat(payload.len()), ..Default::default() };
        let err = encode_frame_into(&mut out, MessageType::TextMessage, &big).unwrap_err();
        assert!(err.length > tcp::PROTOCOL_MAX_PAYLOAD_LEN as usize);
        assert_eq!(&out[..], b"keep".as_slice());
    }

    #[test]
    fn decode_frame_agrees_with_read_message() {
        let frame = Frame { type_id: MessageType::Ping.into(), payload: Bytes::from_static(&[0x08, 0x07]) };
        assert_eq!(
            decode_frame(frame).unwrap(),
            Message::Ping(mumble_proto::tcp::Ping { timestamp: Some(7), ..Default::default() })
        );
    }

    fn text_frame(payload: &[u8]) -> Frame {
        Frame { type_id: MessageType::TextMessage.into(), payload: Bytes::copy_from_slice(payload) }
    }

    #[test]
    fn invalid_utf8_text_is_replaced() {
        let payload = [0x2a, 0x03, 0x68, 0xff, 0xfe];
        assert!(mumble_proto::tcp::TextMessage::decode(payload.as_slice()).is_err());

        let (message, repaired) = decode_frame_reporting(text_frame(&payload)).unwrap();
        assert!(repaired);
        match message {
            Message::TextMessage(text) => assert_eq!(text.message, "h\u{FFFD}\u{FFFD}"),
            other => panic!("expected TextMessage, got {other:?}"),
        }
        // `decode_frame` and `read_message` take the same path.
        assert!(matches!(decode_frame(text_frame(&payload)), Ok(Message::TextMessage(_))));
    }

    #[test]
    fn a_valid_payload_is_not_reported_as_repaired() {
        let (message, repaired) = decode_frame_reporting(text_frame(&[0x2a, 0x02, b'h', b'i'])).unwrap();
        assert!(!repaired);
        assert!(matches!(message, Message::TextMessage(text) if text.message == "hi"));

        let tunnel = Frame { type_id: MessageType::UdpTunnel.into(), payload: Bytes::from_static(&[0xff, 0xfe]) };
        assert!(!decode_frame_reporting(tunnel).unwrap().1);
        let other = Frame { type_id: 200, payload: Bytes::from_static(&[0xff, 0xfe]) };
        assert!(matches!(decode_frame_reporting(other).unwrap(), (Message::Other(_), false)));
    }

    #[test]
    fn truncated_payload_keeps_original_error() {
        // A length that runs past the end of the payload, and a truncated varint.
        for payload in [&[0x2a, 0x05, 0x68, 0xff][..], &[0x2a, 0x03, 0x68, 0xff, 0xfe, 0x08, 0xff][..]] {
            let expected = mumble_proto::tcp::TextMessage::decode(payload).unwrap_err();
            match decode_frame(text_frame(payload)) {
                Err(MessageError::Decode(error)) => assert_eq!(error, expected),
                other => panic!("expected the original decode error, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_truncated_embedded_message_stays_an_error() {
        // An embedded message that is truncated inside its parent: nothing to repair, so the strict
        // decode error stands.
        let payload = [0x0a, 0x05, 0x0a, 0x03, 0x01, 0x02];
        assert!(decode_frame(Frame {
            type_id: MessageType::BanList.into(),
            payload: Bytes::copy_from_slice(&payload)
        })
        .is_err());
    }
}
