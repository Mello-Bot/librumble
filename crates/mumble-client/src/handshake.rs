//! The client-initiated handshake state driver (PORTING.md §6.1).
//!
//! `libmumble` itself doesn't implement this sequencing — it only provides transport/framing. This
//! module reconstructs the sequence from upstream's real desktop client
//! (`mumble/src/mumble/ServerHandler.cpp`, `Messages.cpp`), since that's the authoritative behavior a
//! Rust client must replicate.
//!
//! The functions here run over any stream and apply no timeout of their own.
//! [`Connection::establish`](crate::connection::Connection::establish) runs the handshake under the
//! official client's bound (see [`connect::Timeouts::handshake_bound`](crate::connect::Timeouts::handshake_bound));
//! a caller of [`perform_handshake`] wraps it in `tokio::time::timeout` itself.

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

use crate::connection::ClientType;
use crate::limits::ServerTextLimits;
use crate::message::{self, Message, MessageError, SecretCryptSetup};
use crate::tcp::{FrameReader, FramingError, MessageType, HEADER_LEN};

/// The `version_v2` wire blob's bit layout, confirmed against upstream `mumble/src/Version.h:24-42`
/// and `libmumble/include/mumble/Types.hpp:79-103` (same layout; the fork calls the fourth field
/// "extra" where upstream calls it "reserved/unused" — cosmetic, unused either way): big-endian
/// 16-bit fields, `major << 48 | minor << 32 | patch << 16`.
pub const fn pack_version_v2(major: u16, minor: u16, patch: u16) -> u64 {
    ((major as u64) << 48) | ((minor as u64) << 32) | ((patch as u64) << 16)
}

/// The legacy 32-bit `version_v1` blob for a packed `version_v2`: `major << 16 | minor << 8 | patch`,
/// with minor and patch clamped to 255 as upstream does (`mumble/src/Version.h:100-111`). A major above
/// `u16::MAX` cannot occur in a `version_v2` blob.
pub const fn to_legacy_version(version_v2: u64) -> u32 {
    let major = ((version_v2 >> 48) & 0xFFFF) as u32;
    let minor = ((version_v2 >> 32) & 0xFFFF) as u32;
    let patch = ((version_v2 >> 16) & 0xFFFF) as u32;
    let minor = if minor > 0xFF { 0xFF } else { minor };
    let patch = if patch > 0xFF { 0xFF } else { patch };
    (major << 16) | (minor << 8) | patch
}

/// The packed `version_v2` for a legacy `version_v1` blob (`mumble/src/Version.h`, `fromLegacyVersion`).
pub(crate) const fn from_legacy_version(version_v1: u32) -> u64 {
    pack_version_v2((version_v1 >> 16) as u16, ((version_v1 >> 8) & 0xFF) as u16, (version_v1 & 0xFF) as u16)
}

/// The version a peer reported in its `Version` message as a packed `version_v2`: `version_v2` when
/// present, else `version_v1` converted, else `None` (`mumble/src/ProtoUtils.cpp:10-18`).
pub fn negotiated_version(version: &mumble_proto::tcp::Version) -> Option<u64> {
    version.version_v2.or_else(|| version.version_v1.map(from_legacy_version))
}

/// The Mumble **wire protocol** version this port implements compatibility with — **not** this
/// crate's own package version (`CARGO_PKG_VERSION`), which is an unrelated number a server never
/// sees or cares about. A connecting client's reported `version_v2` is the one thing a real Mumble
/// server actually branches on to decide legacy-compatibility behavior (confirmed directly against
/// upstream: `MumbleProtocol.h`'s `PROTOBUF_INTRODUCTION_VERSION = Version::fromComponents(1, 5, 0)`
/// gates the protobuf-vs-legacy TCP framing choice, and `murmur/Messages.cpp` has several more
/// `m_version <`/`>=` gates against real historical release numbers like `1.2.1`/`1.4.0`) — so
/// reporting an unrelated low number here (e.g. this crate's own early `0.x` package version) would
/// make a real server believe it's talking to a genuinely ancient, pre-protobuf client and apply
/// legacy fallbacks this port doesn't need or expect. `1.5.0` mirrors exactly what `libmumble` itself
/// reports (`libmumble/src/Lib.cpp:20-22`'s hardcoded `{1, 5, 0}`), i.e. the version at which the
/// current protobuf-based wire format (§4, §5 — the only format this port speaks) was introduced.
pub const PROTOCOL_VERSION: (u16, u16, u16) = (1, 5, 0);

/// Client identity sent in the `Version` message (§6.1 point 2).
#[derive(Debug, Clone)]
pub struct ClientInfo {
    pub release: String,
    pub os: String,
    pub os_version: String,
    /// Mirrors `bHideOS`: when set, `os`/`os_version` are omitted from the `Version` message.
    pub hide_os: bool,
    /// The packed `major.minor.patch.extra` version blob (`version_v2`) — see [`PROTOCOL_VERSION`]'s
    /// docs for why this must be a protocol-compatibility version, not this crate's own release
    /// number. The legacy `version_v1` blob sent alongside is derived from it ([`to_legacy_version`]), so
    /// servers that read only `version_v1` see the same version.
    pub version_v2: u64,
}

impl Default for ClientInfo {
    /// Defaults `version_v2` to [`PROTOCOL_VERSION`] rather than `0` — an all-zero `version_v2`
    /// would itself misreport this client as pre-dating every real Mumble release, tripping every
    /// server-side legacy-compatibility gate at once, which is exactly the failure mode this default
    /// exists to avoid.
    fn default() -> Self {
        Self {
            release: String::new(),
            os: String::new(),
            os_version: String::new(),
            hide_os: false,
            version_v2: pack_version_v2(PROTOCOL_VERSION.0, PROTOCOL_VERSION.1, PROTOCOL_VERSION.2),
        }
    }
}

/// The username and the secrets sent in `Authenticate`.
///
/// The password and the access tokens are kept in [`Zeroizing`] buffers and wiped when the value (or any clone of it)
/// is dropped. `Debug` prints the username and the number of secrets, never a secret; there is no `Display`, and no
/// getter returns a secret: the handshake is the only reader.
///
/// ```
/// use mumble_client::handshake::Credentials;
/// use zeroize::Zeroizing;
///
/// let credentials = Credentials::new("alice")
///     .with_password(Zeroizing::new(String::from("server-password")))
///     .with_token(String::from("operators"));
/// assert_eq!(credentials.username(), "alice");
/// assert!(credentials.has_password());
/// assert_eq!(credentials.token_count(), 1);
/// ```
#[derive(Clone, Default)]
pub struct Credentials {
    username: String,
    password: Option<Zeroizing<String>>,
    tokens: Vec<Zeroizing<String>>,
}

impl Credentials {
    /// Credentials with a username and no secret.
    ///
    /// The username is not a secret (the server shows it to every user), so it is a plain `String`.
    pub fn new(username: impl Into<String>) -> Self {
        Self { username: username.into(), password: None, tokens: Vec::new() }
    }

    /// Sets the server or user password.
    ///
    /// A `String` is accepted and moved into a wiping buffer; prefer passing a `Zeroizing<String>` built where the
    /// secret is read, so that no plain copy is left behind.
    #[must_use]
    pub fn with_password(mut self, password: impl Into<Zeroizing<String>>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Adds an access token (`Authenticate.tokens`).
    #[must_use]
    pub fn with_token(mut self, token: impl Into<Zeroizing<String>>) -> Self {
        self.tokens.push(token.into());
        self
    }

    /// Replaces the access tokens.
    #[must_use]
    pub fn with_tokens<I, T>(mut self, tokens: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<Zeroizing<String>>,
    {
        self.tokens = tokens.into_iter().map(Into::into).collect();
        self
    }

    /// The username.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Whether a password is set (never the password).
    pub fn has_password(&self) -> bool {
        self.password.is_some()
    }

    /// The number of access tokens.
    pub fn token_count(&self) -> usize {
        self.tokens.len()
    }
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("tokens", &format_args!("<{} redacted>", self.tokens.len()))
            .finish()
    }
}

fn build_version_message(info: &ClientInfo) -> mumble_proto::tcp::Version {
    let mut version = mumble_proto::tcp::Version {
        version_v1: Some(to_legacy_version(info.version_v2)),
        version_v2: Some(info.version_v2),
        release: Some(info.release.clone()),
        ..Default::default()
    };
    if !info.hide_os {
        version.os = Some(info.os.clone());
        version.os_version = Some(info.os_version.clone());
    }
    version
}

/// An `Authenticate` message whose password and tokens are zeroed when it is dropped.
///
/// This covers the copy of the secrets that the message owns. Other copies are outside this crate's
/// reach: the caller's own [`Credentials`], and the plaintext TLS records that rustls keeps while it
/// encrypts the frame.
struct SecretAuthenticate(mumble_proto::tcp::Authenticate);

impl SecretAuthenticate {
    /// Zeroes the password and every token in place and leaves them empty.
    fn wipe(&mut self) {
        self.0.password.zeroize();
        self.0.tokens.zeroize();
    }
}

impl Drop for SecretAuthenticate {
    fn drop(&mut self) {
        self.wipe();
    }
}

fn build_authenticate_message(credentials: &Credentials, client_type: ClientType) -> SecretAuthenticate {
    SecretAuthenticate(mumble_proto::tcp::Authenticate {
        username: Some(credentials.username.clone()),
        password: credentials.password.as_ref().map(|password| password.as_str().to_owned()),
        tokens: credentials.tokens.iter().map(|token| token.as_str().to_owned()).collect(),
        // The client always advertises Opus support (§6.1 point 2); this port doesn't implement the
        // legacy CELT/Speex codecs (§5.2's scope decision), so `celt_versions` stays empty.
        opus: Some(true),
        client_type: match client_type {
            ClientType::Regular => None,
            ClientType::Bot => Some(1),
        },
        ..Default::default()
    })
}

/// What the handshake produced once `ServerSync` is received: the client's own session ID plus
/// whatever `CryptSetup`/`ChannelState`/`UserState` arrived along the way. §6.1 point 3 notes
/// `ChannelState`/`UserState` are a standing state-update stream, not a one-shot burst — the ones
/// collected here are only whatever happened to arrive before `ServerSync`; a real client keeps
/// handling them for the connection's lifetime, which is out of this step's scope (STEP 8).
///
/// `Debug` redacts `crypt_setup` (it carries the voice encryption key and nonces).
///
/// # Key material
///
/// `crypt_setup` is a [`SecretCryptSetup`]: it wipes itself when dropped, also when a later `CryptSetup` replaces it
/// before `ServerSync`, and so does every clone. The struct has no `Drop` of its own, so the other fields can still
/// be moved out. The copies in rustls's buffers are not reachable from here; see [`SecretCryptSetup`] for the
/// complete list of what stays unwiped.
#[derive(Clone, Default)]
pub struct HandshakeOutcome {
    pub session: u32,
    pub max_bandwidth: Option<u32>,
    pub welcome_text: Option<String>,
    pub permissions: Option<u64>,
    pub crypt_setup: Option<SecretCryptSetup>,
    /// The server's own `Version` message — confirmed against upstream (`mumble/src/murmur/
    /// Server.cpp:1516-1527`, `Server::encrypted()`) that the server sends this unprompted, right
    /// after the TLS handshake completes, independent of whatever order it arrives relative to the
    /// client's own `Version`/`Authenticate`. Previously silently discarded here (fell through this
    /// loop's catch-all) until `voice::VoiceSession` needed it to decide the UDP wire-format mode
    /// (protobuf vs. legacy, §5.1) the same way upstream's real client does — by comparing the
    /// server's negotiated version against a threshold, not per-packet content-sniffing.
    pub server_version: Option<mumble_proto::tcp::Version>,
    pub channel_states: Vec<mumble_proto::tcp::ChannelState>,
    pub user_states: Vec<mumble_proto::tcp::UserState>,
}

impl std::fmt::Debug for HandshakeOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandshakeOutcome")
            .field("session", &self.session)
            .field("max_bandwidth", &self.max_bandwidth)
            .field("welcome_text", &self.welcome_text)
            .field("permissions", &self.permissions)
            .field("crypt_setup", &self.crypt_setup.as_ref().map(|_| "<redacted>"))
            .field("server_version", &self.server_version)
            .field("channel_states", &self.channel_states)
            .field("user_states", &self.user_states)
            .finish()
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum HandshakeError {
    Message(MessageError),
    /// The server sent `Reject` instead of completing the handshake (§6.2). Purely presentational
    /// upstream — no reject type triggers an automatic retry.
    Rejected(mumble_proto::tcp::Reject),
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HandshakeError::Message(e) => write!(f, "{e}"),
            HandshakeError::Rejected(reject) => write!(f, "server rejected connection: {reject:?}"),
        }
    }
}

impl std::error::Error for HandshakeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            HandshakeError::Message(e) => Some(e),
            HandshakeError::Rejected(_) => None,
        }
    }
}

impl From<MessageError> for HandshakeError {
    fn from(e: MessageError) -> Self {
        HandshakeError::Message(e)
    }
}

/// Where the handshake loop gets its messages from: exact reads on a bare stream (the public
/// [`perform_handshake`], which hands the stream back and must not over-read) or the connection's
/// buffered frame reader (bytes read past `ServerSync` stay buffered for the connection).
trait MessageSource {
    async fn next_message(&mut self) -> Result<Message, MessageError>;
}

/// Exact reads: consumes precisely one frame per message.
struct ExactSource<'a, S>(&'a mut S);

impl<S: AsyncRead + Unpin> MessageSource for ExactSource<'_, S> {
    async fn next_message(&mut self) -> Result<Message, MessageError> {
        message::read_message(self.0).await
    }
}

/// Buffered reads through the connection's `FrameReader`, so its frame limit applies and cancellation
/// loses nothing.
struct BufferedSource<'a, S> {
    stream: &'a mut S,
    reader: &'a mut FrameReader,
    /// Incremented for every message that had to be repaired to decode.
    repaired_decodes: &'a mut u64,
}

impl<S: AsyncRead + Unpin> MessageSource for BufferedSource<'_, S> {
    async fn next_message(&mut self) -> Result<Message, MessageError> {
        match self.reader.read_frame(self.stream).await? {
            Some(frame) => {
                let (message, repaired) = message::decode_frame_reporting(frame)?;
                *self.repaired_decodes += u64::from(repaired);
                Ok(message)
            }
            // The transport ended before `ServerSync`: the same error the exact-read path reports.
            None => Err(FramingError::Io(std::io::ErrorKind::UnexpectedEof.into()).into()),
        }
    }
}

/// Sends `Version` then `Authenticate` without waiting for the server (§6.1 point 2).
///
/// `Authenticate` carries the password and tokens, so the message is zeroed when it is dropped and it is
/// encoded into a buffer of its exact size that is zeroed on drop, never into a buffer that outlives the
/// handshake.
async fn send_handshake_messages<S: AsyncWrite + Unpin>(
    stream: &mut S,
    client_info: &ClientInfo,
    credentials: &Credentials,
    client_type: ClientType,
) -> Result<(), MessageError> {
    let version = build_version_message(client_info);
    let mut frame = Vec::with_capacity(HEADER_LEN + prost::Message::encoded_len(&version));
    message::encode_frame_into(&mut frame, MessageType::Version, &version).map_err(FramingError::from)?;
    stream.write_all(&frame).await.map_err(FramingError::from)?;

    let authenticate = build_authenticate_message(credentials, client_type);
    let mut secret_frame =
        Zeroizing::new(Vec::with_capacity(HEADER_LEN + prost::Message::encoded_len(&authenticate.0)));
    message::encode_frame_into(&mut *secret_frame, MessageType::Authenticate, &authenticate.0)
        .map_err(FramingError::from)?;
    stream.write_all(&secret_frame).await.map_err(FramingError::from)?;
    stream.flush().await.map_err(FramingError::from)?;
    Ok(())
}

/// Reads messages from `source` until `Reject` (`Err`) or `ServerSync` (`Ok`, §6.1 point 5).
///
/// A `ServerConfig` seen before `ServerSync` is applied to `limits`; the caller keeps tracking the same
/// value afterwards.
async fn collect_outcome<M: MessageSource>(
    source: &mut M,
    limits: &mut ServerTextLimits,
) -> Result<HandshakeOutcome, HandshakeError> {
    let mut outcome = HandshakeOutcome::default();

    loop {
        match source.next_message().await? {
            Message::Reject(reject) => return Err(HandshakeError::Rejected(reject)),
            Message::Version(version) => outcome.server_version = Some(version),
            Message::CryptSetup(crypt_setup) => outcome.crypt_setup = Some(crypt_setup),
            Message::ChannelState(channel_state) => outcome.channel_states.push(channel_state),
            Message::UserState(user_state) => outcome.user_states.push(user_state),
            Message::ServerConfig(config) => limits.apply_server_config(&config),
            Message::ServerSync(server_sync) => {
                outcome.session = server_sync.session.unwrap_or_default();
                outcome.max_bandwidth = server_sync.max_bandwidth;
                outcome.welcome_text = server_sync.welcome_text;
                outcome.permissions = server_sync.permissions;
                return Ok(outcome);
            }
            _ => {}
        }
    }
}

/// Runs the client-initiated handshake to completion over an already-connected stream (a plain TCP
/// stream or a TLS stream).
///
/// Sends `Version` then `Authenticate` immediately, without waiting for anything from the server
/// (§6.1 point 2), then reads messages until either `Reject` (→ `Err`) or `ServerSync` (→ `Ok`, §6.1
/// point 5) arrives. `CryptSetup`/`ChannelState`/`UserState` seen along the way are accumulated;
/// anything else doesn't block the sequence.
///
/// Reads exactly the frames it needs and nothing more, so the bare stream can be handed on afterwards;
/// frames use the protocol maximum as their size limit ([`crate::tcp::read_frame`]). Use
/// `connection::Connection::from_stream` to keep a buffered, cancel-safe connection with a
/// configurable limit.
pub async fn perform_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    client_info: &ClientInfo,
    credentials: &Credentials,
) -> Result<HandshakeOutcome, HandshakeError> {
    send_handshake_messages(stream, client_info, credentials, ClientType::Regular).await?;
    // The limits are only tracked by a `Connection`; a bare stream has nobody to hand them to.
    let mut limits = ServerTextLimits::CLIENT_DEFAULT;
    collect_outcome(&mut ExactSource(stream), &mut limits).await
}

/// The handshake of a `Connection`: like [`perform_handshake`], but reading through `reader`, so the
/// frame limit applies and bytes read past `ServerSync` stay buffered in `reader`. A `ServerConfig` that
/// arrives before `ServerSync` is applied to `limits`. `client_type` is announced in `Authenticate`. Every
/// message that had to be repaired to decode (see `message::decode_frame`) adds one to `repaired_decodes`.
pub(crate) async fn perform_buffered_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    reader: &mut FrameReader,
    limits: &mut ServerTextLimits,
    client_info: &ClientInfo,
    credentials: &Credentials,
    client_type: ClientType,
    repaired_decodes: &mut u64,
) -> Result<HandshakeOutcome, HandshakeError> {
    send_handshake_messages(stream, client_info, credentials, client_type).await?;
    collect_outcome(&mut BufferedSource { stream, reader, repaired_decodes }, limits).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{client_info, credentials};

    #[test]
    fn pack_version_v2_matches_the_confirmed_bit_layout() {
        // major=1, minor=5, patch=0 -- verified against upstream `mumble/src/Version.h:24-42` and
        // `libmumble/include/mumble/Types.hpp:79-103` (identical 16/16/16/16 big-endian layout).
        assert_eq!(pack_version_v2(1, 5, 0), 0x0001_0005_0000_0000);
        assert_eq!(pack_version_v2(0, 0, 0), 0);
    }

    #[test]
    fn to_legacy_version_matches_upstream() {
        // Version.h:100-111: major << 16 | minor << 8 | patch, minor and patch clamped to 255.
        assert_eq!(to_legacy_version(pack_version_v2(1, 5, 0)), 0x0001_0500);
        assert_eq!(to_legacy_version(pack_version_v2(1, 5, 735)), 0x0001_05FF);
        assert_eq!(to_legacy_version(pack_version_v2(1, 300, 2)), 0x0001_FF02);
        assert_eq!(to_legacy_version(0), 0);
    }

    #[test]
    fn version_message_carries_both_v1_and_v2() {
        let message = build_version_message(&ClientInfo::default());
        assert_eq!(message.version_v2, Some(pack_version_v2(1, 5, 0)));
        assert_eq!(message.version_v1, Some(0x0001_0500));
    }

    #[test]
    fn negotiated_version_prefers_v2_then_v1() {
        let both = mumble_proto::tcp::Version {
            version_v1: Some(0x0001_0400),
            version_v2: Some(pack_version_v2(1, 5, 2)),
            ..Default::default()
        };
        assert_eq!(negotiated_version(&both), Some(pack_version_v2(1, 5, 2)));

        let v1_only = mumble_proto::tcp::Version { version_v1: Some(0x0001_0400), ..Default::default() };
        assert_eq!(negotiated_version(&v1_only), Some(pack_version_v2(1, 4, 0)));

        assert_eq!(negotiated_version(&mumble_proto::tcp::Version::default()), None);
    }

    #[test]
    fn legacy_version_round_trips_below_the_clamp() {
        assert_eq!(from_legacy_version(to_legacy_version(pack_version_v2(1, 4, 187))), pack_version_v2(1, 4, 187));
    }

    #[test]
    fn client_info_default_reports_protocol_version_not_zero() {
        // Regression test: `version_v2` must default to a real protocol-compatibility version
        // (`PROTOCOL_VERSION`, matching what `libmumble` itself reports), not 0 -- an all-zero
        // `version_v2` would misreport this client as pre-dating every real Mumble release and trip
        // every server-side legacy-compatibility gate at once (confirmed these gates are real:
        // upstream `murmur/Messages.cpp` branches on thresholds like `1.2.1`/`1.4.0`/`1.5.0`).
        let info = ClientInfo::default();
        assert_ne!(info.version_v2, 0);
        assert_eq!(info.version_v2, pack_version_v2(PROTOCOL_VERSION.0, PROTOCOL_VERSION.1, PROTOCOL_VERSION.2));
    }

    #[tokio::test]
    async fn handshake_completes_on_server_sync_and_collects_updates_along_the_way() {
        let (mut client, mut server) = tokio::io::duplex(4096);

        message::write_message(
            &mut server,
            MessageType::Version,
            &mumble_proto::tcp::Version {
                version_v2: Some(pack_version_v2(1, 5, 735)),
                release: Some("1.5.735".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        message::write_message(
            &mut server,
            MessageType::CryptSetup,
            &mumble_proto::tcp::CryptSetup { key: Some(vec![1, 2, 3]), ..Default::default() },
        )
        .await
        .unwrap();
        message::write_message(
            &mut server,
            MessageType::ChannelState,
            &mumble_proto::tcp::ChannelState { channel_id: Some(0), name: Some("Root".into()), ..Default::default() },
        )
        .await
        .unwrap();
        message::write_message(
            &mut server,
            MessageType::UserState,
            &mumble_proto::tcp::UserState { session: Some(7), name: Some("alice".into()), ..Default::default() },
        )
        .await
        .unwrap();
        message::write_message(
            &mut server,
            MessageType::ServerSync,
            &mumble_proto::tcp::ServerSync {
                session: Some(7),
                max_bandwidth: Some(72000),
                welcome_text: Some("hi".into()),
                permissions: Some(0xF),
            },
        )
        .await
        .unwrap();

        let outcome = perform_handshake(&mut client, &client_info(), &credentials()).await.unwrap();

        assert_eq!(outcome.session, 7);
        assert_eq!(outcome.max_bandwidth, Some(72000));
        assert_eq!(outcome.welcome_text.as_deref(), Some("hi"));
        assert_eq!(outcome.permissions, Some(0xF));
        assert_eq!(outcome.crypt_setup.unwrap().key(), Some([1u8, 2, 3].as_slice()));
        assert_eq!(outcome.server_version.unwrap().version_v2, Some(pack_version_v2(1, 5, 735)));
        assert_eq!(outcome.channel_states.len(), 1);
        assert_eq!(outcome.user_states.len(), 1);

        // The client must have sent Version then Authenticate, in that order, without waiting.
        let first = message::read_message(&mut server).await.unwrap();
        assert!(matches!(first, Message::Version(_)));
        let second = message::read_message(&mut server).await.unwrap();
        match second {
            Message::Authenticate(auth) => {
                assert_eq!(auth.username.as_deref(), Some("alice"));
                assert_eq!(auth.opus, Some(true));
            }
            other => panic!("expected Authenticate, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_second_crypt_setup_before_server_sync_replaces_the_first() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        for key in [[0x11u8; 16], [0x22u8; 16]] {
            message::write_message(
                &mut server,
                MessageType::CryptSetup,
                &mumble_proto::tcp::CryptSetup { key: Some(key.to_vec()), ..Default::default() },
            )
            .await
            .unwrap();
        }
        message::write_message(
            &mut server,
            MessageType::ServerSync,
            &mumble_proto::tcp::ServerSync { session: Some(1), ..Default::default() },
        )
        .await
        .unwrap();

        let outcome = perform_handshake(&mut client, &client_info(), &credentials()).await.unwrap();

        assert_eq!(outcome.crypt_setup.unwrap().key(), Some([0x22u8; 16].as_slice()));
    }

    #[tokio::test]
    async fn handshake_fails_on_reject() {
        let (mut client, mut server) = tokio::io::duplex(4096);

        message::write_message(
            &mut server,
            MessageType::Reject,
            &mumble_proto::tcp::Reject { reason: Some("server full".into()), ..Default::default() },
        )
        .await
        .unwrap();

        let err = perform_handshake(&mut client, &client_info(), &credentials()).await.unwrap_err();

        assert!(matches!(err, HandshakeError::Rejected(reject) if reject.reason.as_deref() == Some("server full")));
    }

    #[test]
    fn the_authenticate_message_is_wiped_of_its_secrets() {
        let credentials = Credentials::new("alice")
            .with_password(String::from("hunter2-secret"))
            .with_tokens(["token-secret", "another-token"].map(String::from));
        let mut authenticate = build_authenticate_message(&credentials, ClientType::Regular);
        assert_eq!(authenticate.0.password.as_deref(), Some("hunter2-secret"));
        assert_eq!(authenticate.0.tokens.len(), 2);

        authenticate.wipe();

        assert_eq!(authenticate.0.password, None);
        assert!(authenticate.0.tokens.is_empty());
        // Only the secrets go; the rest of the message is intact.
        assert_eq!(authenticate.0.username.as_deref(), Some("alice"));
        assert_eq!(authenticate.0.opus, Some(true));
        // The caller's credentials are untouched.
        assert!(credentials.has_password());
        assert_eq!(credentials.token_count(), 2);
        assert_eq!(credentials.password.as_ref().map(|password| password.as_str()), Some("hunter2-secret"));
    }

    #[test]
    fn credentials_debug_redacts_password_and_tokens() {
        let credentials = Credentials::new("alice")
            .with_password(String::from("hunter2-secret"))
            .with_tokens(["token-one-secret", "token-two-secret"].map(String::from));
        let shown = format!("{credentials:?}");
        assert!(shown.contains("alice"));
        assert!(!shown.contains("hunter2-secret"));
        assert!(!shown.contains("token-one-secret"));
        assert!(!shown.contains("token-two-secret"));
        assert!(shown.contains("<redacted>"));
        assert!(shown.contains("2 redacted"));
        assert!(format!("{:?}", Credentials::default()).contains("None"));
    }

    #[test]
    fn credentials_keep_secrets_in_wiping_buffers() {
        // Compile-time proof: these bounds fail to build if a field stops wiping itself on drop.
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let credentials = Credentials::new("alice").with_password(String::from("pw")).with_token(String::from("t"));
        assert_zeroize_on_drop(&credentials.password);
        assert_zeroize_on_drop(&credentials.tokens);
    }

    #[test]
    fn credentials_builders_set_each_field() {
        let credentials = Credentials::new("alice");
        assert_eq!(credentials.username(), "alice");
        assert!(!credentials.has_password());
        assert_eq!(credentials.token_count(), 0);

        let credentials =
            credentials.with_password(zeroize::Zeroizing::new(String::from("pw"))).with_token(String::from("one"));
        assert!(credentials.has_password());
        assert_eq!(credentials.token_count(), 1);
        // `with_tokens` replaces the tokens added before.
        let credentials = credentials.with_tokens(["a", "b", "c"].map(String::from));
        assert_eq!(credentials.token_count(), 3);
        assert!(credentials.clone().has_password());
    }

    #[test]
    fn handshake_outcome_debug_redacts_the_crypt_setup() {
        let outcome = HandshakeOutcome {
            session: 7,
            welcome_text: Some("welcome".into()),
            crypt_setup: Some(SecretCryptSetup::from(mumble_proto::tcp::CryptSetup {
                key: Some(vec![0xAB; 16]),
                client_nonce: Some(vec![0xCD; 16]),
                server_nonce: Some(vec![0xEF; 16]),
            })),
            ..Default::default()
        };
        let shown = format!("{outcome:?}");
        assert!(shown.contains("session: 7"));
        assert!(shown.contains("welcome"));
        for byte in ["171", "205", "239"] {
            assert!(!shown.contains(byte), "{byte} leaked: {shown}");
        }
        assert!(shown.contains("crypt_setup: Some(\"<redacted>\")"));
        assert!(format!("{:?}", HandshakeOutcome::default()).contains("crypt_setup: None"));
    }

    /// Runs `send_handshake_messages` over a duplex pipe and returns every byte it wrote.
    async fn written_handshake(credentials: &Credentials, client_type: ClientType) -> Vec<u8> {
        let (mut client, mut server) = tokio::io::duplex(4096);
        send_handshake_messages(&mut client, &client_info(), credentials, client_type).await.unwrap();
        drop(client);
        let mut written = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut server, &mut written).await.unwrap();
        written
    }

    fn golden_credentials() -> Credentials {
        Credentials::new("alice").with_password(String::from("pw")).with_token(String::from("t1"))
    }

    #[tokio::test]
    async fn regular_handshake_is_byte_identical() {
        // Captured once from the revision before the client type existed, with `client_info()` and
        // `golden_credentials()`: a `Version` frame (type 0) followed by an `Authenticate` frame (type 2).
        const GOLDEN: &str = "00000000002808808a04120e6c696272756d626c652d746573741a054c696e75782203362e302880808080d080400002000000110a05616c696365120270771a0274312801";
        let expected: Vec<u8> =
            (0..GOLDEN.len()).step_by(2).map(|i| u8::from_str_radix(&GOLDEN[i..i + 2], 16).unwrap()).collect();

        assert_eq!(written_handshake(&golden_credentials(), ClientType::Regular).await, expected);
    }

    #[test]
    fn regular_authenticate_omits_the_client_type() {
        assert_eq!(build_authenticate_message(&golden_credentials(), ClientType::Regular).0.client_type, None);
    }

    #[tokio::test]
    async fn bot_client_type_is_sent() {
        let written = written_handshake(&golden_credentials(), ClientType::Bot).await;
        let mut cursor: &[u8] = &written;
        assert!(matches!(message::read_message(&mut cursor).await.unwrap(), Message::Version(_)));
        match message::read_message(&mut cursor).await.unwrap() {
            Message::Authenticate(auth) => {
                assert_eq!(auth.client_type, Some(1));
                assert_eq!(auth.username.as_deref(), Some("alice"));
                assert_eq!(auth.opus, Some(true));
            }
            other => panic!("expected Authenticate, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn handshake_with_invalid_channel_name_succeeds() {
        // A server that is not Murmur (Murmur re-encodes names as valid UTF-8) sends a channel name
        // with invalid UTF-8 in its connect burst.
        let (mut client, mut server) = tokio::io::duplex(4096);
        crate::tcp::write_frame(
            &mut server,
            MessageType::ChannelState.into(),
            &[0x08, 0x01, 0x1a, 0x03, 0x68, 0xff, 0xfe],
        )
        .await
        .unwrap();
        message::write_message(
            &mut server,
            MessageType::ServerSync,
            &mumble_proto::tcp::ServerSync { session: Some(3), ..Default::default() },
        )
        .await
        .unwrap();

        let outcome = perform_handshake(&mut client, &client_info(), &credentials()).await.unwrap();

        assert_eq!(outcome.session, 3);
        assert_eq!(outcome.channel_states.len(), 1);
        assert_eq!(outcome.channel_states[0].name.as_deref(), Some("h\u{FFFD}\u{FFFD}"));
    }
}
