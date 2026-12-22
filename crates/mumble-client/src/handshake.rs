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
//! a caller of [`Connection::from_stream`](crate::connection::Connection::from_stream) wraps it in
//! `tokio::time::timeout` itself.

use std::collections::HashSet;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

use crate::connection::{ClientType, ConnectionOptions};
use crate::limits::ServerTextLimits;
use crate::message::{self, Message, MessageError, SecretCryptSetup};
use crate::tcp::{FrameReader, FramingError, MessageType, PayloadTooLarge, HEADER_LEN};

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

/// The frame that replaces the access tokens of a client that is already logged in: an `Authenticate` with tokens only.
pub(crate) fn access_tokens_frame(tokens: &[Zeroizing<String>]) -> Result<Zeroizing<Vec<u8>>, PayloadTooLarge> {
    let message = SecretAuthenticate(mumble_proto::tcp::Authenticate {
        tokens: tokens.iter().map(|token| token.as_str().to_owned()).collect(),
        ..Default::default()
    });
    encode_secret_frame(&message)
}

/// Encodes `message` into a buffer of its exact size, which is zeroed on drop. A buffer that grew would leave copies.
fn encode_secret_frame(message: &SecretAuthenticate) -> Result<Zeroizing<Vec<u8>>, PayloadTooLarge> {
    let mut frame = Zeroizing::new(Vec::with_capacity(HEADER_LEN + prost::Message::encoded_len(&message.0)));
    message::encode_frame_into(&mut *frame, MessageType::Authenticate, &message.0)?;
    Ok(frame)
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
///
/// The struct is `#[non_exhaustive]`, so a field can be added without a breaking release; the fields stay public and
/// readable. Outside this crate (a test fake, say) it is built with `HandshakeOutcome::default()` and assignments.
#[derive(Clone, Default)]
#[non_exhaustive]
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

/// The `Reject` of the server: why it refused the login.
///
/// Typed from the wire message; the library keeps no retry policy (whether a retry can succeed is the caller's
/// decision). `Display` is plain words for people and may change; callers that need the cause match on `kind`.
///
/// The kinds and their texts are lifted from `librumble-bot` (`crates/mumble-bot/src/connect.rs`, `RejectKind`),
/// under the licence both repositories share.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Reject {
    /// The type of the rejection; an absent `type` is [`RejectKind::None`] (the proto2 default).
    pub kind: RejectKind,
    /// The free text of the server, when it sent one.
    pub reason: Option<String>,
}

impl Reject {
    /// Builds a `Reject` from its parts (the struct is `#[non_exhaustive]`).
    pub fn new(kind: RejectKind, reason: Option<String>) -> Self {
        Self { kind, reason }
    }
}

impl From<mumble_proto::tcp::Reject> for Reject {
    fn from(reject: mumble_proto::tcp::Reject) -> Self {
        Self { kind: RejectKind::from_raw(reject.r#type), reason: reject.reason }
    }
}

/// A text for people; it may change.
impl std::fmt::Display for Reject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.reason {
            Some(reason) if !reason.is_empty() => write!(f, "{}: {reason}", self.kind),
            _ => write!(f, "{}", self.kind),
        }
    }
}

/// The type of a `Reject` message (`RejectType` of `MumbleTCP.proto`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RejectKind {
    /// No reason given; see the text.
    None,
    /// The client version is incompatible.
    WrongVersion,
    /// The user name is invalid.
    InvalidUsername,
    /// The password or certificate of a registered user is wrong.
    WrongUserPassword,
    /// The server password is wrong.
    WrongServerPassword,
    /// The user name is in use.
    UsernameInUse,
    /// The server is full.
    ServerFull,
    /// The server requires a certificate.
    NoCertificate,
    /// An authenticator refused the user.
    AuthenticatorFail,
    /// The server accepts no new connections.
    NoNewConnections,
    /// A value this crate does not know.
    Unknown(i32),
}

/// A text for people; it may change.
impl std::fmt::Display for RejectKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("no reason given"),
            Self::WrongVersion => f.write_str("incompatible client version"),
            Self::InvalidUsername => f.write_str("invalid user name"),
            Self::WrongUserPassword => f.write_str("wrong certificate or password"),
            Self::WrongServerPassword => f.write_str("wrong server password"),
            Self::UsernameInUse => f.write_str("user name in use"),
            Self::ServerFull => f.write_str("server full"),
            Self::NoCertificate => f.write_str("a certificate is required"),
            Self::AuthenticatorFail => f.write_str("the authenticator refused the user"),
            Self::NoNewConnections => f.write_str("the server accepts no new connections"),
            Self::Unknown(raw) => write!(f, "unknown reject type {raw}"),
        }
    }
}

impl RejectKind {
    /// Whether the same login is refused again until a person changes something: a wrong password, an invalid name, a
    /// missing certificate, an incompatible version, an authenticator that says no.
    ///
    /// A name in use, a full server and the like pass by themselves. So may a kind this crate does not know.
    pub fn is_configuration(self) -> bool {
        matches!(
            self,
            Self::WrongServerPassword
                | Self::WrongUserPassword
                | Self::InvalidUsername
                | Self::NoCertificate
                | Self::WrongVersion
                | Self::AuthenticatorFail
        )
    }

    fn from_raw(raw: Option<i32>) -> Self {
        use mumble_proto::tcp::reject::RejectType;
        let Some(raw) = raw else { return Self::None };
        match RejectType::try_from(raw) {
            Ok(RejectType::None) => Self::None,
            Ok(RejectType::WrongVersion) => Self::WrongVersion,
            Ok(RejectType::InvalidUsername) => Self::InvalidUsername,
            Ok(RejectType::WrongUserPw) => Self::WrongUserPassword,
            Ok(RejectType::WrongServerPw) => Self::WrongServerPassword,
            Ok(RejectType::UsernameInUse) => Self::UsernameInUse,
            Ok(RejectType::ServerFull) => Self::ServerFull,
            Ok(RejectType::NoCertificate) => Self::NoCertificate,
            Ok(RejectType::AuthenticatorFail) => Self::AuthenticatorFail,
            Ok(RejectType::NoNewConnections) => Self::NoNewConnections,
            Err(_) => Self::Unknown(raw),
        }
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum HandshakeError {
    Message(MessageError),
    /// The server sent `Reject` instead of completing the handshake (§6.2). Purely presentational
    /// upstream: no reject type triggers an automatic retry, and neither does this library.
    Rejected(Reject),
    /// The state the server sent before `ServerSync` passed one of the bounds of [`HandshakeLimits`].
    LimitExceeded(HandshakeLimit),
    /// `ServerSync` carried no session ID. Upstream's client disconnects with a protocol violation when no user
    /// matches the session; an absent field can match none. A session of `0` is a value, not a missing one.
    MissingSession,
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HandshakeError::Message(e) => write!(f, "{e}"),
            HandshakeError::Rejected(reject) => write!(f, "the server rejected the connection: {reject}"),
            HandshakeError::MissingSession => f.write_str("the server's ServerSync carried no session ID"),
            HandshakeError::LimitExceeded(limit) => {
                write!(f, "the server sent more state before ServerSync than allowed: {limit}")
            }
        }
    }
}

impl std::error::Error for HandshakeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            HandshakeError::Message(e) => Some(e),
            HandshakeError::Rejected(_) | HandshakeError::LimitExceeded(_) | HandshakeError::MissingSession => None,
        }
    }
}

impl From<MessageError> for HandshakeError {
    fn from(e: MessageError) -> Self {
        HandshakeError::Message(e)
    }
}

/// Bounds on what the handshake collects before `ServerSync`.
///
/// Only `ChannelState` and `UserState` accumulate (`Version`, `CryptSetup` and `ServerConfig` overwrite one slot, every
/// other message is dropped), so these bounds cap what a server can make the client keep before it has said it is done.
/// The memory the handshake keeps is bounded by `max_state_bytes` (an estimate of the decoded size, see below) plus the
/// id sets (at most `max_channels + max_users` `u32`s in two hash sets, about 1.5 MiB at the defaults); the two vectors
/// of the outcome grow by doubling, so their spare capacity can add as much again as the `size_of` part of the
/// estimate. One frame being decoded is not in the estimate: it is bounded by the frame limit, and decoding can make it
/// up to about 16 times larger (empty repeated strings) before it can be measured; that holds for every message after
/// `ServerSync` too.
///
/// # Counting
///
/// The count bounds count **distinct** ids, not messages: a server sends one `ChannelState` per channel and then a
/// second one for every channel that has links, and can send more than one `UserState` per session, so a bound on
/// messages would refuse a conforming server below its own cap. A state whose id is already in the set does not count
/// again. A state **without** an id (`channel_id` or `session` absent) cannot be matched to an entity and counts as a
/// new one each time: a conforming server always sets the id in the handshake, so this never refuses one, and it
/// cannot be used to slip past the cap. Repeated states for one id cost memory, which the byte estimate counts.
///
/// # The byte estimate
///
/// For each kept state, after it is decoded: `size_of` of the message, plus the `capacity()` of every `String` and
/// `Vec<u8>` it owns, plus `capacity() * size_of::<element>()` of every repeated field, plus the capacity of each
/// string of a repeated string field. The wire length would undercount what decoding builds (an empty entry of
/// `temporary_access_tokens` is 3 wire bytes and a 24-byte `String`). On a 64-bit target a `UserState` weighs 328
/// bytes and a `ChannelState` 184, plus their text: a user with a name, a certificate hash and an inline comment just
/// under the 128 bytes above which a server sends a hash costs about 350 to 500 bytes, so the 16 MiB default admits
/// about 33,000 to 48,000 users, while a server at its defaults (1000 users, 1000 channels) needs about 0.6 MiB. The
/// byte bound trips first for large counts; the count bounds matter when a consumer sets them
/// lower than the byte bound allows.
///
/// ```
/// use mumble_client::handshake::HandshakeLimits;
///
/// let limits = HandshakeLimits::default().with_max_users(200).with_max_channels(50);
/// assert_eq!(limits.max_users, 200);
/// assert_eq!(limits.max_channels, 50);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HandshakeLimits {
    /// Distinct `ChannelState.channel_id`s (default 65,536).
    pub max_channels: usize,
    /// Distinct `UserState.session`s (default 65,536).
    pub max_users: usize,
    /// Estimated memory of the kept `ChannelState`s and `UserState`s in bytes (default 16 MiB).
    pub max_state_bytes: usize,
}

impl HandshakeLimits {
    /// The default of [`max_channels`](Self::max_channels).
    pub const DEFAULT_MAX_CHANNELS: usize = 65_536;
    /// The default of [`max_users`](Self::max_users).
    pub const DEFAULT_MAX_USERS: usize = 65_536;
    /// The default of [`max_state_bytes`](Self::max_state_bytes): 16 MiB.
    pub const DEFAULT_MAX_STATE_BYTES: usize = 16 * 1024 * 1024;

    /// Sets the bound on distinct channels.
    #[must_use]
    pub fn with_max_channels(mut self, max_channels: usize) -> Self {
        self.max_channels = max_channels;
        self
    }

    /// Sets the bound on distinct users.
    #[must_use]
    pub fn with_max_users(mut self, max_users: usize) -> Self {
        self.max_users = max_users;
        self
    }

    /// Sets the bound on the estimated bytes of the collected state.
    #[must_use]
    pub fn with_max_state_bytes(mut self, max_state_bytes: usize) -> Self {
        self.max_state_bytes = max_state_bytes;
        self
    }
}

impl Default for HandshakeLimits {
    fn default() -> Self {
        Self {
            max_channels: Self::DEFAULT_MAX_CHANNELS,
            max_users: Self::DEFAULT_MAX_USERS,
            max_state_bytes: Self::DEFAULT_MAX_STATE_BYTES,
        }
    }
}

/// Which bound of [`HandshakeLimits`] the server passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HandshakeLimit {
    /// More than `limit` distinct channels.
    Channels {
        /// The bound that was passed.
        limit: usize,
    },
    /// More than `limit` distinct users.
    Users {
        /// The bound that was passed.
        limit: usize,
    },
    /// More than `limit` estimated bytes of state.
    StateBytes {
        /// The bound that was passed.
        limit: usize,
    },
}

impl std::fmt::Display for HandshakeLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HandshakeLimit::Channels { limit } => write!(f, "more than {limit} distinct channels"),
            HandshakeLimit::Users { limit } => write!(f, "more than {limit} distinct users"),
            HandshakeLimit::StateBytes { limit } => write!(f, "more than {limit} bytes of channel and user state"),
        }
    }
}

/// The estimated memory a decoded `ChannelState` keeps: `size_of` plus the capacity of every buffer it owns.
fn channel_state_size(state: &mumble_proto::tcp::ChannelState) -> usize {
    use std::mem::size_of;
    // An exhaustive destructuring: a field added to the message stops this from compiling until it is counted.
    let mumble_proto::tcp::ChannelState {
        channel_id: _,
        parent: _,
        name,
        links,
        description,
        links_add,
        links_remove,
        temporary: _,
        position: _,
        description_hash,
        max_users: _,
        is_enter_restricted: _,
        can_enter: _,
    } = state;
    size_of::<mumble_proto::tcp::ChannelState>()
        + string_capacity(name)
        + string_capacity(description)
        + bytes_capacity(description_hash)
        + links.capacity() * size_of::<u32>()
        + links_add.capacity() * size_of::<u32>()
        + links_remove.capacity() * size_of::<u32>()
}

/// The estimated memory a decoded `UserState` keeps: `size_of` plus the capacity of every buffer it owns.
fn user_state_size(state: &mumble_proto::tcp::UserState) -> usize {
    use std::mem::size_of;
    let mumble_proto::tcp::UserState {
        session: _,
        actor: _,
        name,
        user_id: _,
        channel_id: _,
        mute: _,
        deaf: _,
        suppress: _,
        self_mute: _,
        self_deaf: _,
        texture,
        plugin_context,
        plugin_identity,
        comment,
        hash,
        comment_hash,
        texture_hash,
        priority_speaker: _,
        recording: _,
        temporary_access_tokens,
        listening_channel_add,
        listening_channel_remove,
        listening_volume_adjustment,
    } = state;
    size_of::<mumble_proto::tcp::UserState>()
        + string_capacity(name)
        + bytes_capacity(texture)
        + bytes_capacity(plugin_context)
        + string_capacity(plugin_identity)
        + string_capacity(comment)
        + string_capacity(hash)
        + bytes_capacity(comment_hash)
        + bytes_capacity(texture_hash)
        + temporary_access_tokens.capacity() * size_of::<String>()
        + temporary_access_tokens.iter().map(String::capacity).sum::<usize>()
        + listening_channel_add.capacity() * size_of::<u32>()
        + listening_channel_remove.capacity() * size_of::<u32>()
        + listening_volume_adjustment.capacity() * size_of::<mumble_proto::tcp::user_state::VolumeAdjustment>()
}

fn string_capacity(value: &Option<String>) -> usize {
    value.as_ref().map_or(0, String::capacity)
}

fn bytes_capacity(value: &Option<Vec<u8>>) -> usize {
    value.as_ref().map_or(0, Vec::capacity)
}

/// What `collect_outcome` has kept so far, to check against [`HandshakeLimits`].
#[derive(Default)]
struct StateBudget {
    channel_ids: HashSet<u32>,
    user_sessions: HashSet<u32>,
    /// Entities counted without an id.
    channels_without_id: usize,
    users_without_id: usize,
    bytes: usize,
}

impl StateBudget {
    /// Counts one more `ChannelState` of `size` estimated bytes, or reports the bound it passes. Nothing is
    /// recorded when it fails.
    fn admit_channel(&mut self, id: Option<u32>, size: usize, limits: &HandshakeLimits) -> Result<(), HandshakeLimit> {
        let is_new = id.is_none_or(|id| !self.channel_ids.contains(&id));
        if is_new && self.channel_ids.len() + self.channels_without_id >= limits.max_channels {
            return Err(HandshakeLimit::Channels { limit: limits.max_channels });
        }
        self.admit_bytes(size, limits)?;
        match id {
            Some(id) => {
                self.channel_ids.insert(id);
            }
            None => self.channels_without_id += 1,
        }
        Ok(())
    }

    /// Counts one more `UserState` of `size` estimated bytes, or reports the bound it passes.
    fn admit_user(
        &mut self,
        session: Option<u32>,
        size: usize,
        limits: &HandshakeLimits,
    ) -> Result<(), HandshakeLimit> {
        let is_new = session.is_none_or(|session| !self.user_sessions.contains(&session));
        if is_new && self.user_sessions.len() + self.users_without_id >= limits.max_users {
            return Err(HandshakeLimit::Users { limit: limits.max_users });
        }
        self.admit_bytes(size, limits)?;
        match session {
            Some(session) => {
                self.user_sessions.insert(session);
            }
            None => self.users_without_id += 1,
        }
        Ok(())
    }

    fn admit_bytes(&mut self, size: usize, limits: &HandshakeLimits) -> Result<(), HandshakeLimit> {
        match self.bytes.checked_add(size) {
            Some(total) if total <= limits.max_state_bytes => {
                self.bytes = total;
                Ok(())
            }
            _ => Err(HandshakeLimit::StateBytes { limit: limits.max_state_bytes }),
        }
    }
}

/// Where the handshake loop gets its messages from: the connection's buffered frame reader (bytes read past
/// `ServerSync` stay buffered for the connection).
trait MessageSource {
    async fn next_message(&mut self) -> Result<Message, MessageError>;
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
            // The transport ended before `ServerSync`.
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
    let secret_frame = encode_secret_frame(&authenticate).map_err(FramingError::from)?;
    stream.write_all(&secret_frame).await.map_err(FramingError::from)?;
    stream.flush().await.map_err(FramingError::from)?;
    Ok(())
}

/// Reads messages from `source` until `Reject` (`Err`) or `ServerSync` (`Ok`, §6.1 point 5).
///
/// A `ServerConfig` seen before `ServerSync` is applied to `limits`; the caller keeps tracking the same
/// value afterwards. The `ChannelState`s and `UserState`s kept stay within `bounds`: the handshake ends at the
/// message that passes one, without waiting for `ServerSync`.
async fn collect_outcome<M: MessageSource>(
    source: &mut M,
    limits: &mut ServerTextLimits,
    bounds: &HandshakeLimits,
) -> Result<HandshakeOutcome, HandshakeError> {
    let mut outcome = HandshakeOutcome::default();
    let mut budget = StateBudget::default();

    loop {
        match source.next_message().await? {
            Message::Reject(reject) => return Err(HandshakeError::Rejected(Reject::from(reject))),
            Message::Version(version) => outcome.server_version = Some(version),
            Message::CryptSetup(crypt_setup) => outcome.crypt_setup = Some(crypt_setup),
            Message::ChannelState(channel_state) => {
                budget
                    .admit_channel(channel_state.channel_id, channel_state_size(&channel_state), bounds)
                    .map_err(HandshakeError::LimitExceeded)?;
                outcome.channel_states.push(channel_state);
            }
            Message::UserState(user_state) => {
                budget
                    .admit_user(user_state.session, user_state_size(&user_state), bounds)
                    .map_err(HandshakeError::LimitExceeded)?;
                outcome.user_states.push(user_state);
            }
            Message::ServerConfig(config) => limits.apply_server_config(&config),
            Message::ServerSync(server_sync) => {
                outcome.session = server_sync.session.ok_or(HandshakeError::MissingSession)?;
                outcome.max_bandwidth = server_sync.max_bandwidth;
                outcome.welcome_text = server_sync.welcome_text;
                outcome.permissions = server_sync.permissions;
                return Ok(outcome);
            }
            _ => {}
        }
    }
}

/// The handshake of a `Connection`: sends `Version` then `Authenticate` without waiting (§6.1 point 2), then reads
/// through `reader`, so the frame limit applies and bytes read past `ServerSync` stay buffered in `reader`. A `ServerConfig` that
/// arrives before `ServerSync` is applied to `limits`. `client_type` is announced in `Authenticate`. Every
/// message that had to be repaired to decode (see `message::decode_frame`) adds one to `repaired_decodes`.
pub(crate) async fn perform_buffered_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    reader: &mut FrameReader,
    limits: &mut ServerTextLimits,
    client_info: &ClientInfo,
    credentials: &Credentials,
    options: &ConnectionOptions,
    repaired_decodes: &mut u64,
) -> Result<HandshakeOutcome, HandshakeError> {
    send_handshake_messages(stream, client_info, credentials, options.client_type).await?;
    collect_outcome(&mut BufferedSource { stream, reader, repaired_decodes }, limits, &options.handshake_limits).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::Connection;
    use crate::test_support::{client_info, credentials};

    /// Runs the handshake of a `Connection` over `client` and returns its outcome.
    async fn handshake_over(client: tokio::io::DuplexStream) -> Result<HandshakeOutcome, HandshakeError> {
        Connection::from_stream(client, &client_info(), &credentials()).await.map(|(_connection, outcome)| outcome)
    }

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
        let (client, mut server) = tokio::io::duplex(4096);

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

        let outcome = handshake_over(client).await.unwrap();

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
        let (client, mut server) = tokio::io::duplex(4096);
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

        let outcome = handshake_over(client).await.unwrap();

        assert_eq!(outcome.crypt_setup.unwrap().key(), Some([0x22u8; 16].as_slice()));
    }

    #[tokio::test]
    async fn handshake_fails_on_reject() {
        let (client, mut server) = tokio::io::duplex(4096);

        message::write_message(
            &mut server,
            MessageType::Reject,
            &mumble_proto::tcp::Reject { reason: Some("server full".into()), ..Default::default() },
        )
        .await
        .unwrap();

        let err = handshake_over(client).await.unwrap_err();

        assert!(matches!(err, HandshakeError::Rejected(reject) if reject.reason.as_deref() == Some("server full")));
    }

    #[tokio::test]
    async fn server_sync_without_session_is_missing_session() {
        let (client, mut server) = tokio::io::duplex(4096);
        message::write_message(&mut server, MessageType::ServerSync, &mumble_proto::tcp::ServerSync::default())
            .await
            .unwrap();

        let err = handshake_over(client).await.unwrap_err();

        assert!(matches!(err, HandshakeError::MissingSession), "{err:?}");
        assert!(!err.to_string().contains('{'));
    }

    #[tokio::test]
    async fn server_sync_with_session_zero_is_a_session() {
        let (client, mut server) = tokio::io::duplex(4096);
        message::write_message(
            &mut server,
            MessageType::ServerSync,
            &mumble_proto::tcp::ServerSync { session: Some(0), ..Default::default() },
        )
        .await
        .unwrap();

        let outcome = handshake_over(client).await.unwrap();

        assert_eq!(outcome.session, 0);
    }

    #[test]
    fn reject_is_typed_and_displayed_in_words() {
        use mumble_proto::tcp::reject::RejectType;
        let cases = [
            (RejectType::None, RejectKind::None, "no reason given"),
            (RejectType::WrongVersion, RejectKind::WrongVersion, "incompatible client version"),
            (RejectType::InvalidUsername, RejectKind::InvalidUsername, "invalid user name"),
            (RejectType::WrongUserPw, RejectKind::WrongUserPassword, "wrong certificate or password"),
            (RejectType::WrongServerPw, RejectKind::WrongServerPassword, "wrong server password"),
            (RejectType::UsernameInUse, RejectKind::UsernameInUse, "user name in use"),
            (RejectType::ServerFull, RejectKind::ServerFull, "server full"),
            (RejectType::NoCertificate, RejectKind::NoCertificate, "a certificate is required"),
            (RejectType::AuthenticatorFail, RejectKind::AuthenticatorFail, "the authenticator refused the user"),
            (RejectType::NoNewConnections, RejectKind::NoNewConnections, "the server accepts no new connections"),
        ];
        for (raw, kind, words) in cases {
            let wire = mumble_proto::tcp::Reject { r#type: Some(raw as i32), reason: Some("try later".into()) };
            let reject = Reject::from(wire);
            assert_eq!(reject.kind, kind);
            assert_eq!(reject.reason.as_deref(), Some("try later"));
            assert_eq!(kind.to_string(), words);
            let shown = HandshakeError::Rejected(reject).to_string();
            assert_eq!(shown, format!("the server rejected the connection: {words}: try later"));
            assert!(!shown.contains('{') && !shown.contains('}'), "{shown}");
        }

        let unknown = Reject::from(mumble_proto::tcp::Reject { r#type: Some(99), reason: None });
        assert_eq!(unknown.kind, RejectKind::Unknown(99));
        assert_eq!(unknown.to_string(), "unknown reject type 99");

        let absent = Reject::from(mumble_proto::tcp::Reject { r#type: None, reason: Some(String::new()) });
        assert_eq!(absent.kind, RejectKind::None);
        assert_eq!(absent.to_string(), "no reason given", "an empty reason is not shown");
        assert_eq!(
            Reject::new(RejectKind::ServerFull, None),
            Reject::from(mumble_proto::tcp::Reject { r#type: Some(RejectType::ServerFull as i32), reason: None })
        );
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
    fn only_refusals_a_person_must_fix_are_about_the_configuration() {
        use RejectKind as K;
        for kind in [
            K::WrongServerPassword,
            K::WrongUserPassword,
            K::InvalidUsername,
            K::NoCertificate,
            K::WrongVersion,
            K::AuthenticatorFail,
        ] {
            assert!(kind.is_configuration(), "{kind:?}");
        }
        for kind in [K::None, K::UsernameInUse, K::ServerFull, K::NoNewConnections, K::Unknown(99)] {
            assert!(!kind.is_configuration(), "{kind:?}");
        }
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
        let (client, mut server) = tokio::io::duplex(4096);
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

        let outcome = handshake_over(client).await.unwrap();

        assert_eq!(outcome.session, 3);
        assert_eq!(outcome.channel_states.len(), 1);
        assert_eq!(outcome.channel_states[0].name.as_deref(), Some("h\u{FFFD}\u{FFFD}"));
    }

    // ---------------------------------------------------------------------------------------------
    // Handshake limits
    // ---------------------------------------------------------------------------------------------

    use std::time::Duration;

    fn channel(id: u32, name_len: usize) -> mumble_proto::tcp::ChannelState {
        mumble_proto::tcp::ChannelState { channel_id: Some(id), name: Some("n".repeat(name_len)), ..Default::default() }
    }

    fn links(id: u32, to: u32) -> mumble_proto::tcp::ChannelState {
        mumble_proto::tcp::ChannelState { channel_id: Some(id), links: vec![to], ..Default::default() }
    }

    fn user(session: u32) -> mumble_proto::tcp::UserState {
        mumble_proto::tcp::UserState {
            session: Some(session),
            name: Some(format!("user{session}")),
            ..Default::default()
        }
    }

    /// One frame of `message`.
    fn frame_of<M: prost::Message>(message_type: MessageType, message: &M) -> Vec<u8> {
        let mut out = Vec::new();
        message::encode_frame_into(&mut out, message_type, message).unwrap();
        out
    }

    fn sync() -> Vec<u8> {
        frame_of(MessageType::ServerSync, &mumble_proto::tcp::ServerSync { session: Some(1), ..Default::default() })
    }

    /// Runs `Connection::from_stream_with_options` against a server that sends `frames` and then stays silent.
    async fn handshake_with(
        options: ConnectionOptions,
        frames: Vec<Vec<u8>>,
    ) -> Result<HandshakeOutcome, HandshakeError> {
        let (client, mut server) = tokio::io::duplex(16 * 1024 * 1024);
        for frame in frames {
            tokio::io::AsyncWriteExt::write_all(&mut server, &frame).await.unwrap();
        }
        let result = Connection::from_stream_with_options(client, &client_info(), &credentials(), options).await;
        // The server's end stays open until the handshake is over: a closed stream would end it as well.
        drop(server);
        result.map(|(_connection, outcome)| outcome)
    }

    fn channel_frames(ids: impl IntoIterator<Item = u32>) -> Vec<Vec<u8>> {
        ids.into_iter().map(|id| frame_of(MessageType::ChannelState, &channel(id, 4))).collect()
    }

    fn user_frames(sessions: impl IntoIterator<Item = u32>) -> Vec<Vec<u8>> {
        sessions.into_iter().map(|session| frame_of(MessageType::UserState, &user(session))).collect()
    }

    fn with_limits(limits: HandshakeLimits) -> ConnectionOptions {
        ConnectionOptions::default().with_handshake_limits(limits)
    }

    #[tokio::test]
    async fn handshake_stops_at_the_channel_limit() {
        let options = with_limits(HandshakeLimits::default().with_max_channels(3));
        let mut frames = channel_frames(0..3);
        frames.push(sync());
        assert_eq!(handshake_with(options.clone(), frames).await.unwrap().channel_states.len(), 3);

        let mut frames = channel_frames(0..4);
        frames.push(sync());
        let error = handshake_with(options, frames).await.unwrap_err();
        assert!(matches!(error, HandshakeError::LimitExceeded(HandshakeLimit::Channels { limit: 3 })), "{error:?}");
    }

    #[tokio::test]
    async fn handshake_stops_at_the_user_limit() {
        let options = with_limits(HandshakeLimits::default().with_max_users(2));
        let mut frames = user_frames(1..=2);
        frames.push(sync());
        assert_eq!(handshake_with(options.clone(), frames).await.unwrap().user_states.len(), 2);

        let mut frames = user_frames(1..=3);
        frames.push(sync());
        let error = handshake_with(options, frames).await.unwrap_err();
        assert!(matches!(error, HandshakeError::LimitExceeded(HandshakeLimit::Users { limit: 2 })), "{error:?}");
    }

    #[tokio::test]
    async fn handshake_stops_at_the_byte_limit() {
        let one = channel_state_size(&channel(0, 1000));
        // Room for two states and a half.
        let options = with_limits(HandshakeLimits::default().with_max_state_bytes(one * 5 / 2));
        let framed = |count: u32| {
            let mut frames: Vec<Vec<u8>> =
                (0..count).map(|id| frame_of(MessageType::ChannelState, &channel(id, 1000))).collect();
            frames.push(sync());
            frames
        };
        assert_eq!(handshake_with(options.clone(), framed(2)).await.unwrap().channel_states.len(), 2);
        let error = handshake_with(options.clone(), framed(3)).await.unwrap_err();
        assert!(
            matches!(error, HandshakeError::LimitExceeded(HandshakeLimit::StateBytes { limit }) if limit == one * 5 / 2),
            "{error:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_limit_ends_the_handshake_at_the_offending_frame() {
        // `limit + 1` channel states and then nothing: no `ServerSync`, the stream stays open.
        let options = with_limits(HandshakeLimits::default().with_max_channels(2));
        let result = tokio::time::timeout(Duration::from_secs(60), handshake_with(options, channel_frames(0..3))).await;
        let error = result.expect("the handshake must end at the offending frame, not wait for ServerSync");
        assert!(matches!(error, Err(HandshakeError::LimitExceeded(HandshakeLimit::Channels { limit: 2 }))));
    }

    #[tokio::test]
    async fn default_limits_admit_a_default_murmur() {
        // 1000 users with an inline comment just under the 128 bytes that a server sends as a hash, 1000 channels,
        // 100 of them linked (the server sends a second `ChannelState` for each).
        let mut frames = channel_frames(0..1000);
        frames.extend((0..100).map(|id| frame_of(MessageType::ChannelState, &links(id, id + 1))));
        frames.extend((1..=1000).map(|session| {
            let state = mumble_proto::tcp::UserState {
                comment: Some("c".repeat(127)),
                hash: Some("h".repeat(40)),
                ..user(session)
            };
            frame_of(MessageType::UserState, &state)
        }));
        frames.push(sync());

        let outcome = handshake_with(ConnectionOptions::default(), frames).await.unwrap();

        assert_eq!(outcome.channel_states.len(), 1100);
        assert_eq!(outcome.user_states.len(), 1000);
    }

    #[test]
    fn the_defaults_are_the_documented_ones() {
        let limits = HandshakeLimits::default();
        assert_eq!(limits.max_channels, 65_536);
        assert_eq!(limits.max_users, 65_536);
        assert_eq!(limits.max_state_bytes, 16 * 1024 * 1024);
        assert_eq!(ConnectionOptions::default().handshake_limits, limits);
    }

    #[tokio::test]
    async fn linked_channels_do_not_count_twice() {
        // N channel states, then K links messages for K of those ids, in the server's order.
        let n = 10u32;
        let mut frames = channel_frames(0..n);
        frames.extend((0..4).map(|id| frame_of(MessageType::ChannelState, &links(id, id + 1))));
        frames.push(sync());

        let exact = with_limits(HandshakeLimits::default().with_max_channels(n as usize));
        assert_eq!(handshake_with(exact, frames.clone()).await.unwrap().channel_states.len(), 14);

        let one_less = with_limits(HandshakeLimits::default().with_max_channels(n as usize - 1));
        let error = handshake_with(one_less, frames).await.unwrap_err();
        assert!(
            matches!(error, HandshakeError::LimitExceeded(HandshakeLimit::Channels { limit }) if limit == n as usize - 1),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn repeated_states_for_one_id_are_bounded_by_bytes() {
        let options = with_limits(HandshakeLimits::default().with_max_channels(10).with_max_state_bytes(20_000));
        let mut frames: Vec<Vec<u8>> =
            (0..100).map(|_| frame_of(MessageType::ChannelState, &channel(5, 1000))).collect();
        frames.push(sync());

        let error = handshake_with(options, frames).await.unwrap_err();

        assert!(
            matches!(error, HandshakeError::LimitExceeded(HandshakeLimit::StateBytes { limit: 20_000 })),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_session_sent_twice_counts_once() {
        let options = with_limits(HandshakeLimits::default().with_max_users(1));
        let mut frames = user_frames([7, 7]);
        frames.push(sync());
        assert_eq!(handshake_with(options.clone(), frames).await.unwrap().user_states.len(), 2);

        let mut frames = user_frames([7, 8]);
        frames.push(sync());
        let error = handshake_with(options, frames).await.unwrap_err();
        assert!(matches!(error, HandshakeError::LimitExceeded(HandshakeLimit::Users { limit: 1 })), "{error:?}");
    }

    #[tokio::test]
    async fn states_without_an_id_count_as_new_entities() {
        let idless_channel = frame_of(MessageType::ChannelState, &mumble_proto::tcp::ChannelState::default());
        let idless_user = frame_of(MessageType::UserState, &mumble_proto::tcp::UserState::default());
        let options = with_limits(HandshakeLimits::default().with_max_channels(3).with_max_users(3));

        let mut frames = vec![idless_channel.clone(); 3];
        frames.extend(vec![idless_user.clone(); 3]);
        frames.push(sync());
        let outcome = handshake_with(options.clone(), frames).await.unwrap();
        assert_eq!((outcome.channel_states.len(), outcome.user_states.len()), (3, 3));

        let mut frames = vec![idless_channel; 4];
        frames.push(sync());
        let error = handshake_with(options.clone(), frames).await.unwrap_err();
        assert!(matches!(error, HandshakeError::LimitExceeded(HandshakeLimit::Channels { limit: 3 })), "{error:?}");

        let mut frames = vec![idless_user; 4];
        frames.push(sync());
        let error = handshake_with(options, frames).await.unwrap_err();
        assert!(matches!(error, HandshakeError::LimitExceeded(HandshakeLimit::Users { limit: 3 })), "{error:?}");
    }

    #[tokio::test]
    async fn empty_access_tokens_trip_the_estimate_not_the_wire_bytes() {
        // 1000 empty tokens: 3 wire bytes each, but a 24-byte `String` each once decoded.
        let state = mumble_proto::tcp::UserState { temporary_access_tokens: vec![String::new(); 1000], ..user(1) };
        let frame = frame_of(MessageType::UserState, &state);
        let wire_payload = frame.len() - HEADER_LEN;
        assert!(wire_payload < 5_000, "{wire_payload}");
        let mut frames = vec![frame];
        frames.push(sync());

        let between = with_limits(HandshakeLimits::default().with_max_state_bytes(10_000));
        let error = handshake_with(between, frames.clone()).await.unwrap_err();
        assert!(
            matches!(error, HandshakeError::LimitExceeded(HandshakeLimit::StateBytes { limit: 10_000 })),
            "{error:?}"
        );

        let roomy = with_limits(HandshakeLimits::default().with_max_state_bytes(100_000));
        assert_eq!(handshake_with(roomy, frames).await.unwrap().user_states.len(), 1);
    }

    #[test]
    fn retained_size_counts_every_field() {
        use mumble_proto::tcp::user_state::VolumeAdjustment;
        use std::mem::size_of;
        // Every field is written out: a field added to the `.proto` stops this from compiling until it is counted.
        let channel = mumble_proto::tcp::ChannelState {
            channel_id: Some(1),
            parent: Some(0),
            name: Some(String::with_capacity(10)),
            links: Vec::with_capacity(3),
            description: Some(String::with_capacity(20)),
            links_add: Vec::with_capacity(5),
            links_remove: Vec::with_capacity(7),
            temporary: Some(false),
            position: Some(0),
            description_hash: Some(Vec::with_capacity(30)),
            max_users: Some(0),
            is_enter_restricted: Some(false),
            can_enter: Some(true),
        };
        let expected = size_of::<mumble_proto::tcp::ChannelState>() + 10 + 3 * 4 + 20 + 5 * 4 + 7 * 4 + 30;
        assert_eq!(channel_state_size(&channel), expected);

        let mut tokens = Vec::with_capacity(4);
        tokens.push(String::with_capacity(11));
        tokens.push(String::with_capacity(13));
        let user = mumble_proto::tcp::UserState {
            session: Some(1),
            actor: Some(0),
            name: Some(String::with_capacity(10)),
            user_id: Some(0),
            channel_id: Some(0),
            mute: Some(false),
            deaf: Some(false),
            suppress: Some(false),
            self_mute: Some(false),
            self_deaf: Some(false),
            texture: Some(Vec::with_capacity(21)),
            plugin_context: Some(Vec::with_capacity(22)),
            plugin_identity: Some(String::with_capacity(23)),
            comment: Some(String::with_capacity(24)),
            hash: Some(String::with_capacity(25)),
            comment_hash: Some(Vec::with_capacity(26)),
            texture_hash: Some(Vec::with_capacity(27)),
            priority_speaker: Some(false),
            recording: Some(false),
            temporary_access_tokens: tokens,
            listening_channel_add: Vec::with_capacity(3),
            listening_channel_remove: Vec::with_capacity(5),
            listening_volume_adjustment: Vec::with_capacity(2),
        };
        let expected = size_of::<mumble_proto::tcp::UserState>()
            + 10
            + 21
            + 22
            + 23
            + 24
            + 25
            + 26
            + 27
            + 4 * size_of::<String>()
            + 11
            + 13
            + 3 * 4
            + 5 * 4
            + 2 * size_of::<VolumeAdjustment>();
        assert_eq!(user_state_size(&user), expected);
    }
}
