//! `VoiceSession`: assembles STEP_5's UDP wire formats (`udp`, `udp::legacy`), STEP_6's OCB2 crypto
//! session (`voice_crypto::VoiceCryptState`), and STEP_7's Opus codec (`codec::{Encoder, Decoder}`)
//! into one client-side voice pipeline. STEP_8 deliberately left these three pieces unassembled,
//! pending "the first concrete caller need that could justify" doing so (STEP_8.md's own "Notes") —
//! that caller is `rumble`, a downstream GUI/audio client built on this library, per its own plan
//! (`rumble/planning/PLAN.md`, STEP 6a).
//!
//! ## Transport-agnostic by design, exactly like `Connection`
//! Mirrors `connection::Connection`'s own precedent (§10, STEP_8's "Notes" on why UDP wasn't folded
//! into `Connection` in the first place): `VoiceSession` performs the crypto/codec/dispatch
//! *transform* on whole packets, but does not own a socket, and this crate's main dependencies gain no
//! `tokio` networking feature as a result. A caller owns its `tokio::net::UdpSocket` (or drives a TCP
//! `UDPTunnel` fallback through `Connection` instead, §5.1) and calls `encode_audio_frame`/
//! `encode_ping`/`decode_packet` around its own `send_to`/`recv_from` — exactly the same division of
//! responsibility as `Connection` not calling `TcpStream::connect` itself. See this module's tests for
//! a real two-`UdpSocket` round trip demonstrating the intended usage loop end to end.
//!
//! ## UDP is encrypted, the TCP tunnel is not
//! `encode_audio_frame`, `encode_ping`, `decode_packet` and `decode_packet_raw` are for the **UDP
//! socket only**: they OCB2-encrypt and decrypt. A `UDPTunnel` payload is plaintext: upstream copies
//! it unencrypted into the message and the server decodes it without decryption
//! (`ServerHandler.cpp:333-353, 674-684`; `Server.cpp:1780-1800`), because TCP is already inside TLS.
//! Use `encode_tunnel_audio_frame_into` and the `decode_tunnel_packet*` functions for it.
//! The tunnel functions never touch the crypto state. An encrypted packet and a plaintext one cannot be
//! told apart reliably (an OCB2 packet starts with an IV byte that is `0` or `1` in 2 of 256 cases, and
//! prost accepts many byte strings as an `Audio`), so the transport decides which decoder applies.
//!
//! ## Hot path: which call allocates what
//! Voice arrives and leaves at 50 packets per second per speaker, so every call has a variant that
//! works in buffers the caller keeps (WP-L04, ADR-0051). In steady state (after the first packet
//! of each sender, which creates its Opus decoder, and once the caller's buffers have grown to the
//! largest packet) these allocate nothing on the Rust heap, also for rejected and malformed packets:
//!
//! | Allocation-free | Owned result (one allocation per packet) |
//! | --- | --- |
//! | [`VoiceSession::encode_audio_frame_into`] | [`VoiceSession::encode_audio_frame`] |
//! | [`VoiceSession::encode_ping_into`] | [`VoiceSession::encode_ping`] |
//! | [`VoiceSession::encode_tunnel_audio_frame_into`] | — |
//! | [`VoiceSession::encode_tunnel_ping_into`] | — |
//! | [`VoiceSession::decode_packet_into`] | [`VoiceSession::decode_packet`] |
//! | [`VoiceSession::decode_packet_raw_ref`] | [`VoiceSession::decode_packet_raw`] |
//! | [`VoiceSession::decode_tunnel_packet_into`] | [`VoiceSession::decode_tunnel_packet`] |
//! | [`VoiceSession::decode_tunnel_packet_raw_ref`] | [`VoiceSession::decode_tunnel_packet_raw`] |
//!
//! The owned variants allocate only what they return (none for a ping, a rejected or a malformed
//! packet). Buffer sizing: a datagram is at most [`MAX_UDP_PACKET_SIZE`] bytes; the PCM of one
//! packet at most [`MAX_FRAME_SAMPLES_PER_CHANNEL`] times the channel count of
//! [`VoiceSession::decode_channels`]. The `_into` functions **append**: `clear()` the buffer before
//! each call (or after sending). A buffer that is split and handed on while still referenced grows
//! again. The counts are proven by `tests/alloc_free_voice.rs` (a counting global allocator); libopus
//! allocates, if at all, in C, which that count does not see.
//!
//! The session keeps the last outgoing payload, the last received plaintext and the last decoded
//! PCM in its own buffers; they are wiped when the session is dropped. The caller's buffers hold
//! plaintext voice too and are the caller's to clear.
//!
//! ```no_run
//! use bytes::BytesMut;
//! use mumble_client::voice::{DecodedVoice, VoiceSession, MAX_FRAME_SAMPLES_PER_CHANNEL, MAX_UDP_PACKET_SIZE};
//!
//! fn pump(session: &mut VoiceSession, socket: &std::net::UdpSocket, frames: &[Vec<i16>]) -> std::io::Result<()> {
//!     // Buffers owned by the caller, reused for every packet.
//!     let mut datagram = BytesMut::with_capacity(MAX_UDP_PACKET_SIZE);
//!     let mut received = [0u8; 2 * MAX_UDP_PACKET_SIZE];
//!     let mut pcm = Vec::with_capacity(MAX_FRAME_SAMPLES_PER_CHANNEL * 2);
//!
//!     for (frame_number, frame) in frames.iter().enumerate() {
//!         datagram.clear();
//!         if session.encode_audio_frame_into(frame, 0, frame_number as u64, false, &mut datagram).is_ok() {
//!             socket.send(&datagram)?;
//!         }
//!
//!         let len = socket.recv(&mut received)?;
//!         pcm.clear();
//!         match session.decode_packet_into(&received[..len], &mut pcm) {
//!             Ok(DecodedVoice::Audio { sender_session, pcm_len, .. }) => {
//!                 // `pcm[..pcm_len]` is the speaker's audio; hand it to the mixer.
//!                 let _ = (sender_session, &pcm[..pcm_len]);
//!             }
//!             Ok(_) => {}  // a ping (or an undecodable legacy codec)
//!             Err(_) => {} // dropped: rejected, malformed or undecodable
//!         }
//!     }
//!     Ok(())
//! }
//! ```
//!
//! ## Wire-format mode is decided once per session, not per packet
//! PORTING.md §5.1 frames detection as "per-packet, not a persistent mode," describing `libmumble`'s
//! own low-level `Peer.cpp` heuristic (which has no access to a negotiated protocol version at all).
//! But the *real* upstream desktop client's actual current dispatcher
//! (`mumble/src/MumbleProtocol.cpp::UDPDecoder<role>::decode`, read directly, not just PORTING.md's
//! summary) does the opposite: it picks a persistent per-connection mode from the negotiated peer
//! version against `PROTOBUF_INTRODUCTION_VERSION` (`1.5.0`), and only falls back to per-packet
//! sniffing for one specific carve-out (a protobuf-tagged `Ping` can arrive even before the version is
//! settled). This matters because the two non-ping formats are **not** reliably distinguishable from
//! framing alone: a legacy `VoiceCELTAlpha`-tagged packet with `target_or_context` 0 or 1 produces the
//! exact same header byte (0 or 1) as the modern format's `Audio`/`Ping` type tag. This port has full
//! version-negotiation information available (`handshake::HandshakeOutcome::server_version`, added
//! alongside this module since it was previously silently discarded), so it follows the real client's
//! better-founded persistent-mode design rather than content-sniffing an inherently ambiguous byte.
//!
//! ## §6.1 point 4's three `CryptSetup` shapes, resolved
//! Carried forward as an open question since STEP_3 → STEP_5 → STEP_6 → STEP_8: `SecretCryptSetup::classify`
//! resolves it, confirmed against **both** sides' real upstream handlers (not just the client's), since
//! understanding what the server does with the shapes a client itself sends was necessary to get this
//! right: `mumble/src/mumble/Messages.cpp:1075-1099` (`MainWindow::msgCryptSetup`, client-received) and
//! `mumble/src/murmur/Messages.cpp:2116-2133` (`Server::msgCryptSetup`, server-received — read to
//! understand the symmetric request/reply shapes a client itself must be able to *send*).

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use mumble_crypto::{KEY_SIZE, NONCE_SIZE};
use tokio::time::Instant;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::codec::{self, Bitrate, Channels, Decoder, Encoder, InbandFec, OpusError, PhaseInversion, Preset};
use crate::handshake;
pub use crate::message::SecretCryptSetup;
use crate::udp;
use crate::voice_crypto::{DecryptError, EncryptError, VoiceCryptState};

/// Opus's maximum frame duration (120ms) at Mumble's fixed 48kHz mono sample rate — sized generously
/// so decode buffers never truncate a legitimately large frame, not a tuned/typical value (Mumble
/// itself typically uses 10-60ms frames).
const MAX_OPUS_FRAME_SAMPLES: usize = (codec::SAMPLE_RATE as usize / 1000) * 120;
/// The largest voice packet a Murmur server accepts (`MumbleProtocol.h:68`). It bounds the bytes as
/// they travel: a `UDPTunnel` payload (type byte plus protobuf, unencrypted), or a UDP datagram
/// *after* encryption, which is the plaintext plus the
/// [`WIRE_HEADER_LEN`](crate::voice_crypto::WIRE_HEADER_LEN)-byte OCB2 header. The server reads a
/// datagram into a buffer of this size before decrypting it. A larger packet is dropped without any
/// reply.
pub const MAX_UDP_PACKET_SIZE: usize = 1024;

/// The largest Opus payload of one frame, as the official client's encode buffer
/// (`AudioInput.h:197`). Both encoders of [`VoiceSession`] hand the Opus encoder this much space, so a
/// bitrate above `MAX_OPUS_PAYLOAD * 8 / frame duration` (384 kb/s at 20 ms) is silently limited by
/// libopus. With the other fields of an `Audio` message the packet stays below
/// [`MAX_UDP_PACKET_SIZE`] (at most 998 bytes of plaintext, 1002 once encrypted).
pub const MAX_OPUS_PAYLOAD: usize = 960;

/// §5.1's two UDP wire formats, resolved once per session (see module docs for why not per-packet).
///
/// Exhaustive on purpose: a new wire format needs the consumer to act, so the compiler shows every `match` that
/// needs a new arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireFormat {
    /// ≥ Mumble 1.5: `MumbleUDP.proto`'s `Audio`/`Ping`, §5.1's `udp::NetHeader`-tagged format.
    Protobuf,
    /// Pre-1.5: `PacketDataStream`-encoded legacy voice/ping (§5.2), gated on this crate's
    /// `legacy-udp` feature — a `VoiceSession` that negotiates this mode without that feature enabled
    /// simply can't decode anything and every `decode_packet` call returns
    /// `VoiceSessionError::UnrecognizedPacket`.
    Legacy,
}

/// Decides `WireFormat` from the server's negotiated version ([`handshake::negotiated_version`]: `version_v2`,
/// else the legacy `version_v1`) the same way upstream's real client does
/// (`MumbleProtocol.h`'s `PROTOBUF_INTRODUCTION_VERSION = Version::fromComponents(1, 5, 0)`) — a
/// missing `server_version` (the server never sent one — not expected in practice, §6.1 point 1
/// confirms it does unprompted right after the TLS handshake, but nothing stops a nonconformant
/// server from omitting it) defaults to `Protobuf`, this port's only actively-targeted format.
pub fn wire_format_for(server_version: Option<&mumble_proto::tcp::Version>) -> WireFormat {
    let threshold = handshake::pack_version_v2(
        handshake::PROTOCOL_VERSION.0,
        handshake::PROTOCOL_VERSION.1,
        handshake::PROTOCOL_VERSION.2,
    );
    match server_version.and_then(handshake::negotiated_version) {
        Some(v2) if v2 < threshold => WireFormat::Legacy,
        _ => WireFormat::Protobuf,
    }
}

// ---------------------------------------------------------------------------------------------
// §6.1 point 4: the three `CryptSetup` shapes
// ---------------------------------------------------------------------------------------------

/// What a decoded `CryptSetup` message means (§6.1 point 4) — see this module's doc comment for the
/// upstream references this was resolved against.
///
/// `Debug` prints the variant name only: the key and nonces are never formatted.
///
/// The key and nonces are wiped when a value is dropped ([`Zeroize`], [`ZeroizeOnDrop`]); a `clone` wipes
/// itself the same way. Moving the arrays out by value copies them, and a copy that was moved or `Copy`-ed
/// onto the stack is outside what a destructor can wipe: bind them by reference (`ref key`) where that is
/// possible. This type is the library's own copy; the `CryptSetup` message it was classified from, and its
/// frame in the transport buffers, are wiped as described at [`SecretCryptSetup`].
///
/// Exhaustive on purpose: the three shapes are those of upstream's handler; a new shape needs the consumer to
/// act, so the compiler shows every `match` that needs a new arm.
#[derive(Clone, PartialEq, Eq)]
pub enum CryptSetupUpdate {
    /// `key` + `client_nonce` + `server_nonce` all present: the *only* point the OCB2 key is ever set
    /// from the wire (§7). Expected exactly once, arriving from the server shortly after
    /// `Authenticate` — but not necessarily gated on it; see STEP_3.md's handshake notes.
    InitialKeyExchange { key: [u8; KEY_SIZE], client_nonce: [u8; NONCE_SIZE], server_nonce: [u8; NONCE_SIZE] },
    /// Only `server_nonce` present (`key` absent, regardless of `client_nonce`): the server is telling
    /// the client its decrypt nonce has drifted. Apply via
    /// `VoiceCryptState::apply_decrypt_iv_resync`.
    ServerInitiatedDecryptIvResync { server_nonce: [u8; NONCE_SIZE] },
    /// Neither shape above: not a shape a client should receive meaningfully in practice, but
    /// upstream's own handler still has a defined response to it — reply with `client_nonce` set to
    /// this side's own current encrypt IV (`build_decrypt_iv_reply`).
    UnexpectedShape,
}

impl Zeroize for CryptSetupUpdate {
    /// Overwrites the key and nonces of the current variant with zeros, in place.
    fn zeroize(&mut self) {
        match self {
            Self::InitialKeyExchange { key, client_nonce, server_nonce } => {
                key.zeroize();
                client_nonce.zeroize();
                server_nonce.zeroize();
            }
            Self::ServerInitiatedDecryptIvResync { server_nonce } => server_nonce.zeroize(),
            Self::UnexpectedShape => {}
        }
    }
}

impl Drop for CryptSetupUpdate {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CryptSetupUpdate {}

impl std::fmt::Debug for CryptSetupUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InitialKeyExchange { .. } => f.write_str("InitialKeyExchange { <redacted> }"),
            Self::ServerInitiatedDecryptIvResync { .. } => f.write_str("ServerInitiatedDecryptIvResync { <redacted> }"),
            Self::UnexpectedShape => f.write_str("UnexpectedShape"),
        }
    }
}

/// A `key`/`client_nonce`/`server_nonce` field was present on the wire but wasn't exactly
/// `mumble_crypto::{KEY_SIZE,NONCE_SIZE}` (both 16) bytes long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptSetupFieldLengthError {
    pub field: &'static str,
    pub expected: usize,
    pub actual: usize,
}

impl std::fmt::Display for CryptSetupFieldLengthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CryptSetup.{} is {} bytes, expected {}", self.field, self.actual, self.expected)
    }
}

impl std::error::Error for CryptSetupFieldLengthError {}

fn fixed_bytes<const N: usize>(field: &'static str, bytes: &[u8]) -> Result<[u8; N], CryptSetupFieldLengthError> {
    bytes.try_into().map_err(|_| CryptSetupFieldLengthError { field, expected: N, actual: bytes.len() })
}

impl SecretCryptSetup {
    /// Classifies the message into one of §6.1 point 4's three shapes. Mirrors upstream's exact
    /// `if (has_key && has_client_nonce && has_server_nonce) ... else if (has_server_nonce) ... else` structure
    /// (`Messages.cpp:1082-1098`) rather than pattern-matching on `(key, client_nonce, server_nonce)` tuples
    /// directly, since the real condition's second branch does *not* require `client_nonce` to be absent: only that
    /// the first branch didn't already match.
    pub fn classify(&self) -> Result<CryptSetupUpdate, CryptSetupFieldLengthError> {
        if let (Some(key), Some(client_nonce), Some(server_nonce)) =
            (self.key(), self.client_nonce(), self.server_nonce())
        {
            return Ok(CryptSetupUpdate::InitialKeyExchange {
                key: fixed_bytes("key", key)?,
                client_nonce: fixed_bytes("client_nonce", client_nonce)?,
                server_nonce: fixed_bytes("server_nonce", server_nonce)?,
            });
        }
        if let Some(server_nonce) = self.server_nonce() {
            return Ok(CryptSetupUpdate::ServerInitiatedDecryptIvResync {
                server_nonce: fixed_bytes("server_nonce", server_nonce)?,
            });
        }
        Ok(CryptSetupUpdate::UnexpectedShape)
    }
}

/// Builds the empty client-initiated resync-*request* shape (§6.1 point 4's third shape, in its
/// *sent* form): when UDP datagrams stop decrypting, a client asks the server to resend its key
/// material by sending a `CryptSetup` with nothing set at all
/// (`mumble/src/murmur/Messages.cpp:2122-2126` confirms the server's reply behavior when it receives
/// exactly this: `!msg.has_client_nonce()` → treat as a request, reply with `server_nonce`). **When**
/// to send it is upstream's rule in [`ResyncRule`]: at a datagram that does not decrypt, when none has
/// decrypted for more than 5 s and the last request is more than 5 s old.
pub fn build_resync_request() -> mumble_proto::tcp::CryptSetup {
    mumble_proto::tcp::CryptSetup::default()
}

/// Upstream's spacing of crypt-resync requests (`ServerHandler.cpp:276-277`): see [`ResyncRule`].
pub const RESYNC_AFTER: Duration = Duration::from_secs(5);

/// When a UDP datagram that does not decrypt asks the server to resynchronise, with
/// [`build_resync_request`] (upstream's `udpReady`, `ServerHandler.cpp:275-283`): no datagram decrypted for
/// more than [`RESYNC_AFTER`] **and** no request for more than [`RESYNC_AFTER`].
///
/// Both clocks start at [`ResyncRule::new`] (create it with the voice session), so nothing is requested in the
/// first 5 s. Feed it from the UDP decode result:
/// - `Err(VoiceSessionError::Decrypt(DecryptError::Rejected))` → [`ResyncRule::on_decrypt_failure`];
/// - `Err(VoiceSessionError::Decrypt(DecryptError::TooShort))` → nothing: upstream drops a datagram that short
///   before it decrypts, so it is neither a failure nor good;
/// - `Err(VoiceSessionError::Decrypt(DecryptError::TooLong))` → nothing, as `TooShort`: the datagram is dropped before
///   it is decrypted;
/// - `Ok(_)` or any other error (the datagram decrypted, then did not decode) → [`ResyncRule::on_decrypted`].
///
/// [`ResyncRule::observe_datagram`] does this classification. Tunnelled packets are never decrypted and never
/// count. The rule does not reset on a server-initiated resync (upstream does not either). A plain value without
/// I/O; every method takes the current instant.
#[derive(Debug, Clone)]
pub struct ResyncRule {
    last_good: Instant,
    last_request: Instant,
}

impl ResyncRule {
    /// A rule for a voice session that starts at `now`.
    pub fn new(now: Instant) -> Self {
        Self { last_good: now, last_request: now }
    }

    /// Applies the outcome of decoding one **UDP datagram** to the rule and returns whether to send
    /// [`build_resync_request`] now.
    ///
    /// `Ok(_)` and the errors after a successful authentication (`UnrecognizedPacket`, an Opus failure, and so on)
    /// count as decrypted; `Decrypt(Rejected)` is a failure; `Decrypt(TooShort | TooLong)` count as neither (the
    /// datagram was dropped before decryption, as the official client does). A tunnelled packet is not a datagram
    /// and is not passed here. Any other `Decrypt` error counts as neither.
    pub fn observe_datagram<T>(&mut self, result: &Result<T, VoiceSessionError>, now: Instant) -> bool {
        match result {
            Err(VoiceSessionError::Decrypt(DecryptError::Rejected)) => self.on_decrypt_failure(now),
            Err(VoiceSessionError::Decrypt(_)) => false,
            Ok(_) | Err(_) => {
                self.on_decrypted(now);
                false
            }
        }
    }

    /// A UDP datagram decrypted, whether or not it then decoded.
    pub fn on_decrypted(&mut self, now: Instant) {
        self.last_good = now;
    }

    /// A UDP datagram was rejected by the decryption. `true`: send [`build_resync_request`] now; the request
    /// counts as sent from `now`.
    pub fn on_decrypt_failure(&mut self, now: Instant) -> bool {
        let due = now.saturating_duration_since(self.last_good) > RESYNC_AFTER
            && now.saturating_duration_since(self.last_request) > RESYNC_AFTER;
        if due {
            self.last_request = now;
        }
        due
    }
}

/// Builds the reply a client sends upon receiving `CryptSetupUpdate::UnexpectedShape` from the server:
/// its own current encrypt IV, as `client_nonce` (`mumble/src/mumble/Messages.cpp:1096-1098`).
pub fn build_decrypt_iv_reply(crypt: &VoiceCryptState) -> mumble_proto::tcp::CryptSetup {
    mumble_proto::tcp::CryptSetup { client_nonce: Some(crypt.encrypt_iv().to_vec()), ..Default::default() }
}

// ---------------------------------------------------------------------------------------------
// VoiceSession
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
#[non_exhaustive]
pub enum VoiceSessionError {
    Decrypt(DecryptError),
    Encrypt(EncryptError),
    Opus(OpusError),
    CryptSetup(CryptSetupFieldLengthError),
    /// `VoiceSession::new` was given a `CryptSetup` that wasn't the initial-key-exchange shape (§6.1
    /// point 4) — only that shape carries enough material to construct a session.
    NotAnInitialKeyExchange,
    /// The decrypted plaintext didn't parse as any recognized shape for this session's negotiated
    /// `WireFormat` — a framing-level failure *after* successful OCB2 authentication (distinct from
    /// `Decrypt`, which covers authentication/reorder rejection itself).
    UnrecognizedPacket,
    /// `encode_audio_frame`/`encode_ping` were called on a session whose negotiated `WireFormat` is
    /// `Legacy` — this port only implements *encoding* the modern protobuf format (§9's Opus focus is
    /// itself the only actively-decoded voice codec; a from-scratch client has no real reason to speak
    /// the legacy format outbound to a server old enough to require it, unlike *decoding* it, which
    /// this module does support for received traffic).
    LegacySendingNotSupported,
}

impl std::fmt::Display for VoiceSessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VoiceSessionError::Decrypt(e) => write!(f, "{e}"),
            VoiceSessionError::Encrypt(e) => write!(f, "{e}"),
            VoiceSessionError::Opus(e) => write!(f, "{e}"),
            VoiceSessionError::CryptSetup(e) => write!(f, "{e}"),
            VoiceSessionError::NotAnInitialKeyExchange => {
                write!(f, "CryptSetup was not the initial key-exchange shape")
            }
            VoiceSessionError::UnrecognizedPacket => {
                write!(f, "packet did not match any known wire shape after decryption")
            }
            VoiceSessionError::LegacySendingNotSupported => {
                write!(f, "encoding legacy-format voice packets is not supported")
            }
        }
    }
}

impl std::error::Error for VoiceSessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            VoiceSessionError::Decrypt(e) => Some(e),
            VoiceSessionError::Encrypt(e) => Some(e),
            VoiceSessionError::Opus(e) => Some(e),
            VoiceSessionError::CryptSetup(e) => Some(e),
            VoiceSessionError::NotAnInitialKeyExchange
            | VoiceSessionError::UnrecognizedPacket
            | VoiceSessionError::LegacySendingNotSupported => None,
        }
    }
}

impl From<DecryptError> for VoiceSessionError {
    fn from(e: DecryptError) -> Self {
        VoiceSessionError::Decrypt(e)
    }
}
impl From<EncryptError> for VoiceSessionError {
    fn from(e: EncryptError) -> Self {
        VoiceSessionError::Encrypt(e)
    }
}
impl From<OpusError> for VoiceSessionError {
    fn from(e: OpusError) -> Self {
        VoiceSessionError::Opus(e)
    }
}
impl From<CryptSetupFieldLengthError> for VoiceSessionError {
    fn from(e: CryptSetupFieldLengthError) -> Self {
        VoiceSessionError::CryptSetup(e)
    }
}

/// One received voice-channel event after OCB2 decryption and wire-format dispatch, **without** the Opus
/// decode: the payload of [`VoiceSession::decode_packet_raw`].
///
/// Exhaustive on purpose: a new kind of voice event needs the consumer to act, so the compiler shows every
/// `match` that needs a new arm.
#[derive(Debug, Clone, PartialEq)]
pub enum RawVoiceEvent {
    /// An audio frame with its still-encoded Opus payload.
    Audio {
        /// The speaker's session, filled in by the server when relaying.
        sender_session: u32,
        /// Sequence number of the frame.
        frame_number: u64,
        /// The context the audio was sent in: 0 normal speech, 1 shout, 2 whisper, 3 channel listener.
        context: u32,
        /// How loud the server asks to play it, a factor that is finite and above zero: 1.0 for unchanged. Other values
        /// come from the volume a user set for a channel they listen to. A server can ask for any factor, so whoever
        /// plays the audio sets the ceiling.
        volume_adjustment: f32,
        /// One Opus packet, exactly as received.
        opus_data: Vec<u8>,
        /// Where the speaker is in their game, in meters: x to the right, y up, z forward, with the left hand. The server
        /// passes it on only between users with the same `UserState.plugin_context`. `None` when the packet has no position
        /// that can be used (three finite numbers, not all 0), and always on a [`WireFormat::Legacy`] session.
        position: Option<[f32; 3]>,
        /// Whether this frame ends the transmission.
        is_terminator: bool,
    },
    /// A UDP-format ping.
    Ping {
        /// The timestamp the peer put in the ping.
        timestamp: u64,
    },
    /// A legacy voice packet tagged with a codec that is never decoded, see
    /// [`VoiceEvent::UnsupportedLegacyCodec`].
    #[cfg(feature = "legacy-udp")]
    UnsupportedLegacyCodec {
        /// The speaker's session.
        sender_session: u32,
        /// Sequence number of the frame.
        frame_number: u64,
        /// The codec the packet carries.
        codec: udp::legacy::LegacyVoiceCodec,
    },
}

/// One received voice-channel event, after OCB2 decryption and full wire-format dispatch.
///
/// Exhaustive on purpose: a new kind of voice event needs the consumer to act, so the compiler shows every
/// `match` that needs a new arm.
#[derive(Debug, Clone, PartialEq)]
pub enum VoiceEvent {
    Audio {
        /// Always present when receiving (the server fills it in when relaying); this port never
        /// needs to send it (proto3 default `0` is correct for outgoing frames — see
        /// `encode_audio_frame`).
        sender_session: u32,
        frame_number: u64,
        /// The context this audio was sent in — 0 normal speech, 1 shout, 2 whisper, 3 channel
        /// listener (§4.3's `Audio.Header::Context`).
        context: u32,
        /// How loud the server asks to play it, a factor that is finite and above zero: 1.0 for unchanged. Other values
        /// come from the volume a user set for a channel they listen to. A server can ask for any factor, so whoever
        /// plays the audio sets the ceiling.
        volume_adjustment: f32,
        /// Decoded PCM, `i16`, interleaved per [`VoiceSession::decode_channels`]: mono by default
        /// (so "interleaved" is vacuous), left/right pairs after
        /// [`VoiceSession::set_decode_channels`]`(`[`Channels::Stereo`]`)`.
        pcm: Vec<i16>,
        /// Where the speaker is in their game, in meters: x to the right, y up, z forward, with the left hand. The server
        /// passes it on only between users with the same `UserState.plugin_context`. `None` when the packet has no position
        /// that can be used (three finite numbers, not all 0), and always on a [`WireFormat::Legacy`] session.
        position: Option<[f32; 3]>,
        is_terminator: bool,
    },
    Ping {
        timestamp: u64,
    },
    /// A legacy voice packet (§5.2) tagged with a codec this port never decodes (CELT/Speex —
    /// confirmed dead codecs upstream never actually invokes a decoder for either, §5.2's own scope
    /// decision from STEP_5). The header still parses fully, so the sender is identifiable even
    /// though no PCM can be produced for it.
    #[cfg(feature = "legacy-udp")]
    UnsupportedLegacyCodec {
        sender_session: u32,
        frame_number: u64,
        codec: udp::legacy::LegacyVoiceCodec,
    },
}

/// The largest number of samples per channel one Opus packet decodes to (120 ms at 48 kHz). A PCM
/// buffer with room for this many samples times the channel count
/// ([`VoiceSession::decode_channels`]) never grows in [`VoiceSession::decode_packet_into`] and
/// [`VoiceSession::decode_tunnel_packet_into`].
pub const MAX_FRAME_SAMPLES_PER_CHANNEL: usize = MAX_OPUS_FRAME_SAMPLES;

/// One received voice-channel event whose PCM went into the caller's buffer: the result of
/// [`VoiceSession::decode_packet_into`] and [`VoiceSession::decode_tunnel_packet_into`], with the
/// same variants as [`VoiceEvent`].
///
/// Exhaustive on purpose: a new kind of decoded voice needs the consumer to act, so the compiler shows every
/// `match` that needs a new arm.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DecodedVoice {
    /// An audio frame; its PCM was appended to the caller's buffer.
    Audio {
        /// The speaker's session, filled in by the server when relaying.
        sender_session: u32,
        /// Sequence number of the frame.
        frame_number: u64,
        /// The context the audio was sent in: 0 normal speech, 1 shout, 2 whisper, 3 channel listener.
        context: u32,
        /// How loud the server asks to play it, a factor that is finite and above zero: 1.0 for unchanged. Other values
        /// come from the volume a user set for a channel they listen to. A server can ask for any factor, so whoever
        /// plays the audio sets the ceiling.
        volume_adjustment: f32,
        /// Number of `i16` values appended, interleaved per [`VoiceSession::decode_channels`]
        /// (divide by the channel count for samples per channel), without `concealed_len`.
        pcm_len: usize,
        /// Number of `i16` values appended **before** those of the packet, in the place of packets missing right before
        /// it: whole 10 ms frames, the last of which is `frame_number - 1`. Always 0 without
        /// [`VoiceSession::set_loss_concealment`].
        concealed_len: usize,
        /// Where the speaker is in their game, in meters: x to the right, y up, z forward, with the left hand. The server
        /// passes it on only between users with the same `UserState.plugin_context`. `None` when the packet has no position
        /// that can be used (three finite numbers, not all 0), and always on a [`WireFormat::Legacy`] session.
        position: Option<[f32; 3]>,
        /// Whether this frame ends the transmission.
        is_terminator: bool,
    },
    /// A UDP-format ping; nothing was appended.
    Ping {
        /// The timestamp the peer put in the ping.
        timestamp: u64,
    },
    /// A legacy voice packet with a codec that is never decoded, see
    /// [`VoiceEvent::UnsupportedLegacyCodec`]; nothing was appended.
    #[cfg(feature = "legacy-udp")]
    UnsupportedLegacyCodec {
        /// The speaker's session.
        sender_session: u32,
        /// Sequence number of the frame.
        frame_number: u64,
        /// The codec the packet carries.
        codec: udp::legacy::LegacyVoiceCodec,
    },
}

/// [`RawVoiceEvent`] with the Opus payload borrowed instead of owned: the result of
/// [`VoiceSession::decode_packet_raw_ref`] (borrowing the session's plaintext buffer) and
/// [`VoiceSession::decode_tunnel_packet_raw_ref`] (borrowing the caller's payload).
///
/// Exhaustive on purpose: a new kind of voice event needs the consumer to act, so the compiler shows every
/// `match` that needs a new arm.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RawVoiceEventRef<'a> {
    /// An audio frame with its still-encoded Opus payload.
    Audio {
        /// The speaker's session, filled in by the server when relaying.
        sender_session: u32,
        /// Sequence number of the frame.
        frame_number: u64,
        /// The context the audio was sent in: 0 normal speech, 1 shout, 2 whisper, 3 channel listener.
        context: u32,
        /// How loud the server asks to play it, a factor that is finite and above zero: 1.0 for unchanged. Other values
        /// come from the volume a user set for a channel they listen to. A server can ask for any factor, so whoever
        /// plays the audio sets the ceiling.
        volume_adjustment: f32,
        /// One Opus packet, exactly as received.
        opus_data: &'a [u8],
        /// Where the speaker is in their game, in meters: x to the right, y up, z forward, with the left hand. The server
        /// passes it on only between users with the same `UserState.plugin_context`. `None` when the packet has no position
        /// that can be used (three finite numbers, not all 0), and always on a [`WireFormat::Legacy`] session.
        position: Option<[f32; 3]>,
        /// Whether this frame ends the transmission.
        is_terminator: bool,
    },
    /// A UDP-format ping.
    Ping {
        /// The timestamp the peer put in the ping.
        timestamp: u64,
    },
    /// A legacy voice packet tagged with a codec that is never decoded, see
    /// [`VoiceEvent::UnsupportedLegacyCodec`].
    #[cfg(feature = "legacy-udp")]
    UnsupportedLegacyCodec {
        /// The speaker's session.
        sender_session: u32,
        /// Sequence number of the frame.
        frame_number: u64,
        /// The codec the packet carries.
        codec: udp::legacy::LegacyVoiceCodec,
    },
}

impl From<RawVoiceEventRef<'_>> for RawVoiceEvent {
    /// Copies the Opus payload into an owned `Vec` (one allocation for an audio event).
    fn from(event: RawVoiceEventRef<'_>) -> Self {
        match event {
            RawVoiceEventRef::Audio {
                sender_session,
                frame_number,
                context,
                volume_adjustment,
                opus_data,
                position,
                is_terminator,
            } => RawVoiceEvent::Audio {
                sender_session,
                frame_number,
                context,
                volume_adjustment,
                opus_data: opus_data.to_vec(),
                position,
                is_terminator,
            },
            RawVoiceEventRef::Ping { timestamp } => RawVoiceEvent::Ping { timestamp },
            #[cfg(feature = "legacy-udp")]
            RawVoiceEventRef::UnsupportedLegacyCodec { sender_session, frame_number, codec } => {
                RawVoiceEvent::UnsupportedLegacyCodec { sender_session, frame_number, codec }
            }
        }
    }
}

/// The default number of per-sender Opus decoders a [`VoiceSession`] keeps (ADR-0058 D-6).
///
/// At most about 5-7 MB per session against a server that invents senders: a libopus decoder state is
/// roughly 18 KB mono and 26 KB stereo. A consumer that knows the server's user limit
/// (`ServerConfig.max_users`) may set its own with [`VoiceSession::set_max_decoders`].
pub const DEFAULT_MAX_DECODERS: NonZeroUsize = match NonZeroUsize::new(256) {
    Some(max) => max,
    // 256 is not zero; the arm only keeps this constant free of `unwrap`.
    None => NonZeroUsize::MIN,
};

/// The most entries [`DecoderTable`] reserves room for, whatever the cap: a cap above it still bounds the
/// number of decoders but no longer promises that adding one allocates nothing.
const MAX_RESERVED_DECODERS: usize = 1 << 16;

/// The longest run of missing packets that a [`LossConcealment::On`] session fills, in frames of 10 ms: two packets of the
/// longest usual duration. A longer one is no loss but a pause, and what Opus makes up fades to silence by then anyway.
const MAX_CONCEALED_FRAMES: u64 = 12;

/// The samples per channel of one step of a frame number: 10 ms.
const SAMPLES_PER_FRAME: usize = codec::SAMPLE_RATE as usize / 100;

/// Whether a session fills in for lost packets when the next one of the same sender is decoded, see
/// [`VoiceSession::set_loss_concealment`].
///
/// Exhaustive on purpose: a switch has two positions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LossConcealment {
    /// Only what was received is decoded.
    #[default]
    Off,
    /// The packets missing before a received one are recovered or made up.
    On,
}

/// One sender's Opus decoder and when it was last heard.
struct SenderDecoder {
    decoder: Decoder,
    /// The frame number after the latest packet; `None` when nothing is expected: after the end of a transmission, or a
    /// packet that is not made of whole frames.
    next_frame: Option<u64>,
    /// Samples per channel already made up since the latest packet ([`VoiceSession::conceal_into`]).
    continued: usize,
    /// The value of [`DecoderTable::heard`] when this sender's last audio packet arrived.
    last_heard: u64,
}

impl SenderDecoder {
    /// How many frames to fill in between the latest packet and `frame_number`: the missing ones, less what was made up
    /// meanwhile. 0 if they cannot be a loss.
    fn missing_before(&self, frame_number: u64) -> usize {
        let missing = self.next_frame.and_then(|next| frame_number.checked_sub(next)).unwrap_or(0);
        if missing > MAX_CONCEALED_FRAMES {
            return 0;
        }
        (missing as usize).saturating_sub(self.continued / SAMPLES_PER_FRAME)
    }

    /// Notes a decoded packet of `samples` per channel.
    fn received(&mut self, frame_number: u64, samples: usize, is_terminator: bool) {
        let end = if is_terminator || samples % SAMPLES_PER_FRAME != 0 {
            None
        } else {
            frame_number.checked_add((samples / SAMPLES_PER_FRAME) as u64)
        };
        self.continued = 0;
        self.next_frame = match (self.next_frame, end) {
            // It was overtaken by a later one, unless the numbers have begun anew.
            (Some(next), Some(end)) if end < next && next - end <= MAX_CONCEALED_FRAMES => Some(next),
            _ => end,
        };
    }
}

/// The per-sender Opus decoders of a session, at most `max` of them: when a packet arrives from a new
/// sender and the table is full, the sender heard least recently loses its decoder.
struct DecoderTable {
    map: HashMap<u32, SenderDecoder>,
    max: NonZeroUsize,
    /// Counts the audio packets decoded; the stamp of `last_heard`. Wraps (after 2^64 packets).
    heard: u64,
}

impl DecoderTable {
    fn new() -> Self {
        let mut table = Self { map: HashMap::new(), max: DEFAULT_MAX_DECODERS, heard: 0 };
        table.reserve();
        table
    }

    /// Reserves room for twice the cap plus two entries. A `remove` followed by an `insert` at a fixed
    /// length can leave tombstones in the table (hashbrown), and the insert that finds none left rehashes:
    /// in place, which allocates nothing, only while the live entries fill at most half the table. With
    /// this room, `max + 1` entries always do.
    fn reserve(&mut self) {
        let wanted = self.max.get().saturating_mul(2).saturating_add(2).min(MAX_RESERVED_DECODERS);
        self.map.reserve(wanted.saturating_sub(self.map.len()));
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    #[cfg(test)]
    fn contains(&self, sender: u32) -> bool {
        self.map.contains_key(&sender)
    }

    #[cfg(test)]
    fn get(&self, sender: u32) -> Option<&Decoder> {
        self.map.get(&sender).map(|entry| &entry.decoder)
    }

    /// For the reference decoder of the tests, whose body stays as it was.
    #[cfg(test)]
    fn decoder_for(&mut self, sender: u32, channels: Channels) -> Result<&mut Decoder, OpusError> {
        Ok(&mut self.sender_for(sender, channels)?.decoder)
    }

    fn remove(&mut self, sender: u32) -> bool {
        self.map.remove(&sender).is_some()
    }

    fn clear(&mut self) {
        self.map.clear();
    }

    fn set_max(&mut self, max: NonZeroUsize) {
        self.max = max;
        while self.map.len() > max.get() && self.evict_least_recently_heard() {}
        self.reserve();
    }

    /// Drops the decoder of the sender heard least recently; `false` when there is none.
    fn evict_least_recently_heard(&mut self) -> bool {
        let oldest = self.map.iter().min_by_key(|(_, entry)| entry.last_heard).map(|(&sender, _)| sender);
        oldest.is_some_and(|sender| self.map.remove(&sender).is_some())
    }

    /// The decoder of `sender`, stamped as just heard. A sender without one gets a new decoder with
    /// `channels` channels, after the least recently heard sender is dropped if the table is full.
    ///
    /// The decoders do not invert phase, as in the official client (`AudioOutputSpeech.cpp`): the two channels can then be
    /// added up without losing the sounds that the encoder had inverted in one of them.
    fn sender_for(&mut self, sender: u32, channels: Channels) -> Result<&mut SenderDecoder, OpusError> {
        self.heard = self.heard.wrapping_add(1);
        let stamp = self.heard;
        // Eviction precedes the construction of the new decoder, which does not fail for its fixed arguments:
        // `Decoder::new` rejects an unsupported sample rate, which is a constant here. A failure would still only drop one sender's decoder. Building it first would need a second lookup on the hot path to re-borrow the entry.
        if !self.map.contains_key(&sender) && self.map.len() >= self.max.get() {
            self.evict_least_recently_heard();
        }
        let entry = match self.map.entry(sender) {
            Entry::Occupied(entry) => {
                let entry = entry.into_mut();
                entry.last_heard = stamp;
                entry
            }
            Entry::Vacant(entry) => {
                let mut decoder = Decoder::new(channels, codec::SAMPLE_RATE)?;
                decoder.set_phase_inversion(PhaseInversion::Disabled)?;
                entry.insert(SenderDecoder { decoder, next_frame: None, continued: 0, last_heard: stamp })
            }
        };
        Ok(entry)
    }
}

/// A client-side voice pipeline: one OCB2 crypto session (`voice_crypto::VoiceCryptState`), this
/// client's own Opus encoder, and one Opus decoder per remote sender (`sender_session`) — decoder
/// state (packet-loss-concealment continuity) must not be shared across independent senders' audio
/// streams, unlike the crypto session, which is single, shared with the server on both directions.
///
/// # Bounded memory
///
/// The session keeps at most [`Self::max_decoders`] sender decoders ([`DEFAULT_MAX_DECODERS`] unless
/// changed), whatever the server sends. A packet from a new sender, when the session holds that many,
/// drops the decoder of the sender heard least recently first; that sender's next packet starts a fresh
/// decoder, which loses only its packet-loss-concealment state. A server that changes the sender id on
/// every packet therefore costs CPU (one libopus state created per packet), not memory. The room for the
/// decoders is reserved when the cap is set, so a new sender at the cap allocates nothing in Rust.
pub struct VoiceSession {
    crypt: VoiceCryptState,
    encoder: Encoder,
    decoders: DecoderTable,
    decode_channels: Channels,
    loss_concealment: LossConcealment,
    format: WireFormat,
    /// Reused decode target for [`Self::decode_opus_payload`], sized once to
    /// [`MAX_OPUS_FRAME_SAMPLES`] per channel for two channels — avoids re-zeroing that (worst-case,
    /// rarely-hit) upper bound on every incoming voice packet (50-100/s per active speaker) just to
    /// decode a typically much shorter real frame into it.
    ///
    /// This and the three buffers below hold voice (the last decoded PCM, the last outgoing Opus
    /// payload, the last plaintext datagram), so they are `Zeroizing` (wiped when the session is
    /// dropped) and never grow in place: a buffer that is too small is replaced by a larger one and
    /// the old one is wiped as it drops ([`grow_by_replacement`]; ADR-0051 D-7).
    opus_decode_scratch: Zeroizing<Vec<i16>>,
    /// Same reasoning as `opus_decode_scratch`, for the Opus-encode target of both encoders
    /// ([`MAX_OPUS_PAYLOAD`] bytes, never resized).
    opus_encode_scratch: Zeroizing<Vec<u8>>,
    /// The `opus_data` buffer that both encoders move through their `Audio` message, so building
    /// the message allocates nothing.
    tunnel_payload: Zeroizing<Vec<u8>>,
    /// The position sent with each frame: empty, or three values. Moved through the `Audio` message like
    /// `tunnel_payload`, so it allocates only once.
    position: Vec<f32>,
    /// The plaintext of the UDP datagram being encrypted, or of the one just decrypted (which
    /// [`Self::decode_packet_raw_ref`] lends out). Starts at [`PLAIN_CAPACITY`].
    plain: Zeroizing<Vec<u8>>,
}

/// Prints the wire format, the channel layout, the sender count and cap, and the crypt state's counters;
/// never the key, the nonces, the replay history or any audio.
impl std::fmt::Debug for VoiceSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoiceSession")
            .field("format", &self.format)
            .field("decode_channels", &self.decode_channels)
            .field("senders", &self.decoder_count())
            .field("max_decoders", &self.max_decoders())
            .field("crypt", &self.crypt)
            .finish_non_exhaustive()
    }
}

/// The initial capacity of the session's plaintext buffer: twice [`MAX_UDP_PACKET_SIZE`], the size
/// both known consumers read datagrams into, so only a larger datagram makes it grow.
const PLAIN_CAPACITY: usize = 2 * MAX_UDP_PACKET_SIZE;

/// Makes sure `buf` can hold `n` elements without reallocating. A buffer that is too small is
/// replaced by an empty one of capacity `n`; the old one is wiped as it drops. Never grows a buffer
/// in place, which would leave an unwiped copy of its contents in freed memory.
fn grow_by_replacement<T: Zeroize>(buf: &mut Zeroizing<Vec<T>>, n: usize) {
    if buf.capacity() < n {
        *buf = Zeroizing::new(Vec::with_capacity(n));
    }
}

impl VoiceSession {
    /// Builds a new session from the handshake's initial `CryptSetup` (§6.1 point 4, shape 1) and the
    /// server's `Version` (`handshake::HandshakeOutcome::server_version`, used only to pick
    /// `WireFormat` — see the module docs). `encoder` is this client's own outgoing Opus encoder,
    /// already configured by the caller (channel count, preset, bitrate — `rumble`'s concern, not
    /// this library's).
    ///
    /// `crypt_setup` carries the voice key and wipes itself when it is dropped; the session keeps its own copy of
    /// the key schedule.
    pub fn new(
        crypt_setup: &SecretCryptSetup,
        server_version: Option<&mumble_proto::tcp::Version>,
        encoder: Encoder,
    ) -> Result<Self, VoiceSessionError> {
        match crypt_setup.classify()? {
            CryptSetupUpdate::InitialKeyExchange { ref key, ref client_nonce, ref server_nonce } => Ok(Self {
                crypt: VoiceCryptState::new(key, *client_nonce, *server_nonce),
                encoder,
                decoders: DecoderTable::new(),
                decode_channels: Channels::default(),
                loss_concealment: LossConcealment::default(),
                format: wire_format_for(server_version),
                opus_decode_scratch: Zeroizing::new(vec![0i16; MAX_OPUS_FRAME_SAMPLES * 2]),
                opus_encode_scratch: Zeroizing::new(vec![0u8; MAX_OPUS_PAYLOAD]),
                tunnel_payload: Zeroizing::new(Vec::with_capacity(MAX_OPUS_PAYLOAD)),
                position: Vec::with_capacity(3),
                plain: Zeroizing::new(Vec::with_capacity(PLAIN_CAPACITY)),
            }),
            CryptSetupUpdate::ServerInitiatedDecryptIvResync { .. } | CryptSetupUpdate::UnexpectedShape => {
                Err(VoiceSessionError::NotAnInitialKeyExchange)
            }
        }
    }

    pub fn format(&self) -> WireFormat {
        self.format
    }

    /// Read access to the crypto session's wire-visible counters (`good`/`late`/`lost`/`resync`) and
    /// current encrypt IV (needed for `build_decrypt_iv_reply`).
    pub fn crypt_state(&self) -> &VoiceCryptState {
        &self.crypt
    }

    /// Applies a `CryptSetup` arriving over the *ongoing* connection (§6.1 point 4, shapes 2/3) —
    /// route every `Message::CryptSetup` a `Connection::next_event` yields after the initial handshake
    /// here. Returns the classified shape so the caller can react to `UnexpectedShape` (e.g. by
    /// sending `build_decrypt_iv_reply` back).
    ///
    /// `msg` and the returned [`CryptSetupUpdate`] wipe themselves when dropped.
    pub fn apply_crypt_setup_update(&mut self, msg: &SecretCryptSetup) -> Result<CryptSetupUpdate, VoiceSessionError> {
        let update = msg.classify()?;
        match &update {
            CryptSetupUpdate::InitialKeyExchange { key, client_nonce, server_nonce } => {
                self.crypt = VoiceCryptState::new(key, *client_nonce, *server_nonce);
            }
            CryptSetupUpdate::ServerInitiatedDecryptIvResync { server_nonce } => {
                self.crypt.apply_decrypt_iv_resync(server_nonce);
            }
            CryptSetupUpdate::UnexpectedShape => {}
        }
        Ok(update)
    }

    /// Reconfigures this session's outgoing Opus encoder's bitrate without reconstructing the session.
    /// `encoder`/`crypt`/`decoders` are independent fields — this touches only `encoder`, never the
    /// OCB2 crypto state or the encrypt IV/nonce sequencing the server tracks, so it's safe to call at
    /// any point in an already-running session, not just at construction.
    ///
    /// **Does not cover a quality/latency preset's packet duration.** A caller (e.g. `rumble`) whose
    /// quality/latency presets pair a bitrate with an Opus frame duration (packet size) will find that
    /// half hot-appliable via this method, but the frame-duration half is not this library's concern to
    /// begin with: it drives how the caller batches PCM into `encode_audio_frame` calls and how it
    /// steps `Audio.frame_number`, both entirely caller-side bookkeeping this session has no field for.
    /// Changing that live is a caller-side change, not something an accessor here could provide.
    pub fn set_encoder_bitrate(&mut self, bitrate: Bitrate) -> Result<(), OpusError> {
        self.encoder.set_bitrate(bitrate)
    }

    /// Reconfigures this session's outgoing Opus encoder's application preset (`Voip`/`Audio`/
    /// `LowDelay`) without reconstructing the session. See [`Self::set_encoder_bitrate`]'s doc for why
    /// this is safe mid-session and what it doesn't cover.
    pub fn set_encoder_preset(&mut self, preset: Preset) -> Result<(), OpusError> {
        self.encoder.set_preset(preset)
    }

    /// Changes how the outgoing voice is protected against lost packets, see [`codec::InbandFec`] and
    /// [`Encoder::set_expected_packet_loss`]. As safe mid-session as [`Self::set_encoder_bitrate`].
    pub fn set_encoder_loss_protection(&mut self, fec: InbandFec, expected_loss_percent: u8) -> Result<(), OpusError> {
        self.encoder.set_expected_packet_loss(expected_loss_percent)?;
        self.encoder.set_inband_fec(fec)
    }

    /// Encodes `pcm` (`Encoder::channels()`-interleaved) as one outgoing Opus/`Audio` frame and
    /// OCB2-encrypts it, ready to send as a **UDP datagram**.
    ///
    /// The result is encrypted and therefore **not** a valid `UDPTunnel` payload: tunnel voice through
    /// TCP with [`Self::encode_tunnel_audio_frame_into`].
    ///
    /// The Opus payload is at most [`MAX_OPUS_PAYLOAD`] bytes, and the returned datagram at most
    /// [`MAX_UDP_PACKET_SIZE`] bytes.
    ///
    /// `target`: 0 = normal talking, `2^5 - 1` = server loopback, anything else a previously-registered
    /// `VoiceTarget` (§4.3). `sender_session` is deliberately not a parameter — proto3's default `0` is
    /// exactly right for outgoing frames (the server fills in the real value when relaying).
    pub fn encode_audio_frame(
        &mut self,
        pcm: &[i16],
        target: u32,
        frame_number: u64,
        is_terminator: bool,
    ) -> Result<Bytes, VoiceSessionError> {
        self.plain_audio_frame(pcm, target, frame_number, is_terminator)?;
        // `encrypt` returns a `Vec` of exactly the datagram's length, which `Bytes` takes over
        // without a copy: one allocation per packet.
        Ok(self.crypt.encrypt(&self.plain)?.into())
    }

    /// Encodes `pcm` as one outgoing Opus/`Audio` frame, OCB2-encrypts it and appends the **UDP
    /// datagram** to `out`: the bytes [`Self::encode_audio_frame`] returns, without allocating.
    ///
    /// One call appends exactly one datagram (at most [`MAX_UDP_PACKET_SIZE`] bytes); send the
    /// bytes appended by one call. The encode and encryption run in buffers owned by the session,
    /// so nothing is allocated once `out` has room for the datagram: a caller that `clear()`s one
    /// buffer after each send allocates only until it has grown once. A caller that splits each
    /// datagram off the buffer and still holds an earlier one pays a growth.
    ///
    /// Arguments as for [`Self::encode_audio_frame`].
    ///
    /// # Errors
    ///
    /// [`VoiceSessionError::LegacySendingNotSupported`] on a session negotiated as `Legacy`, and
    /// [`VoiceSessionError::Opus`] when the encoder rejects `pcm`. On error `out` is unchanged and
    /// the encrypt nonce has not moved (the Opus encoder's state has, once Opus succeeded, as in
    /// [`Self::encode_audio_frame`]).
    pub fn encode_audio_frame_into(
        &mut self,
        pcm: &[i16],
        target: u32,
        frame_number: u64,
        is_terminator: bool,
        out: &mut BytesMut,
    ) -> Result<(), VoiceSessionError> {
        self.plain_audio_frame(pcm, target, frame_number, is_terminator)?;
        Ok(self.crypt.encrypt_into(&self.plain, out)?)
    }

    /// Encodes the plaintext of one UDP audio datagram into `plain`. Every fallible step of the
    /// encoders runs here, before anything is written to the caller's buffer or the nonce moves.
    fn plain_audio_frame(
        &mut self,
        pcm: &[i16],
        target: u32,
        frame_number: u64,
        is_terminator: bool,
    ) -> Result<(), VoiceSessionError> {
        if self.format != WireFormat::Protobuf {
            return Err(VoiceSessionError::LegacySendingNotSupported);
        }

        let len = self.encode_opus(pcm)?;
        let message = self.audio_message(len, target, frame_number, is_terminator);
        let n = udp::encoded_len(&message);
        debug_assert!(n + crate::voice_crypto::WIRE_HEADER_LEN <= MAX_UDP_PACKET_SIZE);
        self.write_plain(&message, n);
        self.recycle_audio_message(message);
        Ok(())
    }

    /// Writes the `n`-byte payload of `message` into `plain`, without growing it in place.
    fn write_plain(&mut self, message: &udp::UdpMessage, n: usize) {
        grow_by_replacement(&mut self.plain, n);
        self.plain.clear();
        udp::write_into(message, &mut *self.plain);
    }

    /// Sets the position sent with each following frame, or none, in the units of [`VoiceEvent::Audio`]'s `position`. It
    /// stays until it is changed and makes a packet 14 bytes larger. One that is not finite or all 0 counts as none.
    ///
    /// The server gets it with every frame, and passes it on only to users whose `UserState.plugin_context` is the same as
    /// this client's. Two empty contexts are the same: send a context before a position.
    pub fn set_position(&mut self, position: Option<[f32; 3]>) {
        self.position.clear();
        if let Some(position) = position.and_then(usable_position) {
            self.position.extend_from_slice(&position);
        }
    }

    /// The outgoing `Audio` message of the frame in `opus_encode_scratch[..len]`, with the session's
    /// `tunnel_payload` as its `opus_data`; give it back with [`Self::recycle_audio_message`].
    fn audio_message(&mut self, len: usize, target: u32, frame_number: u64, is_terminator: bool) -> udp::UdpMessage {
        grow_by_replacement(&mut self.tunnel_payload, len);
        let mut opus_data = std::mem::take(&mut *self.tunnel_payload);
        opus_data.clear();
        opus_data.extend_from_slice(&self.opus_encode_scratch[..len]);
        udp::UdpMessage::Audio(mumble_proto::udp::Audio {
            header: Some(mumble_proto::udp::audio::Header::Target(target)),
            frame_number,
            opus_data,
            positional_data: std::mem::take(&mut self.position),
            is_terminator,
            ..Default::default()
        })
    }

    /// Moves the buffers of a message built by [`Self::audio_message`] back into the session.
    fn recycle_audio_message(&mut self, message: udp::UdpMessage) {
        if let udp::UdpMessage::Audio(audio) = message {
            *self.tunnel_payload = audio.opus_data;
            self.position = audio.positional_data;
        }
    }

    /// Encodes `pcm` as one Opus `Audio` frame **without encryption**, for a TCP `UDPTunnel` message, and
    /// appends it to `out`.
    ///
    /// One call produces one tunnel payload: the caller sends exactly the bytes appended by one call
    /// (two payloads in one buffer would be merged by protobuf, losing a frame), for example with
    /// `Connection::send_udp_tunnel`. On error `out` is left exactly as it was. The crypto state is not
    /// touched. The payload is at most [`MAX_UDP_PACKET_SIZE`] bytes, as the server drops larger ones.
    ///
    /// Arguments as for [`Self::encode_audio_frame`].
    ///
    /// # Errors
    ///
    /// [`VoiceSessionError::LegacySendingNotSupported`] on a session negotiated as `Legacy`, and
    /// [`VoiceSessionError::Opus`] when the encoder rejects `pcm` (for example a wrong frame size).
    pub fn encode_tunnel_audio_frame_into(
        &mut self,
        pcm: &[i16],
        target: u32,
        frame_number: u64,
        is_terminator: bool,
        out: &mut BytesMut,
    ) -> Result<(), VoiceSessionError> {
        if self.format != WireFormat::Protobuf {
            return Err(VoiceSessionError::LegacySendingNotSupported);
        }

        let len = self.encode_opus(pcm)?;
        // The payload buffer lives in the session and is moved through the message, so a steady stream of
        // frames allocates nothing once `out` has grown.
        let message = self.audio_message(len, target, frame_number, is_terminator);
        let start = out.len();
        udp::encode_into(&message, out);
        debug_assert!(out.len() - start <= MAX_UDP_PACKET_SIZE);
        self.recycle_audio_message(message);
        Ok(())
    }

    /// Encodes `pcm` with the session's encoder into the scratch buffer and returns the byte count.
    /// The encoder is given [`MAX_OPUS_PAYLOAD`] bytes, like the official client, and fits the frame into
    /// them.
    fn encode_opus(&mut self, pcm: &[i16]) -> Result<usize, VoiceSessionError> {
        // The scratch is created with exactly `MAX_OPUS_PAYLOAD` elements and never resized.
        Ok(self.encoder.encode_i16(pcm, &mut self.opus_encode_scratch[..MAX_OPUS_PAYLOAD])?)
    }

    /// Encodes+encrypts one outgoing UDP-protobuf `Ping` (§6.1 point 6 — sent alongside, not instead
    /// of, the TCP `Ping` `Connection::send_ping` already covers).
    pub fn encode_ping(&mut self, timestamp: u64) -> Result<Bytes, VoiceSessionError> {
        self.plain_ping(timestamp);
        Ok(self.crypt.encrypt(&self.plain)?.into())
    }

    /// Encodes and encrypts one UDP-protobuf `Ping` and appends the datagram to `out`: the bytes
    /// [`Self::encode_ping`] returns, without allocating once `out` has room (see
    /// [`Self::encode_audio_frame_into`] for the buffer reuse).
    ///
    /// # Errors
    ///
    /// None in practice (a ping is always a valid plaintext); the `Result` mirrors
    /// [`Self::encode_ping`]. On error `out` is unchanged.
    pub fn encode_ping_into(&mut self, timestamp: u64, out: &mut BytesMut) -> Result<(), VoiceSessionError> {
        self.plain_ping(timestamp);
        Ok(self.crypt.encrypt_into(&self.plain, out)?)
    }

    /// Appends one plaintext UDP-protobuf `Ping` in the session's wire format, for a TCP `UDPTunnel` message
    /// (`Connection::send_udp_tunnel`). The transport policy asks for one while voice goes through the tunnel
    /// ([`crate::transport::PingPlan::tunnel`]): Murmur decodes and drops it, but any tunnelled packet makes it
    /// send this client's voice over TCP as well.
    ///
    /// The bytes appended are those of `udp::encode(&UdpMessage::Ping(..))`; the crypto state is not touched,
    /// and nothing is allocated once `out` has room. A `timestamp` of 0 is sent as 1: a ping with timestamp 0
    /// encodes to a single byte, and Murmur drops tunnelled messages shorter than 2 bytes before they can move its
    /// voice to TCP (`Server.cpp:1788`). Optional for a client that does not play incoming voice
    /// ([`crate::transport::PingPlan::tunnel`]).
    ///
    /// # Errors
    ///
    /// [`VoiceSessionError::LegacySendingNotSupported`] on a session negotiated as `Legacy`; `out` is then
    /// unchanged.
    pub fn encode_tunnel_ping_into(&self, timestamp: u64, out: &mut BytesMut) -> Result<(), VoiceSessionError> {
        if self.format != WireFormat::Protobuf {
            return Err(VoiceSessionError::LegacySendingNotSupported);
        }
        let timestamp = timestamp.max(1);
        udp::encode_into(&udp::UdpMessage::Ping(mumble_proto::udp::Ping { timestamp, ..Default::default() }), out);
        Ok(())
    }

    /// Encodes the plaintext of one UDP ping datagram into `plain`.
    fn plain_ping(&mut self, timestamp: u64) {
        let message = udp::UdpMessage::Ping(mumble_proto::udp::Ping { timestamp, ..Default::default() });
        let n = udp::encoded_len(&message);
        self.write_plain(&message, n);
    }

    /// Decrypts one incoming UDP-format packet from a **real UDP socket** and dispatches it.
    ///
    /// A `Message::UdpTunnel` payload is plaintext and must go through [`Self::decode_tunnel_packet`]
    /// instead.
    ///
    /// Allocates the returned PCM `Vec` (one allocation per audio packet);
    /// [`Self::decode_packet_into`] appends to a reused buffer instead.
    pub fn decode_packet(&mut self, packet: &[u8]) -> Result<VoiceEvent, VoiceSessionError> {
        let mut pcm = Vec::new();
        let decoded = self.decode_packet_into(packet, &mut pcm)?;
        Ok(voice_event(decoded, pcm))
    }

    /// [`Self::decode_packet`] with the PCM appended to `pcm` instead of returned: decrypts, parses
    /// and decodes without allocating, once `pcm` has room for
    /// [`MAX_FRAME_SAMPLES_PER_CHANNEL`] × the channel count more samples (and after the first
    /// packet of each sender, which creates its Opus decoder).
    ///
    /// The metadata comes back as [`DecodedVoice`]; for an audio packet, `pcm_len` values were
    /// appended. A caller that `clear()`s one buffer per packet (or moves the PCM out and reuses
    /// pooled buffers of that capacity) allocates nothing in steady state. The appended samples are
    /// plain voice: the buffer is the caller's to clear.
    ///
    /// # Errors
    ///
    /// As [`Self::decode_packet`]. On error, and for a ping or an unsupported legacy codec, `pcm` is
    /// unchanged. The crypto counters move exactly as in [`Self::decode_packet`].
    pub fn decode_packet_into(&mut self, packet: &[u8], pcm: &mut Vec<i16>) -> Result<DecodedVoice, VoiceSessionError> {
        self.decrypt_to_plain(packet)?;
        let event = parse_plaintext_ref(self.format, &self.plain)?;
        decode_event(
            &mut self.decoders,
            self.decode_channels,
            self.loss_concealment,
            &mut self.opus_decode_scratch,
            event,
            pcm,
        )
    }

    /// Like [`Self::decode_packet`] but stops before the Opus decode: decrypts, dispatches on the wire
    /// format and hands back the still-encoded payload.
    ///
    /// For a caller that does not consume audio but still has to process UDP packets (pings, and the
    /// crypto counters feeding its `Ping` statistics) without paying an Opus decode per packet per
    /// speaker. No per-sender decoder is created. The crypto session is advanced exactly as
    /// [`Self::decode_packet`] does, so `good`/`late`/`lost` stay accurate.
    ///
    /// Allocates the returned Opus payload (one allocation per audio packet);
    /// [`Self::decode_packet_raw_ref`] borrows it instead.
    pub fn decode_packet_raw(&mut self, packet: &[u8]) -> Result<RawVoiceEvent, VoiceSessionError> {
        self.decode_packet_raw_ref(packet).map(RawVoiceEvent::from)
    }

    /// [`Self::decode_packet_raw`] without allocating: the Opus payload of the returned event
    /// borrows the session's plaintext buffer, so the event borrows the session until it is
    /// dropped. Copy what must outlive it (for example `Bytes::copy_from_slice(opus_data)` for the
    /// senders the caller wants) before the next call.
    ///
    /// # Errors
    ///
    /// As [`Self::decode_packet_raw`]; the crypto counters move exactly as there, including for an
    /// authenticated packet that does not parse.
    pub fn decode_packet_raw_ref(&mut self, packet: &[u8]) -> Result<RawVoiceEventRef<'_>, VoiceSessionError> {
        self.decrypt_to_plain(packet)?;
        parse_plaintext_ref(self.format, &self.plain)
    }

    /// Decrypts `packet` into the session's plaintext buffer, which grows only by replacement and
    /// is asked for only once the packet passed the nonce checks.
    fn decrypt_to_plain(&mut self, packet: &[u8]) -> Result<(), VoiceSessionError> {
        let plain = &mut self.plain;
        self.crypt.decrypt_with(packet, move |n| {
            grow_by_replacement(plain, n);
            plain.clear();
            plain.resize(n, 0); // within the capacity: no reallocation
            plain.as_mut_slice()
        })?;
        Ok(())
    }

    /// Parses a `Message::UdpTunnel` payload (plaintext) without decoding Opus; the tunnel counterpart of
    /// [`Self::decode_packet_raw`]. The crypto state is not touched.
    ///
    /// Stricter than the UDP decoders, as the official client and the server are: a payload of one byte
    /// or less, and a protobuf `Audio` without `opus_data`, are errors
    /// (`MumbleProtocol.cpp:608-611, 909-911`). So is a payload above [`MAX_UDP_PACKET_SIZE`] bytes: the
    /// server drops one as well (`Server.cpp:1786-1791`), and a server never sends one, because it builds
    /// the tunnelled plaintext with the encoder that refuses more than that (`MumbleProtocol.cpp:95-102`,
    /// `Server.cpp:1186-1190`; the 4 bytes that make a UDP datagram of up to 1028 bytes are the OCB2 header,
    /// which a tunnel does not carry). The size is checked before anything is parsed, so an oversize payload
    /// costs nothing and never touches the crypto state.
    ///
    /// A tunnelled `Ping` is returned as [`RawVoiceEvent::Ping`], although the official client ignores
    /// pings that arrive through the tunnel (`ServerHandler.cpp:680-683`); a consumer that wants to match
    /// it can drop them.
    ///
    /// Allocates the returned Opus payload; [`Self::decode_tunnel_packet_raw_ref`] borrows it instead.
    ///
    /// # Errors
    ///
    /// [`VoiceSessionError::UnrecognizedPacket`] for a payload that is too short, too long, does not parse,
    /// or is an `Audio` without Opus data.
    pub fn decode_tunnel_packet_raw(&self, payload: &[u8]) -> Result<RawVoiceEvent, VoiceSessionError> {
        self.decode_tunnel_packet_raw_ref(payload).map(RawVoiceEvent::from)
    }

    /// [`Self::decode_tunnel_packet_raw`] without allocating: the Opus payload of the returned event
    /// borrows `payload`. A payload above [`MAX_UDP_PACKET_SIZE`] bytes is refused, as there.
    ///
    /// # Errors
    ///
    /// As [`Self::decode_tunnel_packet_raw`].
    pub fn decode_tunnel_packet_raw_ref<'a>(
        &self,
        payload: &'a [u8],
    ) -> Result<RawVoiceEventRef<'a>, VoiceSessionError> {
        tunnel_event(self.format, payload)
    }

    /// Like [`Self::decode_tunnel_packet_raw`] with the per-sender Opus decode of
    /// [`Self::decode_packet`], for a client that plays the audio. A tunnelled ping is reported as
    /// [`VoiceEvent::Ping`], as the raw variant does.
    ///
    /// Allocates the returned PCM; [`Self::decode_tunnel_packet_into`] appends to a reused buffer. A payload
    /// above [`MAX_UDP_PACKET_SIZE`] bytes is refused with [`VoiceSessionError::UnrecognizedPacket`], as by
    /// [`Self::decode_tunnel_packet_raw`].
    pub fn decode_tunnel_packet(&mut self, payload: &[u8]) -> Result<VoiceEvent, VoiceSessionError> {
        let mut pcm = Vec::new();
        let decoded = self.decode_tunnel_packet_into(payload, &mut pcm)?;
        Ok(voice_event(decoded, pcm))
    }

    /// [`Self::decode_tunnel_packet`] with the PCM appended to `pcm`, without allocating (see
    /// [`Self::decode_packet_into`] for the buffer sizing and reuse).
    ///
    /// # Errors
    ///
    /// As [`Self::decode_tunnel_packet`] (a payload above [`MAX_UDP_PACKET_SIZE`] bytes included). On error,
    /// and for a ping or an unsupported legacy codec, `pcm` is unchanged.
    pub fn decode_tunnel_packet_into(
        &mut self,
        payload: &[u8],
        pcm: &mut Vec<i16>,
    ) -> Result<DecodedVoice, VoiceSessionError> {
        let event = tunnel_event(self.format, payload)?;
        decode_event(
            &mut self.decoders,
            self.decode_channels,
            self.loss_concealment,
            &mut self.opus_decode_scratch,
            event,
            pcm,
        )
    }

    /// Drops the Opus decoder of `sender_session`, so the next packet from that session starts from a
    /// fresh decoder state. Returns whether a decoder existed.
    ///
    /// Session ids are reused by the server: call this when a user leaves, or the next user to get that
    /// id would be decoded with the previous speaker's decoder state.
    pub fn forget_sender(&mut self, sender_session: u32) -> bool {
        self.decoders.remove(sender_session)
    }

    /// The most per-sender Opus decoders the session keeps; [`DEFAULT_MAX_DECODERS`] unless changed.
    pub fn max_decoders(&self) -> NonZeroUsize {
        self.decoders.max
    }

    /// Changes the cap on the per-sender decoders (see [`VoiceSession`], "Bounded memory"). When the new cap
    /// is lower than [`Self::decoder_count`], the least recently heard senders are dropped at once, as by
    /// [`Self::forget_sender`]. Reserves the room for the new cap, so it may allocate: call it when the
    /// session is set up, not per packet.
    pub fn set_max_decoders(&mut self, max: NonZeroUsize) {
        self.decoders.set_max(max);
    }

    /// The number of senders that have a decoder.
    pub fn decoder_count(&self) -> usize {
        self.decoders.len()
    }

    /// Drops the Opus decoders of every sender, for example after a reconnect.
    pub fn forget_all_senders(&mut self) {
        self.decoders.clear();
    }

    /// The channel layout of the decoded PCM, [`Channels::Mono`] unless changed.
    pub fn decode_channels(&self) -> Channels {
        self.decode_channels
    }

    /// Chooses the channel layout of the decoded PCM. When the layout changes, every existing decoder is
    /// dropped (a decoder cannot change its channel count); setting the current layout again is a no-op.
    pub fn set_decode_channels(&mut self, channels: Channels) {
        if channels != self.decode_channels {
            self.decode_channels = channels;
            self.decoders.clear();
        }
    }

    /// Whether lost packets are filled in, [`LossConcealment::Off`] unless changed.
    pub fn loss_concealment(&self) -> LossConcealment {
        self.loss_concealment
    }

    /// With [`LossConcealment::On`], a packet decoded with [`Self::decode_packet_into`] or
    /// [`Self::decode_tunnel_packet_into`] is preceded by the sound of the packets missing right before it, up to 120 ms
    /// ([`DecodedVoice::Audio::concealed_len`]). Opus recovers the last one if the sender protects its packets
    /// ([`codec::InbandFec`]) and makes up the others from what it decoded before. Nothing waits for this.
    ///
    /// A packet that was not lost but overtaken still gets decoded when it arrives: the caller, who has its place filled by
    /// then, uses whichever it likes.
    pub fn set_loss_concealment(&mut self, value: LossConcealment) {
        self.loss_concealment = value;
    }

    /// Appends `samples` per channel that continue what `sender_session` said, for a caller that has to play something and
    /// has nothing: the next packet is late or lost. Opus fades it out if it goes on. Returns the number of `i16` values
    /// appended, 0 for a sender without a decoder, and at most those of [`MAX_FRAME_SAMPLES_PER_CHANNEL`]. The sender's next packet joins on to it,
    /// and if others were lost before that one, only what this does not cover is filled in.
    ///
    /// # Errors
    ///
    /// Opus refuses a number of samples that is not a multiple of 2.5 ms.
    pub fn conceal_into(
        &mut self,
        sender_session: u32,
        samples: usize,
        pcm: &mut Vec<i16>,
    ) -> Result<usize, OpusError> {
        let Some(sender) = self.decoders.map.get_mut(&sender_session) else { return Ok(0) };
        let channels = self.decode_channels.count();
        let room = samples.min(MAX_FRAME_SAMPLES_PER_CHANNEL) * channels;
        let samples = sender.decoder.decode_i16(&[], &mut self.opus_decode_scratch[..room], false)?;
        sender.continued = sender.continued.saturating_add(samples);
        pcm.extend_from_slice(&self.opus_decode_scratch[..samples * channels]);
        Ok(samples * channels)
    }

    /// The UDP dispatch with an owned result, kept for the existing tests that call it.
    #[cfg(test)]
    fn parse_plaintext(&self, plaintext: &[u8]) -> Result<RawVoiceEvent, VoiceSessionError> {
        parse_plaintext_ref(self.format, plaintext).map(RawVoiceEvent::from)
    }
}

/// The owned event of a [`DecodedVoice`] whose PCM is `pcm`, without what was filled in before it.
fn voice_event(decoded: DecodedVoice, mut pcm: Vec<i16>) -> VoiceEvent {
    match decoded {
        DecodedVoice::Audio {
            sender_session,
            frame_number,
            context,
            volume_adjustment,
            concealed_len,
            position,
            is_terminator,
            ..
        } => {
            pcm.drain(..concealed_len);
            VoiceEvent::Audio { sender_session, frame_number, context, volume_adjustment, pcm, position, is_terminator }
        }
        DecodedVoice::Ping { timestamp } => VoiceEvent::Ping { timestamp },
        #[cfg(feature = "legacy-udp")]
        DecodedVoice::UnsupportedLegacyCodec { sender_session, frame_number, codec } => {
            VoiceEvent::UnsupportedLegacyCodec { sender_session, frame_number, codec }
        }
    }
}

/// The tunnel's parse: the UDP dispatch plus the stricter checks of
/// [`VoiceSession::decode_tunnel_packet_raw`].
fn tunnel_event(format: WireFormat, payload: &[u8]) -> Result<RawVoiceEventRef<'_>, VoiceSessionError> {
    if payload.len() <= 1 || payload.len() > MAX_UDP_PACKET_SIZE {
        return Err(VoiceSessionError::UnrecognizedPacket);
    }
    let event = parse_plaintext_ref(format, payload)?;
    if format == WireFormat::Protobuf {
        if let RawVoiceEventRef::Audio { opus_data: [], .. } = event {
            return Err(VoiceSessionError::UnrecognizedPacket);
        }
    }
    Ok(event)
}

/// Dispatches a decrypted (or tunnelled) plaintext on the session's wire format, borrowing the Opus
/// payload. Allocates nothing, on success or on error.
fn parse_plaintext_ref(format: WireFormat, plaintext: &[u8]) -> Result<RawVoiceEventRef<'_>, VoiceSessionError> {
    // Upstream's own carve-out (`MumbleProtocol.cpp:614-624`): a protobuf-tagged Ping is
    // recognized regardless of the negotiated mode, since ping probing can arrive in the new
    // format even before/around version negotiation settling.
    if let Some((&type_byte, rest)) = plaintext.split_first() {
        if type_byte == udp::UdpMessageType::Ping as u8 {
            if let Ok(ping) = udp::borrowed::decode_ping(rest) {
                return Ok(RawVoiceEventRef::Ping { timestamp: ping.timestamp });
            }
        }
    }

    match format {
        WireFormat::Protobuf => {
            match plaintext.split_first().map(|(&t, rest)| (udp::UdpMessageType::try_from(t), rest)) {
                Some((Ok(udp::UdpMessageType::Ping), rest)) => udp::borrowed::decode_ping(rest)
                    .map(|ping| RawVoiceEventRef::Ping { timestamp: ping.timestamp })
                    .map_err(|_| VoiceSessionError::UnrecognizedPacket),
                Some((Ok(udp::UdpMessageType::Audio), rest)) => udp::borrowed::decode_audio_ref(rest)
                    .map(raw_protobuf_audio)
                    .map_err(|_| VoiceSessionError::UnrecognizedPacket),
                Some((Err(_), _)) | None => Err(VoiceSessionError::UnrecognizedPacket),
            }
        }
        WireFormat::Legacy => parse_legacy_format(plaintext),
    }
}

/// Decodes the Opus payload of an audio event through its sender's decoder (created on first use,
/// with `channels` channels, independent of the channel count of the session's own encoder) into
/// `scratch`, then appends the PCM to `pcm` with one `extend_from_slice`. Free over the session's
/// fields so that the event may borrow the session's plaintext buffer meanwhile.
fn decode_event(
    decoders: &mut DecoderTable,
    channels: Channels,
    concealment: LossConcealment,
    scratch: &mut Zeroizing<Vec<i16>>,
    event: RawVoiceEventRef<'_>,
    pcm: &mut Vec<i16>,
) -> Result<DecodedVoice, VoiceSessionError> {
    match event {
        RawVoiceEventRef::Audio {
            sender_session,
            frame_number,
            context,
            volume_adjustment,
            opus_data,
            position,
            is_terminator,
        } => {
            let sender = decoders.sender_for(sender_session, channels)?;
            let channels = channels.count();
            // The scratch is created for two channels, so this replacement never happens in practice;
            // `decode_i16` is given the room of the session's channel count.
            let room = MAX_OPUS_FRAME_SAMPLES * channels;
            if scratch.len() < room {
                *scratch = Zeroizing::new(vec![0; room]);
            }
            let before = pcm.len();
            let missing = match concealment {
                LossConcealment::Off => 0,
                LossConcealment::On => sender.missing_before(frame_number),
            };
            // At most `MAX_CONCEALED_FRAMES`, which is as long as the longest packet.
            let concealed_len = missing * SAMPLES_PER_FRAME * channels;
            if concealed_len > 0 {
                // libopus takes the last part from the copy in this packet, if there is one, and makes up the rest.
                sender.decoder.decode_i16(opus_data, &mut scratch[..concealed_len], true)?;
                pcm.extend_from_slice(&scratch[..concealed_len]);
            }
            // `decode_i16` returns samples *per channel*; the interleaved PCM holds `channels` times that.
            let samples = match sender.decoder.decode_i16(opus_data, &mut scratch[..room], false) {
                Ok(samples) => samples,
                Err(error) => {
                    pcm.truncate(before);
                    return Err(error.into());
                }
            };
            sender.received(frame_number, samples, is_terminator);
            let pcm_len = samples * channels;
            pcm.extend_from_slice(&scratch[..pcm_len]);
            Ok(DecodedVoice::Audio {
                sender_session,
                frame_number,
                context,
                volume_adjustment,
                pcm_len,
                concealed_len,
                position,
                is_terminator,
            })
        }
        RawVoiceEventRef::Ping { timestamp } => Ok(DecodedVoice::Ping { timestamp }),
        #[cfg(feature = "legacy-udp")]
        RawVoiceEventRef::UnsupportedLegacyCodec { sender_session, frame_number, codec } => {
            Ok(DecodedVoice::UnsupportedLegacyCodec { sender_session, frame_number, codec })
        }
    }
}

/// The volume adjustment of audio that carries none.
const UNCHANGED_VOLUME: f32 = 1.0;

/// The factor to play audio with, from the packet's field. As upstream, 0 is a field that is not there; a negative or
/// not finite factor means nothing and changes nothing either.
fn volume_factor(field: f32) -> f32 {
    if field.is_finite() && field > 0.0 {
        field
    } else {
        UNCHANGED_VOLUME
    }
}

/// `position` if it is one: every value finite, and not all of them 0, which in Mumble Link stands for "no position".
fn usable_position(position: [f32; 3]) -> Option<[f32; 3]> {
    (position.iter().all(|value| value.is_finite()) && position != [0.0; 3]).then_some(position)
}

fn raw_protobuf_audio(audio: udp::borrowed::AudioRef<'_>) -> RawVoiceEventRef<'_> {
    let context = match audio.header {
        Some(mumble_proto::udp::audio::Header::Context(c)) => c,
        // A server shouldn't send `Target` (that's the client->server direction's field), but
        // degrade gracefully rather than discarding an otherwise-decodable frame over it.
        Some(mumble_proto::udp::audio::Header::Target(t)) => t,
        None => 0,
    };
    RawVoiceEventRef::Audio {
        sender_session: audio.sender_session,
        frame_number: audio.frame_number,
        context,
        volume_adjustment: volume_factor(audio.volume_adjustment),
        opus_data: audio.opus_data,
        position: audio.position().and_then(usable_position),
        is_terminator: audio.is_terminator,
    }
}

#[cfg(feature = "legacy-udp")]
fn parse_legacy_format(plaintext: &[u8]) -> Result<RawVoiceEventRef<'_>, VoiceSessionError> {
    if let Some(legacy_ping) = udp::legacy::parse_legacy_ping(plaintext) {
        let timestamp = match legacy_ping {
            udp::legacy::LegacyPing::Short { timestamp, .. } | udp::legacy::LegacyPing::Full { timestamp, .. } => {
                timestamp
            }
        };
        return Ok(RawVoiceEventRef::Ping { timestamp });
    }

    let (header, mut reader) =
        udp::legacy::parse_legacy_voice_header(plaintext).map_err(|_| VoiceSessionError::UnrecognizedPacket)?;
    let sender_session = header.sender_session as u32;

    match header.codec {
        udp::legacy::LegacyVoiceCodec::Opus => {
            let (payload, is_last_frame) =
                udp::legacy::parse_opus_frame_ref(&mut reader).map_err(|_| VoiceSessionError::UnrecognizedPacket)?;
            Ok(RawVoiceEventRef::Audio {
                sender_session,
                frame_number: header.frame_number,
                context: header.target_or_context as u32,
                volume_adjustment: UNCHANGED_VOLUME,
                opus_data: payload,
                position: None,
                is_terminator: is_last_frame,
            })
        }
        other => Ok(RawVoiceEventRef::UnsupportedLegacyCodec {
            sender_session,
            frame_number: header.frame_number,
            codec: other,
        }),
    }
}

#[cfg(not(feature = "legacy-udp"))]
fn parse_legacy_format(_plaintext: &[u8]) -> Result<RawVoiceEventRef<'_>, VoiceSessionError> {
    Err(VoiceSessionError::UnrecognizedPacket)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_and_nonces() -> ([u8; KEY_SIZE], [u8; NONCE_SIZE], [u8; NONCE_SIZE]) {
        let key = [0x42; KEY_SIZE];
        // Epoch byte (index 1) starts at 1, not 0 -- same reasoning as `voice_crypto::tests::pair`:
        // sidesteps a real, non-obvious zero-collision property of the underlying algorithm that
        // these tests aren't targeting.
        let mut client_nonce = [0u8; NONCE_SIZE];
        client_nonce[1] = 1;
        let mut server_nonce = [0u8; NONCE_SIZE];
        server_nonce[1] = 2;
        (key, client_nonce, server_nonce)
    }

    fn initial_key_exchange_message() -> SecretCryptSetup {
        let (key, client_nonce, server_nonce) = key_and_nonces();
        SecretCryptSetup::from(mumble_proto::tcp::CryptSetup {
            key: Some(key.to_vec()),
            client_nonce: Some(client_nonce.to_vec()),
            server_nonce: Some(server_nonce.to_vec()),
        })
    }

    /// The layout of `channels` interleaved channels (1 or 2).
    fn layout(channels: u8) -> Channels {
        if channels == 2 {
            Channels::Stereo
        } else {
            Channels::Mono
        }
    }

    fn mono_encoder() -> Encoder {
        Encoder::new(Channels::Mono, codec::SAMPLE_RATE, codec::Preset::Voip).unwrap()
    }

    /// A connected client+server pair of `VoiceSession`s sharing one `CryptSetup`'s key material, with
    /// encrypt/decrypt nonces cross-wired the same way `voice_crypto::tests::pair` does (client's
    /// encrypt nonce is the server's decrypt nonce, and vice versa).
    fn session_pair(server_version: Option<&mumble_proto::tcp::Version>) -> (VoiceSession, VoiceSession) {
        let (key, client_nonce, server_nonce) = key_and_nonces();
        let client_crypt_setup = SecretCryptSetup::from(mumble_proto::tcp::CryptSetup {
            key: Some(key.to_vec()),
            client_nonce: Some(client_nonce.to_vec()),
            server_nonce: Some(server_nonce.to_vec()),
        });
        let server_crypt_setup = SecretCryptSetup::from(mumble_proto::tcp::CryptSetup {
            key: Some(key.to_vec()),
            client_nonce: Some(server_nonce.to_vec()),
            server_nonce: Some(client_nonce.to_vec()),
        });

        let client = VoiceSession::new(&client_crypt_setup, server_version, mono_encoder()).unwrap();
        let server = VoiceSession::new(&server_crypt_setup, server_version, mono_encoder()).unwrap();
        (client, server)
    }

    fn sine_wave_i16(samples: usize) -> Vec<i16> {
        (0..samples).map(|i| ((i as f32 * 0.1).sin() * 8000.0) as i16).collect()
    }

    fn modern_server_version() -> mumble_proto::tcp::Version {
        mumble_proto::tcp::Version { version_v2: Some(handshake::pack_version_v2(1, 5, 735)), ..Default::default() }
    }

    fn ancient_server_version() -> mumble_proto::tcp::Version {
        mumble_proto::tcp::Version { version_v2: Some(handshake::pack_version_v2(1, 2, 3)), ..Default::default() }
    }

    // -----------------------------------------------------------------------------------------
    // Test oracle: the base implementation of the voice encoders and decoders (librumble
    // `7416705`), copied verbatim as free functions over the session, with `self` renamed to
    // `session` and `self.crypt.encrypt`/`decrypt` replaced by the crypto oracle. Never edit
    // these bodies: they are what the new code is proven equal to.
    // -----------------------------------------------------------------------------------------

    use crate::voice_crypto::tests::{reference_decrypt, reference_encrypt};

    fn reference_encode_audio_frame(
        session: &mut VoiceSession,
        pcm: &[i16],
        target: u32,
        frame_number: u64,
        is_terminator: bool,
    ) -> Result<Bytes, VoiceSessionError> {
        if session.format != WireFormat::Protobuf {
            return Err(VoiceSessionError::LegacySendingNotSupported);
        }

        let len = session.encode_opus(pcm)?;
        let audio = mumble_proto::udp::Audio {
            header: Some(mumble_proto::udp::audio::Header::Target(target)),
            frame_number,
            opus_data: session.opus_encode_scratch[..len].to_vec(),
            is_terminator,
            ..Default::default()
        };
        let plaintext = udp::encode(&udp::UdpMessage::Audio(audio));
        debug_assert!(plaintext.len() + crate::voice_crypto::WIRE_HEADER_LEN <= MAX_UDP_PACKET_SIZE);
        Ok(reference_encrypt(&mut session.crypt, &plaintext)?.into())
    }

    fn reference_encode_ping(session: &mut VoiceSession, timestamp: u64) -> Result<Bytes, VoiceSessionError> {
        let plaintext =
            udp::encode(&udp::UdpMessage::Ping(mumble_proto::udp::Ping { timestamp, ..Default::default() }));
        Ok(reference_encrypt(&mut session.crypt, &plaintext)?.into())
    }

    fn reference_decode_packet(session: &mut VoiceSession, packet: &[u8]) -> Result<VoiceEvent, VoiceSessionError> {
        let raw = reference_decode_packet_raw(session, packet)?;
        reference_decode_raw_event(session, raw)
    }

    fn reference_decode_raw_event(
        session: &mut VoiceSession,
        raw: RawVoiceEvent,
    ) -> Result<VoiceEvent, VoiceSessionError> {
        match raw {
            RawVoiceEvent::Audio {
                sender_session,
                frame_number,
                context,
                volume_adjustment,
                opus_data,
                position,
                is_terminator,
            } => {
                let pcm = reference_decode_opus_payload(session, sender_session, &opus_data)?;
                Ok(VoiceEvent::Audio {
                    sender_session,
                    frame_number,
                    context,
                    volume_adjustment,
                    pcm,
                    position,
                    is_terminator,
                })
            }
            RawVoiceEvent::Ping { timestamp } => Ok(VoiceEvent::Ping { timestamp }),
            #[cfg(feature = "legacy-udp")]
            RawVoiceEvent::UnsupportedLegacyCodec { sender_session, frame_number, codec } => {
                Ok(VoiceEvent::UnsupportedLegacyCodec { sender_session, frame_number, codec })
            }
        }
    }

    fn reference_decode_packet_raw(
        session: &mut VoiceSession,
        packet: &[u8],
    ) -> Result<RawVoiceEvent, VoiceSessionError> {
        let plaintext = reference_decrypt(&mut session.crypt, packet)?;
        reference_parse_plaintext(session, &plaintext)
    }

    fn reference_decode_tunnel_packet_raw(
        session: &VoiceSession,
        payload: &[u8],
    ) -> Result<RawVoiceEvent, VoiceSessionError> {
        if payload.len() <= 1 {
            return Err(VoiceSessionError::UnrecognizedPacket);
        }
        let event = reference_parse_plaintext(session, payload)?;
        if session.format == WireFormat::Protobuf {
            if let RawVoiceEvent::Audio { opus_data, .. } = &event {
                if opus_data.is_empty() {
                    return Err(VoiceSessionError::UnrecognizedPacket);
                }
            }
        }
        Ok(event)
    }

    fn reference_decode_tunnel_packet(
        session: &mut VoiceSession,
        payload: &[u8],
    ) -> Result<VoiceEvent, VoiceSessionError> {
        let raw = reference_decode_tunnel_packet_raw(session, payload)?;
        reference_decode_raw_event(session, raw)
    }

    fn reference_parse_plaintext(session: &VoiceSession, plaintext: &[u8]) -> Result<RawVoiceEvent, VoiceSessionError> {
        if plaintext.first() == Some(&(udp::UdpMessageType::Ping as u8)) {
            if let Ok(udp::UdpMessage::Ping(ping)) = udp::decode(plaintext) {
                return Ok(RawVoiceEvent::Ping { timestamp: ping.timestamp });
            }
        }

        match session.format {
            WireFormat::Protobuf => match udp::decode(plaintext) {
                Ok(udp::UdpMessage::Ping(ping)) => Ok(RawVoiceEvent::Ping { timestamp: ping.timestamp }),
                Ok(udp::UdpMessage::Audio(audio)) => Ok(reference_raw_protobuf_audio(audio)),
                Err(_) => Err(VoiceSessionError::UnrecognizedPacket),
            },
            WireFormat::Legacy => reference_parse_legacy_format(plaintext),
        }
    }

    /// The base body, with one change: the decode scratch is a local `Vec` rather than the session's
    /// (which the new code sizes differently), so the oracle shares no buffer with the code under test.
    fn reference_decode_opus_payload(
        session: &mut VoiceSession,
        sender_session: u32,
        opus_data: &[u8],
    ) -> Result<Vec<i16>, VoiceSessionError> {
        let layout = session.decode_channels;
        let channels = layout.count();
        // The one edit of the base body: the table of the session replaces the plain map (the cap is far
        // above the senders of these scenarios, so the decode is the same).
        let decoder = session.decoders.decoder_for(sender_session, layout)?;

        let mut opus_decode_scratch = vec![0i16; MAX_OPUS_FRAME_SAMPLES * channels];
        let samples = decoder.decode_i16(opus_data, &mut opus_decode_scratch, false)?;
        Ok(opus_decode_scratch[..samples * channels].to_vec())
    }

    fn reference_raw_protobuf_audio(audio: mumble_proto::udp::Audio) -> RawVoiceEvent {
        let context = match audio.header {
            Some(mumble_proto::udp::audio::Header::Context(c)) => c,
            Some(mumble_proto::udp::audio::Header::Target(t)) => t,
            None => 0,
        };
        RawVoiceEvent::Audio {
            sender_session: audio.sender_session,
            frame_number: audio.frame_number,
            context,
            volume_adjustment: volume_factor(audio.volume_adjustment),
            position: match audio.positional_data[..] {
                [x, y, z] if x.is_finite() && y.is_finite() && z.is_finite() && (x, y, z) != (0.0, 0.0, 0.0) => {
                    Some([x, y, z])
                }
                _ => None,
            },
            opus_data: audio.opus_data,
            is_terminator: audio.is_terminator,
        }
    }

    #[cfg(feature = "legacy-udp")]
    fn reference_parse_legacy_format(plaintext: &[u8]) -> Result<RawVoiceEvent, VoiceSessionError> {
        if let Some(legacy_ping) = udp::legacy::parse_legacy_ping(plaintext) {
            let timestamp = match legacy_ping {
                udp::legacy::LegacyPing::Short { timestamp, .. } | udp::legacy::LegacyPing::Full { timestamp, .. } => {
                    timestamp
                }
            };
            return Ok(RawVoiceEvent::Ping { timestamp });
        }

        let (header, mut reader) =
            udp::legacy::parse_legacy_voice_header(plaintext).map_err(|_| VoiceSessionError::UnrecognizedPacket)?;
        let sender_session = header.sender_session as u32;

        match header.codec {
            udp::legacy::LegacyVoiceCodec::Opus => {
                let (payload, is_last_frame) =
                    udp::legacy::parse_opus_frame(&mut reader).map_err(|_| VoiceSessionError::UnrecognizedPacket)?;
                Ok(RawVoiceEvent::Audio {
                    sender_session,
                    frame_number: header.frame_number,
                    context: header.target_or_context as u32,
                    volume_adjustment: UNCHANGED_VOLUME,
                    opus_data: payload.to_vec(),
                    position: None,
                    is_terminator: is_last_frame,
                })
            }
            other => Ok(RawVoiceEvent::UnsupportedLegacyCodec {
                sender_session,
                frame_number: header.frame_number,
                codec: other,
            }),
        }
    }

    #[cfg(not(feature = "legacy-udp"))]
    fn reference_parse_legacy_format(_plaintext: &[u8]) -> Result<RawVoiceEvent, VoiceSessionError> {
        Err(VoiceSessionError::UnrecognizedPacket)
    }

    /// `VoiceSessionError` has no `PartialEq` (it wraps `OpusError`); compare the `Debug` output.
    fn same_result<T: std::fmt::Debug>(a: &Result<T, VoiceSessionError>, b: &Result<T, VoiceSessionError>) -> bool {
        format!("{a:?}") == format!("{b:?}")
    }

    fn counters(session: &VoiceSession) -> [u32; 4] {
        let c = &session.crypt;
        [c.good(), c.late(), c.lost(), c.resync()]
    }

    /// The receive scenario of the decoder tests: plaintexts the server sends, as `(index into the
    /// plaintexts, deliver)`; most are audio from two senders, mono and stereo packets, with pings,
    /// positional audio, malformed packets, an empty `opus_data` and garbage Opus.
    fn receive_scenario() -> Vec<Vec<u8>> {
        let mono = opus_packet(1);
        let stereo = opus_packet(2);
        let audio = |sender: u32, frame: u64, opus: &[u8], positional: Vec<f32>| {
            udp::encode(&udp::UdpMessage::Audio(mumble_proto::udp::Audio {
                header: Some(mumble_proto::udp::audio::Header::Context(frame as u32 % 4)),
                sender_session: sender,
                frame_number: frame,
                opus_data: opus.to_vec(),
                positional_data: positional,
                is_terminator: frame % 9 == 8,
                ..Default::default()
            }))
            .to_vec()
        };
        let mut plaintexts = Vec::new();
        for frame in 0..40u64 {
            plaintexts.push(audio(5, frame, &mono, Vec::new()));
            plaintexts.push(audio(6, frame, &stereo, if frame % 5 == 0 { vec![1.0, 2.0, 3.0] } else { Vec::new() }));
            if frame % 7 == 0 {
                plaintexts.push(
                    udp::encode(&udp::UdpMessage::Ping(mumble_proto::udp::Ping {
                        timestamp: frame * 1000,
                        ..Default::default()
                    }))
                    .to_vec(),
                );
            }
        }
        plaintexts.push(audio(5, 99, &[], Vec::new())); // empty opus_data
        plaintexts.push(audio(5, 100, &[0xFF, 0xFF, 0xFF], Vec::new())); // garbage Opus
        plaintexts.push(vec![0, 0x07]); // malformed
        plaintexts.push(vec![1, 0x08, 0x80]); // malformed ping
        plaintexts.push(vec![9, 1, 2]); // unknown type
        plaintexts.push(audio(7, 1, &mono, Vec::new()));
        plaintexts
    }

    /// The delivery order of the encrypted scenario: in order, with late, lost and duplicate
    /// packets.
    fn delivery(len: usize) -> Vec<usize> {
        let mut order: Vec<usize> = (0..len).collect();
        order.swap(10, 12);
        order.remove(20); // lost
        order.insert(30, 29); // duplicate
        order.swap(40, 41);
        order
    }

    #[test]
    fn reference_decoders_equal_the_public_functions() {
        for stereo in [false, true] {
            let (mut server, mut a) = session_pair(Some(&modern_server_version()));
            let (_, mut b) = session_pair(Some(&modern_server_version()));
            if stereo {
                a.set_decode_channels(Channels::Stereo);
                b.set_decode_channels(Channels::Stereo);
            }
            let plaintexts = receive_scenario();
            let packets: Vec<Vec<u8>> = plaintexts.iter().map(|p| server.crypt.encrypt(p).unwrap()).collect();
            for &i in &delivery(packets.len()) {
                let ours = a.decode_packet(&packets[i]);
                let reference = reference_decode_packet(&mut b, &packets[i]);
                assert!(same_result(&ours, &reference), "packet {i}: {ours:?} vs {reference:?}");
                assert_eq!(counters(&a), counters(&b));
                let ours = a.decode_tunnel_packet(&plaintexts[i]);
                let reference = reference_decode_tunnel_packet(&mut b, &plaintexts[i]);
                assert!(same_result(&ours, &reference), "tunnel {i}: {ours:?} vs {reference:?}");
                let ours = a.decode_tunnel_packet_raw(&plaintexts[i]);
                let reference = reference_decode_tunnel_packet_raw(&b, &plaintexts[i]);
                assert!(same_result(&ours, &reference), "tunnel raw {i}");
            }
            // The raw UDP decoder on a fresh twin pair.
            let (mut server, mut a) = session_pair(Some(&modern_server_version()));
            let (_, mut b) = session_pair(Some(&modern_server_version()));
            let packets: Vec<Vec<u8>> = plaintexts.iter().map(|p| server.crypt.encrypt(p).unwrap()).collect();
            for &i in &delivery(packets.len()) {
                let ours = a.decode_packet_raw(&packets[i]);
                let reference = reference_decode_packet_raw(&mut b, &packets[i]);
                assert!(same_result(&ours, &reference), "raw {i}");
                assert_eq!(counters(&a), counters(&b));
            }
        }
    }

    /// Legacy plaintexts: Opus (with and without the end flag), CELT, a legacy ping, a protobuf ping
    /// (the carve-out), truncated and garbage packets.
    #[cfg(feature = "legacy-udp")]
    fn legacy_scenario() -> Vec<Vec<u8>> {
        let opus = opus_packet(1);
        let voice = |codec: udp::legacy::LegacyType, frame: u64, tail: &[u8]| {
            let mut payload = vec![(codec as u8) << 5 | 2];
            let mut writer = udp::legacy::VarintWriter::new();
            writer.write_u64(8);
            writer.write_u64(frame);
            payload.extend_from_slice(&writer.into_inner());
            payload.extend_from_slice(tail);
            payload
        };
        let opus_tail = |flag: u64| {
            let mut writer = udp::legacy::VarintWriter::new();
            writer.write_u64(opus.len() as u64 | flag);
            [writer.into_inner(), opus.clone()].concat()
        };
        let mut plaintexts = Vec::new();
        for frame in 0..10 {
            plaintexts.push(voice(
                udp::legacy::LegacyType::VoiceOpus,
                frame,
                &opus_tail(if frame == 9 { 0x2000 } else { 0 }),
            ));
        }
        plaintexts.push(voice(udp::legacy::LegacyType::VoiceCeltAlpha, 11, &[0x02, 1, 2]));
        plaintexts
            .push(udp::legacy::encode_legacy_ping(&udp::legacy::LegacyPing::Short { version_blob: 0, timestamp: 77 }));
        plaintexts.push(
            udp::encode(&udp::UdpMessage::Ping(mumble_proto::udp::Ping { timestamp: 5, ..Default::default() }))
                .to_vec(),
        );
        let truncated = voice(udp::legacy::LegacyType::VoiceOpus, 12, &opus_tail(0));
        plaintexts.push(truncated[..truncated.len() - 3].to_vec());
        plaintexts.push(vec![0xE0, 1]);
        plaintexts
    }

    #[cfg(feature = "legacy-udp")]
    #[test]
    fn reference_legacy_decoders_equal_the_public_functions() {
        let plaintexts = legacy_scenario();
        let (mut server, mut a) = session_pair(Some(&ancient_server_version()));
        let (_, mut b) = session_pair(Some(&ancient_server_version()));
        for p in &plaintexts {
            let packet = server.crypt.encrypt(p).unwrap();
            let raw = (a.decode_packet_raw(&packet), reference_decode_packet_raw(&mut b, &packet));
            assert!(same_result(&raw.0, &raw.1), "{p:02x?}");
            let tunnel = (a.decode_tunnel_packet(p), reference_decode_tunnel_packet(&mut b, p));
            assert!(same_result(&tunnel.0, &tunnel.1), "{p:02x?}");
        }
        let (mut server, mut a) = session_pair(Some(&ancient_server_version()));
        let (_, mut b) = session_pair(Some(&ancient_server_version()));
        for p in &plaintexts {
            let packet = server.crypt.encrypt(p).unwrap();
            let decoded = (a.decode_packet(&packet), reference_decode_packet(&mut b, &packet));
            assert!(same_result(&decoded.0, &decoded.1), "{p:02x?}");
        }
    }

    /// Two sessions in the same state: same key and nonces, encoders with the same settings.
    fn twin_senders(channels: u8, bitrate: i32) -> (VoiceSession, VoiceSession) {
        let make = || {
            let (mut client, _server) = session_pair(Some(&modern_server_version()));
            let preset = if channels == 2 { codec::Preset::Audio } else { codec::Preset::Voip };
            client.encoder = Encoder::new(layout(channels), codec::SAMPLE_RATE, preset).unwrap();
            client.set_encoder_bitrate(codec::Bitrate::Bits(bitrate)).unwrap();
            client
        };
        (make(), make())
    }

    #[test]
    fn reference_encoders_equal_the_public_functions() {
        let (mut a, mut b) = twin_senders(1, 40_000);
        let pcm = sine_wave_i16(FRAME_SAMPLES);
        for i in 0..20 {
            assert_eq!(a.encode_audio_frame(&pcm, 0, i, i == 19).unwrap(), {
                reference_encode_audio_frame(&mut b, &pcm, 0, i, i == 19).unwrap()
            });
            assert_eq!(a.encode_ping(i).unwrap(), reference_encode_ping(&mut b, i).unwrap());
        }
    }

    #[test]
    fn encode_audio_frame_into_matches_reference() {
        for (channels, bitrates) in [(1u8, [6_000, 40_000, 510_000]), (2, [6_000, 96_000, 510_000])] {
            for bitrate in bitrates {
                let (mut a, mut b) = twin_senders(channels, bitrate);
                let mono = loud_noise(FRAME_SAMPLES);
                let pcm: Vec<i16> = if channels == 1 { mono } else { mono.iter().flat_map(|&s| [s, s / 2]).collect() };
                let mut out = BytesMut::new();
                for i in 0..10 {
                    out.clear();
                    let terminator = i % 3 == 2;
                    a.encode_audio_frame_into(&pcm, 3, i, terminator, &mut out).unwrap();
                    let expected = reference_encode_audio_frame(&mut b, &pcm, 3, i, terminator).unwrap();
                    assert_eq!(out.as_ref(), expected.as_ref(), "{channels} ch, {bitrate} b/s, frame {i}");
                    assert_eq!(a.crypt.encrypt_iv(), b.crypt.encrypt_iv());
                }
            }
        }
    }

    #[test]
    fn encode_wrappers_match_into() {
        let (mut a, mut b) = twin_senders(1, 40_000);
        let pcm = sine_wave_i16(FRAME_SAMPLES);
        let mut out = BytesMut::new();
        for i in 0..10 {
            out.clear();
            b.encode_audio_frame_into(&pcm, 0, i, false, &mut out).unwrap();
            assert_eq!(a.encode_audio_frame(&pcm, 0, i, false).unwrap().as_ref(), out.as_ref());
            out.clear();
            b.encode_ping_into(i * 1000, &mut out).unwrap();
            assert_eq!(a.encode_ping(i * 1000).unwrap().as_ref(), out.as_ref());
            assert_eq!(a.encode_ping(i).unwrap(), reference_encode_ping(&mut b, i).unwrap());
        }
    }

    #[test]
    fn encode_into_appends_and_errors_leave_out_unchanged() {
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));
        let mut out = BytesMut::from(&b"prefix"[..]);
        let iv = client.crypt.encrypt_iv();
        assert!(matches!(
            client.encode_audio_frame_into(&[0i16; 7], 0, 1, false, &mut out),
            Err(VoiceSessionError::Opus(_))
        ));
        assert_eq!(out.as_ref(), b"prefix");
        assert_eq!(client.crypt.encrypt_iv(), iv);

        client.encode_audio_frame_into(&sine_wave_i16(FRAME_SAMPLES), 0, 9, true, &mut out).unwrap();
        assert_eq!(&out[..6], b"prefix");
        match server.decode_packet(&out[6..]).unwrap() {
            VoiceEvent::Audio { frame_number, is_terminator, pcm, .. } => {
                assert_eq!((frame_number, is_terminator, pcm.len()), (9, true, FRAME_SAMPLES));
            }
            other => panic!("expected audio, got {other:?}"),
        }

        let (mut legacy, _) = session_pair(Some(&ancient_server_version()));
        let mut out = BytesMut::from(&b"x"[..]);
        assert!(matches!(
            legacy.encode_audio_frame_into(&sine_wave_i16(FRAME_SAMPLES), 0, 1, false, &mut out),
            Err(VoiceSessionError::LegacySendingNotSupported)
        ));
        assert_eq!(out.as_ref(), b"x");
    }

    #[test]
    fn voice_session_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<VoiceSession>();
    }

    /// The `VoiceEvent` of a `DecodedVoice` plus the PCM it appended.
    fn as_event(
        decoded: Result<DecodedVoice, VoiceSessionError>,
        pcm: &[i16],
    ) -> Result<VoiceEvent, VoiceSessionError> {
        decoded.map(|d| {
            if let DecodedVoice::Audio { pcm_len, .. } = d {
                assert_eq!(pcm_len, pcm.len());
            } else {
                assert!(pcm.is_empty());
            }
            voice_event(d, pcm.to_vec())
        })
    }

    #[test]
    fn decode_packet_into_matches_decode_packet() {
        for stereo in [false, true] {
            let (mut server, mut a) = session_pair(Some(&modern_server_version()));
            let (_, mut b) = session_pair(Some(&modern_server_version()));
            if stereo {
                a.set_decode_channels(Channels::Stereo);
                b.set_decode_channels(Channels::Stereo);
            }
            let plaintexts = receive_scenario();
            let packets: Vec<Vec<u8>> = plaintexts.iter().map(|p| server.crypt.encrypt(p).unwrap()).collect();
            let mut pcm = Vec::with_capacity(MAX_FRAME_SAMPLES_PER_CHANNEL * 2);
            let mut audio = 0;
            for &i in &delivery(packets.len()) {
                pcm.clear();
                let ours = as_event(a.decode_packet_into(&packets[i], &mut pcm), &pcm);
                let reference = reference_decode_packet(&mut b, &packets[i]);
                assert!(same_result(&ours, &reference), "packet {i}: {ours:?} vs {reference:?}");
                assert_eq!(counters(&a), counters(&b));
                audio += usize::from(matches!(ours, Ok(VoiceEvent::Audio { .. })));
                pcm.clear();
                let ours = as_event(a.decode_tunnel_packet_into(&plaintexts[i], &mut pcm), &pcm);
                let reference = reference_decode_tunnel_packet(&mut b, &plaintexts[i]);
                assert!(same_result(&ours, &reference), "tunnel {i}: {ours:?} vs {reference:?}");
            }
            assert!(audio > 70, "the scenario decodes audio");
        }
    }

    #[test]
    fn decode_into_leaves_pcm_unchanged_on_error_and_for_pings() {
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));
        let mut pcm = vec![7i16; 5];
        let mut tampered = relayed_audio_packet(&mut client, 3, 1, &opus_packet(1));
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(server.decode_packet_into(&tampered, &mut pcm).is_err());
        let garbage = relayed_audio_packet(&mut client, 3, 2, &[0xFF, 0xFF, 0xFF]);
        assert!(matches!(server.decode_packet_into(&garbage, &mut pcm), Err(VoiceSessionError::Opus(_))));
        let ping = client.encode_ping(5).unwrap();
        assert_eq!(server.decode_packet_into(&ping, &mut pcm).unwrap(), DecodedVoice::Ping { timestamp: 5 });
        assert!(server.decode_tunnel_packet_into(&[0, 0x07], &mut pcm).is_err());
        assert_eq!(pcm, vec![7i16; 5]);

        // And a good packet appends after the existing content.
        let good = relayed_audio_packet(&mut client, 3, 3, &opus_packet(1));
        let decoded = server.decode_packet_into(&good, &mut pcm).unwrap();
        assert!(matches!(decoded, DecodedVoice::Audio { pcm_len: FRAME_SAMPLES, sender_session: 3, .. }));
        assert_eq!(&pcm[..5], &[7i16; 5]);
        assert_eq!(pcm.len(), 5 + FRAME_SAMPLES);
    }

    #[test]
    fn raw_ref_matches_raw() {
        let plaintexts = receive_scenario();
        let (mut server, mut a) = session_pair(Some(&modern_server_version()));
        let (_, mut b) = session_pair(Some(&modern_server_version()));
        let packets: Vec<Vec<u8>> = plaintexts.iter().map(|p| server.crypt.encrypt(p).unwrap()).collect();
        for &i in &delivery(packets.len()) {
            let ours = a.decode_packet_raw_ref(&packets[i]).map(RawVoiceEvent::from);
            let reference = reference_decode_packet_raw(&mut b, &packets[i]);
            assert!(same_result(&ours, &reference), "packet {i}");
            assert_eq!(counters(&a), counters(&b));
            let ours = a.decode_tunnel_packet_raw_ref(&plaintexts[i]).map(RawVoiceEvent::from);
            let reference = reference_decode_tunnel_packet_raw(&b, &plaintexts[i]);
            assert!(same_result(&ours, &reference), "tunnel {i}");
        }
        #[cfg(feature = "legacy-udp")]
        {
            let (mut server, mut a) = session_pair(Some(&ancient_server_version()));
            let (_, mut b) = session_pair(Some(&ancient_server_version()));
            for p in &legacy_scenario() {
                let packet = server.crypt.encrypt(p).unwrap();
                let ours = a.decode_packet_raw_ref(&packet).map(RawVoiceEvent::from);
                assert!(same_result(&ours, &reference_decode_packet_raw(&mut b, &packet)), "{p:02x?}");
                let ours = a.decode_tunnel_packet_raw_ref(p).map(RawVoiceEvent::from);
                assert!(same_result(&ours, &reference_decode_tunnel_packet_raw(&b, p)), "{p:02x?}");
            }
            let (mut server, mut a) = session_pair(Some(&ancient_server_version()));
            let (_, mut b) = session_pair(Some(&ancient_server_version()));
            let mut pcm = Vec::new();
            for p in &legacy_scenario() {
                let packet = server.crypt.encrypt(p).unwrap();
                pcm.clear();
                let ours = as_event(a.decode_packet_into(&packet, &mut pcm), &pcm);
                assert!(same_result(&ours, &reference_decode_packet(&mut b, &packet)), "{p:02x?}");
            }
        }
    }

    #[test]
    fn tunnel_ref_keeps_the_tunnel_strictness() {
        let (_client, server) = session_pair(Some(&modern_server_version()));
        let mut pcm = Vec::new();
        let (_c, mut decoding) = session_pair(Some(&modern_server_version()));
        for short in [&[][..], &[0][..], &[1][..]] {
            assert!(matches!(server.decode_tunnel_packet_raw_ref(short), Err(VoiceSessionError::UnrecognizedPacket)));
            assert!(matches!(
                decoding.decode_tunnel_packet_into(short, &mut pcm),
                Err(VoiceSessionError::UnrecognizedPacket)
            ));
        }
        let empty_audio =
            udp::encode(&udp::UdpMessage::Audio(mumble_proto::udp::Audio { frame_number: 3, ..Default::default() }));
        assert!(matches!(
            server.decode_tunnel_packet_raw_ref(&empty_audio),
            Err(VoiceSessionError::UnrecognizedPacket)
        ));
        assert!(matches!(
            decoding.decode_tunnel_packet_into(&empty_audio, &mut pcm),
            Err(VoiceSessionError::UnrecognizedPacket)
        ));
        assert!(pcm.is_empty());
    }

    #[test]
    fn only_a_usable_volume_adjustment_is_passed_on() {
        for (field, factor) in [(0.0, 1.0), (0.5, 0.5), (4.0, 4.0), (-1.0, 1.0), (f32::NAN, 1.0), (f32::INFINITY, 1.0)]
        {
            assert_eq!(volume_factor(field), factor, "{field}");
        }
    }

    #[test]
    fn positional_audio_is_decoded_like_prost() {
        let (mut server, mut a) = session_pair(Some(&modern_server_version()));
        let (_, mut b) = session_pair(Some(&modern_server_version()));
        let plaintext = udp::encode(&udp::UdpMessage::Audio(mumble_proto::udp::Audio {
            header: Some(mumble_proto::udp::audio::Header::Context(1)),
            sender_session: 4,
            frame_number: 12,
            opus_data: opus_packet(1),
            positional_data: vec![1.5, -2.0, 3.25],
            volume_adjustment: 0.5,
            is_terminator: true,
        }));
        let packet = server.crypt.encrypt(&plaintext).unwrap();
        let ours = a.decode_packet(&packet);
        let reference = reference_decode_packet(&mut b, &packet);
        assert!(matches!(
            ours,
            Ok(VoiceEvent::Audio {
                sender_session: 4,
                frame_number: 12,
                context: 1,
                volume_adjustment: 0.5,
                position: Some([1.5, -2.0, 3.25]),
                ..
            })
        ));
        assert!(same_result(&ours, &reference));
    }

    #[test]
    fn only_three_finite_numbers_are_a_position() {
        let (_, session) = session_pair(Some(&modern_server_version()));
        for (sent, expected) in [
            (vec![], None),
            (vec![1.0, 2.0], None),
            (vec![1.0, 2.0, 3.0], Some([1.0, 2.0, 3.0])),
            (vec![0.0, 0.0, 1.0], Some([0.0, 0.0, 1.0])),
            (vec![1.0, 2.0, 3.0, 4.0], None),
            (vec![0.0, -0.0, 0.0], None),
            (vec![1.0, f32::NAN, 3.0], None),
            (vec![1.0, 2.0, f32::NEG_INFINITY], None),
        ] {
            let audio = mumble_proto::udp::Audio { positional_data: sent.clone(), ..Default::default() };
            let event = session.parse_plaintext(&udp::encode(&udp::UdpMessage::Audio(audio))).unwrap();
            assert!(matches!(event, RawVoiceEvent::Audio { position, .. } if position == expected), "{sent:?}");
        }
    }

    #[test]
    fn a_position_is_sent_until_it_is_taken_back() {
        let (mut server, mut client) = session_pair(Some(&modern_server_version()));
        let pcm = vec![0i16; FRAME_SAMPLES];
        let here = Some([1.0, 2.0, 3.0]);
        let steps = [
            (None, None),
            (here, here),
            (Some([0.0; 3]), None),
            (here, here),
            (Some([f32::NAN; 3]), None),
            (None, None),
        ];
        for (n, (set, expected)) in (0u64..).zip(steps) {
            client.set_position(set);
            for i in 0..2 {
                let datagram = client.encode_audio_frame(&pcm, 0, n * 4 + i, false).unwrap();
                let mut payload = BytesMut::new();
                client.encode_tunnel_audio_frame_into(&pcm, 0, n * 4 + i, false, &mut payload).unwrap();
                for event in [server.decode_packet_raw(&datagram), server.decode_tunnel_packet_raw(&payload)] {
                    let Ok(RawVoiceEvent::Audio { position, .. }) = event else { panic!("{event:?}") };
                    assert_eq!(position, expected, "{set:?}");
                }
            }
        }
    }

    /// ADR-0051 D-7 (A'): the four session voice buffers never grow in place. The call sites that
    /// size them are `grow_by_replacement` (`plain`, `tunnel_payload`) and the replacement in
    /// `decode_event` (`opus_decode_scratch`); `opus_encode_scratch` is never resized. A `grep` for
    /// `reserve`/`resize`/`extend` on these fields finds only `plain.resize(n, 0)` after the
    /// capacity check (within capacity) and `extend_from_slice` into `tunnel_payload` after its
    /// capacity check.
    #[test]
    fn plain_grows_by_replacement() {
        let (mut server, mut client) = session_pair(Some(&modern_server_version()));
        assert_eq!(client.plain.capacity(), PLAIN_CAPACITY);
        // A datagram above the limit is refused before decryption, so `plain` (twice the largest datagram) never has
        // to grow on the UDP path.
        let big = [vec![9u8], vec![0x42; 2_100]].concat();
        let packet = crate::voice_crypto::tests::encrypt_oversize(&mut server.crypt, &big);
        assert!(matches!(
            client.decode_packet_raw_ref(&packet),
            Err(VoiceSessionError::Decrypt(DecryptError::TooLong))
        ));
        let grown = client.plain.capacity();
        assert_eq!(grown, PLAIN_CAPACITY);
        // The replacement itself still works: `grow_by_replacement` swaps in a larger, empty buffer.
        let mut buffer = Zeroizing::new(Vec::<u8>::with_capacity(4));
        buffer.extend_from_slice(&[1, 2, 3]);
        grow_by_replacement(&mut buffer, 100);
        assert!(buffer.capacity() >= 100);
        assert!(buffer.is_empty());
        for frame in 0..20 {
            let packet = relayed_audio_packet(&mut server, 2, frame, &opus_packet(1));
            client.decode_packet(&packet).unwrap();
            client.encode_audio_frame(&sine_wave_i16(FRAME_SAMPLES), 0, frame, false).unwrap();
            client.encode_ping(frame).unwrap();
            assert_eq!(client.plain.capacity(), grown);
        }
        assert_eq!(client.tunnel_payload.capacity(), MAX_OPUS_PAYLOAD);
        assert_eq!(client.opus_encode_scratch.len(), MAX_OPUS_PAYLOAD);
        assert_eq!(client.opus_decode_scratch.len(), MAX_OPUS_FRAME_SAMPLES * 2);
    }

    #[test]
    fn crypt_setup_update_zeroizes() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<CryptSetupUpdate>();
        // The wiping happens in a destructor, which only a type that needs one gets.
        assert!(std::mem::needs_drop::<CryptSetupUpdate>());

        let mut initial = CryptSetupUpdate::InitialKeyExchange {
            key: [0xAB; KEY_SIZE],
            client_nonce: [0xCD; NONCE_SIZE],
            server_nonce: [0xEF; NONCE_SIZE],
        };
        initial.zeroize();
        match &initial {
            CryptSetupUpdate::InitialKeyExchange { key, client_nonce, server_nonce } => {
                assert_eq!((key, client_nonce, server_nonce), (&[0; KEY_SIZE], &[0; NONCE_SIZE], &[0; NONCE_SIZE]));
            }
            other => panic!("the variant changed: {other:?}"),
        }

        let mut resync = CryptSetupUpdate::ServerInitiatedDecryptIvResync { server_nonce: [0xEF; NONCE_SIZE] };
        let copy = resync.clone();
        resync.zeroize();
        assert_eq!(resync, CryptSetupUpdate::ServerInitiatedDecryptIvResync { server_nonce: [0; NONCE_SIZE] });
        assert_ne!(copy, resync, "a clone is independent of the value that was wiped");

        let mut shape = CryptSetupUpdate::UnexpectedShape;
        shape.zeroize();
        assert_eq!(shape, CryptSetupUpdate::UnexpectedShape);
    }

    #[test]
    fn secret_crypt_setup_classify_matches_upstream_shapes() {
        let (key, client_nonce, server_nonce) = key_and_nonces();

        assert_eq!(
            initial_key_exchange_message().classify().unwrap(),
            CryptSetupUpdate::InitialKeyExchange { key, client_nonce, server_nonce }
        );

        let resync = SecretCryptSetup::from(mumble_proto::tcp::CryptSetup {
            server_nonce: Some(server_nonce.to_vec()),
            ..Default::default()
        });
        assert_eq!(resync.classify().unwrap(), CryptSetupUpdate::ServerInitiatedDecryptIvResync { server_nonce });

        assert_eq!(SecretCryptSetup::default().classify().unwrap(), CryptSetupUpdate::UnexpectedShape);

        // Upstream's second branch does not require `client_nonce` to be absent: a `server_nonce` next to a
        // `client_nonce` but without a key is still a resync.
        let nonces_only = SecretCryptSetup::from(mumble_proto::tcp::CryptSetup {
            client_nonce: Some(client_nonce.to_vec()),
            server_nonce: Some(server_nonce.to_vec()),
            ..Default::default()
        });
        assert_eq!(nonces_only.classify().unwrap(), CryptSetupUpdate::ServerInitiatedDecryptIvResync { server_nonce });
    }

    #[test]
    fn secret_crypt_setup_classify_rejects_a_wrong_length_field() {
        let bad = SecretCryptSetup::from(mumble_proto::tcp::CryptSetup {
            server_nonce: Some(vec![1, 2, 3]),
            ..Default::default()
        });
        let err = bad.classify().unwrap_err();
        assert_eq!(err, CryptSetupFieldLengthError { field: "server_nonce", expected: NONCE_SIZE, actual: 3 });
    }

    #[test]
    fn secret_crypt_setup_debug_is_redacted() {
        let setup = SecretCryptSetup::from(mumble_proto::tcp::CryptSetup {
            key: Some(vec![0xAB; KEY_SIZE]),
            client_nonce: None,
            server_nonce: Some(vec![0xEF; NONCE_SIZE]),
        });
        let shown = format!("{setup:?}");
        assert_eq!(shown, "SecretCryptSetup { key: present, client_nonce: absent, server_nonce: present }");
        for byte in ["171", "239", "0xAB", "0xEF"] {
            assert!(!shown.contains(byte), "{byte} leaked: {shown}");
        }
    }

    #[test]
    fn secret_crypt_setup_round_trips_through_as_proto() {
        let sent = initial_key_exchange_message();
        let wire = prost::Message::encode_to_vec(sent.as_proto());
        let received = <mumble_proto::tcp::CryptSetup as prost::Message>::decode(wire.as_slice()).unwrap();
        assert_eq!(SecretCryptSetup::from(received), sent);
        assert_eq!(sent.key(), sent.as_proto().key.as_deref());
    }

    #[test]
    fn secret_crypt_setup_wipes_by_its_field_type() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>(_: &T) {}
        let mut setup = initial_key_exchange_message();
        assert_zeroize_on_drop(&setup);
        assert!(setup.key().is_some());

        setup.zeroize();

        assert_eq!(setup.key().unwrap_or_default(), &[] as &[u8]);
        assert_eq!(setup.client_nonce().unwrap_or_default(), &[] as &[u8]);
        assert_eq!(setup.server_nonce().unwrap_or_default(), &[] as &[u8]);
    }

    #[test]
    fn voice_session_new_rejects_a_non_initial_crypt_setup() {
        let resync = SecretCryptSetup::from(mumble_proto::tcp::CryptSetup {
            server_nonce: Some(vec![0u8; NONCE_SIZE]),
            ..Default::default()
        });
        assert!(matches!(
            VoiceSession::new(&resync, None, mono_encoder()),
            Err(VoiceSessionError::NotAnInitialKeyExchange)
        ));
    }

    #[test]
    fn wire_format_defaults_to_protobuf_when_server_version_is_unknown() {
        assert_eq!(wire_format_for(None), WireFormat::Protobuf);
    }

    #[test]
    fn wire_format_matches_the_protobuf_introduction_version_threshold() {
        assert_eq!(wire_format_for(Some(&modern_server_version())), WireFormat::Protobuf);
        assert_eq!(wire_format_for(Some(&ancient_server_version())), WireFormat::Legacy);
    }

    #[test]
    fn a_v1_only_server_is_classified_legacy() {
        let v1_only = |v1| mumble_proto::tcp::Version { version_v1: Some(v1), ..Default::default() };
        assert_eq!(wire_format_for(Some(&v1_only(0x0001_0400))), WireFormat::Legacy);
        assert_eq!(wire_format_for(Some(&v1_only(0x0001_0500))), WireFormat::Protobuf);
        // `version_v2` wins when both are present.
        let both = mumble_proto::tcp::Version {
            version_v1: Some(0x0001_0400),
            version_v2: modern_server_version().version_v2,
            ..Default::default()
        };
        assert_eq!(wire_format_for(Some(&both)), WireFormat::Protobuf);
        // A `Version` without either field stays on the default.
        assert_eq!(wire_format_for(Some(&mumble_proto::tcp::Version::default())), WireFormat::Protobuf);
    }

    #[test]
    fn apply_crypt_setup_update_resync_updates_the_crypt_state() {
        let (mut client, server) = session_pair(Some(&modern_server_version()));
        assert_eq!(client.crypt_state().resync(), 0);

        let new_server_nonce = server.crypt_state().encrypt_iv();
        let resync_msg = SecretCryptSetup::from(mumble_proto::tcp::CryptSetup {
            server_nonce: Some(new_server_nonce.to_vec()),
            ..Default::default()
        });

        let update = client.apply_crypt_setup_update(&resync_msg).unwrap();
        assert_eq!(update, CryptSetupUpdate::ServerInitiatedDecryptIvResync { server_nonce: new_server_nonce });
        assert_eq!(client.crypt_state().resync(), 1);
    }

    #[test]
    fn build_decrypt_iv_reply_carries_the_current_encrypt_iv_as_client_nonce() {
        let (client, _server) = session_pair(None);
        let reply = build_decrypt_iv_reply(client.crypt_state());
        assert_eq!(reply.client_nonce, Some(client.crypt_state().encrypt_iv().to_vec()));
        assert_eq!(reply.key, None);
        assert_eq!(reply.server_nonce, None);
    }

    #[test]
    fn build_resync_request_is_an_entirely_empty_crypt_setup() {
        assert_eq!(build_resync_request(), mumble_proto::tcp::CryptSetup::default());
    }

    #[tokio::test]
    async fn audio_frame_round_trips_end_to_end_through_encode_encrypt_decrypt_decode() {
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));

        let frame_samples = (codec::SAMPLE_RATE as usize / 1000) * 20; // Mumble's standard 20ms frame.
        let pcm_in = sine_wave_i16(frame_samples);

        let packet = client.encode_audio_frame(&pcm_in, 0, 7, false).unwrap();
        match server.decode_packet(&packet).unwrap() {
            VoiceEvent::Audio {
                sender_session,
                frame_number,
                context,
                volume_adjustment: _,
                pcm,
                position: _,
                is_terminator,
            } => {
                assert_eq!(sender_session, 0); // proto3 default -- this port never sets it when sending.
                assert_eq!(frame_number, 7);
                assert_eq!(context, 0); // `Header::Target(0)` degrading-gracefully-decoded as context 0.
                assert_eq!(pcm.len(), frame_samples);
                assert!(!is_terminator);
            }
            other => panic!("expected VoiceEvent::Audio, got {other:?}"),
        }
    }

    /// Proves the directive behind `set_encoder_bitrate`/`set_encoder_preset`: reconfiguring the
    /// encoder mid-session touches only `encoder`, leaving `crypt` (and thus the encrypt IV/nonce
    /// sequencing the server tracks) completely undisturbed -- an audio frame encoded and decrypted
    /// *after* the change still round-trips exactly like one encoded before it.
    #[tokio::test]
    async fn encoder_bitrate_and_preset_change_mid_session_without_disturbing_crypt_state() {
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));
        let encrypt_iv_before = client.crypt_state().encrypt_iv();

        client.set_encoder_bitrate(codec::Bitrate::Bits(16_000)).unwrap();
        client.set_encoder_preset(codec::Preset::LowDelay).unwrap();

        // Changing the encoder doesn't touch the crypto session at all.
        assert_eq!(client.crypt_state().encrypt_iv(), encrypt_iv_before);
        assert_eq!(client.crypt_state().resync(), 0);

        let frame_samples = (codec::SAMPLE_RATE as usize / 1000) * 20;
        let pcm_in = sine_wave_i16(frame_samples);
        let packet = client.encode_audio_frame(&pcm_in, 0, 1, false).unwrap();
        match server.decode_packet(&packet).unwrap() {
            VoiceEvent::Audio { frame_number, pcm, .. } => {
                assert_eq!(frame_number, 1);
                assert_eq!(pcm.len(), frame_samples);
            }
            other => panic!("expected VoiceEvent::Audio, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn ping_round_trips_end_to_end() {
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));

        let packet = client.encode_ping(123456).unwrap();
        assert_eq!(server.decode_packet(&packet).unwrap(), VoiceEvent::Ping { timestamp: 123456 });
    }

    #[tokio::test]
    async fn encode_audio_frame_is_rejected_on_a_legacy_negotiated_session() {
        let (mut client, _server) = session_pair(Some(&ancient_server_version()));
        assert!(matches!(
            client.encode_audio_frame(&[0i16; 10], 0, 0, false),
            Err(VoiceSessionError::LegacySendingNotSupported)
        ));
    }

    #[cfg(feature = "legacy-udp")]
    #[tokio::test]
    async fn decodes_a_legacy_opus_voice_packet_when_negotiated_as_legacy() {
        let (mut client, mut server) = session_pair(Some(&ancient_server_version()));
        assert_eq!(server.format(), WireFormat::Legacy);

        let mut payload = vec![(udp::legacy::LegacyType::VoiceOpus as u8) << 5];
        let mut writer = udp::legacy::VarintWriter::new();
        writer.write_u64(9); // senderSession
        writer.write_u64(1); // frameNumber
        payload.extend_from_slice(&writer.into_inner());

        let opus_payload = {
            let mut encoder = mono_encoder();
            let pcm = sine_wave_i16((codec::SAMPLE_RATE as usize / 1000) * 20);
            let mut buf = vec![0u8; MAX_OPUS_PAYLOAD];
            let len = encoder.encode_i16(&pcm, &mut buf).unwrap();
            buf.truncate(len);
            buf
        };
        let mut opus_writer = udp::legacy::VarintWriter::new();
        opus_writer.write_u64((opus_payload.len() as u64) | 0x2000); // size + end-of-transmission flag
        payload.extend_from_slice(&opus_writer.into_inner());
        payload.extend_from_slice(&opus_payload);

        // `client` here is standing in for the server encrypting a relayed packet -- direction of
        // "who encrypts" doesn't matter for this test, only that `server`'s decrypt nonce matches.
        let packet = client.crypt.encrypt(&payload).unwrap();
        match server.decode_packet(&packet).unwrap() {
            VoiceEvent::Audio { sender_session, frame_number, pcm, .. } => {
                assert_eq!(sender_session, 9);
                assert_eq!(frame_number, 1);
                assert!(!pcm.is_empty());
            }
            other => panic!("expected VoiceEvent::Audio, got {other:?}"),
        }
    }

    #[cfg(feature = "legacy-udp")]
    #[tokio::test]
    async fn surfaces_an_unsupported_legacy_codec_without_erroring() {
        let (mut client, mut server) = session_pair(Some(&ancient_server_version()));

        let mut payload = vec![(udp::legacy::LegacyType::VoiceCeltAlpha as u8) << 5];
        let mut writer = udp::legacy::VarintWriter::new();
        writer.write_u64(3); // senderSession
        writer.write_u64(0); // frameNumber
        payload.extend_from_slice(&writer.into_inner());
        payload.push(0x00); // one zero-length terminating CELT frame.

        let packet = client.crypt.encrypt(&payload).unwrap();
        match server.decode_packet(&packet).unwrap() {
            VoiceEvent::UnsupportedLegacyCodec { sender_session, codec, .. } => {
                assert_eq!(sender_session, 3);
                assert_eq!(codec, udp::legacy::LegacyVoiceCodec::CeltAlpha);
            }
            other => panic!("expected VoiceEvent::UnsupportedLegacyCodec, got {other:?}"),
        }
    }

    /// A real send/recv loop over two loopback `tokio::net::UdpSocket`s -- the intended usage pattern
    /// a caller (`rumble`) drives itself, since `VoiceSession` doesn't own a socket (see module docs).
    /// Proves the whole assembled pipeline (crypto + Opus + dispatch) works over actual UDP I/O, not
    /// just in-memory byte buffers.
    #[tokio::test]
    async fn real_udp_socket_round_trip() {
        use tokio::net::UdpSocket;

        let (mut client, mut server) = session_pair(Some(&modern_server_version()));

        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_socket.connect(server_socket.local_addr().unwrap()).await.unwrap();
        server_socket.connect(client_socket.local_addr().unwrap()).await.unwrap();

        let frame_samples = (codec::SAMPLE_RATE as usize / 1000) * 20;
        let pcm_in = sine_wave_i16(frame_samples);
        let packet = client.encode_audio_frame(&pcm_in, 0, 42, true).unwrap();

        client_socket.send(&packet).await.unwrap();

        let mut buf = [0u8; 2048];
        let n = server_socket.recv(&mut buf).await.unwrap();

        match server.decode_packet(&buf[..n]).unwrap() {
            VoiceEvent::Audio { frame_number, pcm, is_terminator, .. } => {
                assert_eq!(frame_number, 42);
                assert_eq!(pcm.len(), frame_samples);
                assert!(is_terminator);
            }
            other => panic!("expected VoiceEvent::Audio, got {other:?}"),
        }
    }

    #[test]
    fn crypt_setup_update_debug_redacts_key_material() {
        let initial = CryptSetupUpdate::InitialKeyExchange {
            key: [0xAB; KEY_SIZE],
            client_nonce: [0xCD; NONCE_SIZE],
            server_nonce: [0xEF; NONCE_SIZE],
        };
        let resync = CryptSetupUpdate::ServerInitiatedDecryptIvResync { server_nonce: [0xEF; NONCE_SIZE] };
        for update in [initial, resync] {
            let shown = format!("{update:?}");
            for byte in ["171", "205", "239"] {
                assert!(!shown.contains(byte), "{byte} leaked: {shown}");
            }
        }
        assert_eq!(format!("{:?}", CryptSetupUpdate::UnexpectedShape), "UnexpectedShape");
    }

    const FRAME_SAMPLES: usize = (codec::SAMPLE_RATE as usize / 1000) * 20;

    /// One Opus packet of a 20 ms sine wave, `channels`-interleaved; with two channels the right one is silent.
    fn opus_packet(channels: u8) -> Vec<u8> {
        let mut encoder = Encoder::new(layout(channels), codec::SAMPLE_RATE, codec::Preset::Voip).unwrap();
        let mono = sine_wave_i16(FRAME_SAMPLES);
        let pcm: Vec<i16> = if channels == 1 { mono } else { mono.iter().flat_map(|&s| [s, 0]).collect() };
        let mut out = vec![0u8; MAX_OPUS_PAYLOAD];
        let len = encoder.encode_i16(&pcm, &mut out).unwrap();
        out.truncate(len);
        out
    }

    /// An encrypted audio packet as a server relays it, with an explicit sender session.
    fn relayed_audio_packet(from: &mut VoiceSession, sender_session: u32, frame_number: u64, opus: &[u8]) -> Vec<u8> {
        let audio = mumble_proto::udp::Audio {
            header: Some(mumble_proto::udp::audio::Header::Context(2)),
            sender_session,
            frame_number,
            opus_data: opus.to_vec(),
            is_terminator: true,
            ..Default::default()
        };
        from.crypt.encrypt(&udp::encode(&udp::UdpMessage::Audio(audio))).unwrap()
    }

    fn channel_energy(pcm: &[i16], channel: usize) -> f64 {
        pcm.iter().skip(channel).step_by(2).map(|&s| f64::from(s).powi(2)).sum()
    }

    /// `bytes` with an unknown protobuf field (number 15, length-delimited) appended so that the total is
    /// exactly `target` bytes; every protobuf decoder here skips it.
    fn pad_protobuf_to(mut bytes: Vec<u8>, target: usize) -> Vec<u8> {
        let room = target - bytes.len();
        let field_len = (0..room)
            .find(|&len| 1 + if len < 128 { 1 } else { 2 } + len == room)
            .expect("a padding field of exactly this size exists");
        bytes.push(15 << 3 | 2);
        // The protobuf varint of a length below 2^14: 7 bits per byte, low group first.
        if field_len < 128 {
            bytes.push(field_len as u8);
        } else {
            bytes.extend_from_slice(&[(field_len & 0x7F) as u8 | 0x80, (field_len >> 7) as u8]);
        }
        bytes.resize(target, 0);
        bytes
    }

    fn audio_plaintext(opus: &[u8]) -> Vec<u8> {
        let audio = mumble_proto::udp::Audio {
            header: Some(mumble_proto::udp::audio::Header::Context(2)),
            sender_session: 7,
            frame_number: 1,
            opus_data: opus.to_vec(),
            ..Default::default()
        };
        udp::encode(&udp::UdpMessage::Audio(audio)).to_vec()
    }

    #[test]
    fn the_tunnel_size_boundary() {
        // Raw decoders: the Opus bytes are not decoded on this path, so any bytes will do.
        let (_, server) = session_pair(Some(&modern_server_version()));
        let base = audio_plaintext(&[1, 2, 3]);
        for (len, ok) in
            [(MAX_UDP_PACKET_SIZE - 1, true), (MAX_UDP_PACKET_SIZE, true), (MAX_UDP_PACKET_SIZE + 1, false)]
        {
            let payload = pad_protobuf_to(base.clone(), len);
            assert_eq!(payload.len(), len);
            assert_eq!(server.decode_tunnel_packet_raw(&payload).is_ok(), ok, "protobuf, {len} bytes");
            assert_eq!(server.decode_tunnel_packet_raw_ref(&payload).is_ok(), ok, "protobuf, {len} bytes, borrowed");
            if !ok {
                assert!(matches!(
                    server.decode_tunnel_packet_raw_ref(&payload),
                    Err(VoiceSessionError::UnrecognizedPacket)
                ));
            }
        }

        #[cfg(feature = "legacy-udp")]
        {
            let (_, legacy) = session_pair(Some(&ancient_server_version()));
            let mut writer = udp::legacy::VarintWriter::new();
            writer.write_u64(8);
            writer.write_u64(1);
            writer.write_u64(3); // an Opus frame of 3 bytes, not the last one
            let mut base = vec![(udp::legacy::LegacyType::VoiceOpus as u8) << 5 | 2];
            base.extend_from_slice(&writer.into_inner());
            base.extend_from_slice(&[1, 2, 3]);
            for (len, ok) in
                [(MAX_UDP_PACKET_SIZE - 1, true), (MAX_UDP_PACKET_SIZE, true), (MAX_UDP_PACKET_SIZE + 1, false)]
            {
                let mut payload = base.clone();
                payload.resize(len, 0); // positional data follows the frame and is not read
                assert_eq!(legacy.decode_tunnel_packet_raw(&payload).is_ok(), ok, "legacy, {len} bytes");
                assert_eq!(legacy.decode_tunnel_packet_raw_ref(&payload).is_ok(), ok, "legacy, {len} bytes, borrowed");
            }
        }
    }

    #[test]
    fn the_tunnel_size_boundary_with_opus() {
        let (_, mut server) = session_pair(Some(&modern_server_version()));
        let base = audio_plaintext(&opus_packet(1));
        let mut pcm = Vec::new();
        let at_limit = pad_protobuf_to(base.clone(), MAX_UDP_PACKET_SIZE);
        assert!(matches!(server.decode_tunnel_packet(&at_limit), Ok(VoiceEvent::Audio { .. })));
        assert!(server.decode_tunnel_packet_into(&at_limit, &mut pcm).is_ok());
        assert_eq!(pcm.len(), FRAME_SAMPLES);

        let over = pad_protobuf_to(base, MAX_UDP_PACKET_SIZE + 1);
        pcm.clear();
        assert!(matches!(server.decode_tunnel_packet(&over), Err(VoiceSessionError::UnrecognizedPacket)));
        assert!(matches!(
            server.decode_tunnel_packet_into(&over, &mut pcm),
            Err(VoiceSessionError::UnrecognizedPacket)
        ));
        assert!(pcm.is_empty(), "an oversize tunnel leaves the PCM buffer unchanged");
    }

    #[test]
    fn an_oversize_tunnel_does_not_touch_the_crypt_state() {
        let (_client, mut server) = session_pair(Some(&modern_server_version()));
        let before = counters(&server);
        let iv = server.crypt_state().encrypt_iv();
        assert!(server.decode_tunnel_packet(&vec![0x20; 5000]).is_err());
        assert_eq!(counters(&server), before);
        assert_eq!(server.crypt_state().encrypt_iv(), iv);
    }

    #[cfg(feature = "legacy-udp")]
    #[test]
    fn the_reported_tunnel_does_not_abort() {
        // The review's reproduction: a legacy session and a payload of 0x80 followed by 0xF8 markers.
        let run = |markers: usize| {
            std::thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || {
                    let (_, session) = session_pair(Some(&ancient_server_version()));
                    let mut payload = vec![0x80];
                    payload.resize(1 + markers, 0xF8);
                    session.decode_tunnel_packet_raw(&payload)
                })
                .unwrap()
                .join()
                .unwrap()
        };
        // Over the size limit: refused before any parsing.
        assert!(matches!(run(100_000), Err(VoiceSessionError::UnrecognizedPacket)));
        // Under it, through the varint path.
        assert!(matches!(run(1_000), Err(VoiceSessionError::UnrecognizedPacket)));
    }

    #[test]
    fn a_1028_byte_datagram_still_decodes() {
        // Murmur's largest datagram: 1024 bytes of plaintext and the 4-byte OCB2 header. The tunnel limit
        // must not reach the UDP path.
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));
        let plaintext = pad_protobuf_to(audio_plaintext(&opus_packet(1)), MAX_UDP_PACKET_SIZE);
        let datagram = crate::voice_crypto::tests::encrypt_oversize(&mut client.crypt, &plaintext);
        assert_eq!(datagram.len(), 1028);
        assert!(matches!(server.decode_packet(&datagram), Ok(VoiceEvent::Audio { .. })));
    }

    /// Delivers one audio packet of `sender` to `server` through the UDP path.
    fn hear(client: &mut VoiceSession, server: &mut VoiceSession, sender: u32, frame: u64) {
        let packet = relayed_audio_packet(client, sender, frame, &opus_packet(1));
        assert!(matches!(server.decode_packet(&packet), Ok(VoiceEvent::Audio { .. })), "sender {sender}");
    }

    #[test]
    fn debug_redacts_key_material() {
        let setup = SecretCryptSetup::from(mumble_proto::tcp::CryptSetup {
            key: Some(vec![0xAB; KEY_SIZE]),
            client_nonce: Some(vec![0xCD; NONCE_SIZE]),
            server_nonce: Some(vec![0xCD; NONCE_SIZE]),
        });
        let session = VoiceSession::new(&setup, Some(&modern_server_version()), mono_encoder()).unwrap();
        let shown = format!("{session:?}");
        assert_eq!(
            shown,
            "VoiceSession { format: Protobuf, decode_channels: Mono, senders: 0, max_decoders: 256, \
             crypt: VoiceCryptState { good: 0, late: 0, lost: 0, resync: 0, .. }, .. }"
        );
        crate::voice_crypto::tests::assert_no_secret(&shown);
        crate::voice_crypto::tests::assert_no_secret(&format!("{session:#?}"));
    }

    #[test]
    fn the_default_cap() {
        let (_, server) = session_pair(Some(&modern_server_version()));
        assert_eq!(server.max_decoders(), DEFAULT_MAX_DECODERS);
        assert_eq!(DEFAULT_MAX_DECODERS.get(), 256);
        assert_eq!(server.decoder_count(), 0);
    }

    #[test]
    fn decoders_never_exceed_the_cap() {
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));
        server.set_max_decoders(NonZeroUsize::new(4).unwrap());
        for sender in 1..=10 {
            hear(&mut client, &mut server, sender, u64::from(sender));
            assert!(server.decoder_count() <= 4);
        }
        assert_eq!(server.decoder_count(), 4);
    }

    #[test]
    fn the_least_recently_heard_sender_is_evicted() {
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));
        server.set_max_decoders(NonZeroUsize::new(4).unwrap());
        for sender in 1..=4 {
            hear(&mut client, &mut server, sender, u64::from(sender));
        }
        hear(&mut client, &mut server, 1, 5); // 1 is now the most recent, 2 the least
        hear(&mut client, &mut server, 5, 6);
        assert!(!server.decoders.contains(2), "the least recently heard sender is gone");
        for kept in [1, 3, 4, 5] {
            assert!(server.decoders.contains(kept), "sender {kept} is kept");
        }
    }

    #[test]
    fn an_evicted_sender_decodes_again() {
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));
        server.set_max_decoders(NonZeroUsize::new(2).unwrap());
        for sender in 1..=3 {
            hear(&mut client, &mut server, sender, u64::from(sender));
        }
        assert!(!server.decoders.contains(1));
        hear(&mut client, &mut server, 1, 4);
        assert!(server.decoders.contains(1));
        assert_eq!(server.decoder_count(), 2);
    }

    #[test]
    fn lowering_the_cap_evicts_at_once() {
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));
        for sender in 1..=6 {
            hear(&mut client, &mut server, sender, u64::from(sender));
        }
        assert_eq!(server.decoder_count(), 6);
        server.set_max_decoders(NonZeroUsize::new(2).unwrap());
        assert_eq!(server.decoder_count(), 2);
        assert!(server.decoders.contains(5) && server.decoders.contains(6), "the two most recent remain");
        assert_eq!(server.max_decoders().get(), 2);
        // Raising it again drops nothing.
        server.set_max_decoders(NonZeroUsize::new(10).unwrap());
        assert_eq!(server.decoder_count(), 2);
    }

    #[test]
    fn the_tunnel_path_is_capped_too() {
        let (_, mut server) = session_pair(Some(&modern_server_version()));
        server.set_max_decoders(NonZeroUsize::new(3).unwrap());
        let mut pcm = Vec::new();
        for sender in 1..=9u32 {
            let audio = mumble_proto::udp::Audio {
                sender_session: sender,
                frame_number: u64::from(sender),
                opus_data: opus_packet(1),
                ..Default::default()
            };
            let plaintext = udp::encode(&udp::UdpMessage::Audio(audio));
            server.decode_tunnel_packet_into(&plaintext, &mut pcm).unwrap();
            assert!(server.decoder_count() <= 3);
        }
        assert_eq!(server.decoder_count(), 3);
    }

    #[test]
    fn forgetting_a_sender_frees_a_slot() {
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));
        server.set_max_decoders(NonZeroUsize::new(2).unwrap());
        hear(&mut client, &mut server, 1, 1);
        hear(&mut client, &mut server, 2, 2);
        assert!(server.forget_sender(1));
        hear(&mut client, &mut server, 3, 3);
        assert!(server.decoders.contains(2), "a free slot meant no eviction");
        assert!(server.decoders.contains(3));
    }

    #[test]
    fn forget_sender_drops_only_that_decoder() {
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));
        let opus = opus_packet(1);
        for (frame, sender) in [(1, 10), (2, 20)] {
            let packet = relayed_audio_packet(&mut client, sender, frame, &opus);
            server.decode_packet(&packet).unwrap();
        }
        assert_eq!(server.decoders.len(), 2);

        assert!(server.forget_sender(10));
        assert!(!server.decoders.contains(10));
        assert!(server.decoders.contains(20));
        assert!(!server.forget_sender(10), "a second call finds nothing to drop");
        assert!(!server.forget_sender(99), "an unknown sender is not an error");

        // The forgotten sender gets a fresh decoder on its next packet.
        let packet = relayed_audio_packet(&mut client, 10, 3, &opus);
        server.decode_packet(&packet).unwrap();
        assert_eq!(server.decoders.len(), 2);

        server.forget_all_senders();
        assert!(server.decoders.is_empty());
    }

    #[test]
    fn stereo_decode_of_a_stereo_packet_is_interleaved_stereo() {
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));
        server.set_decode_channels(Channels::Stereo);
        let packet = relayed_audio_packet(&mut client, 5, 1, &opus_packet(2));
        match server.decode_packet(&packet).unwrap() {
            VoiceEvent::Audio { pcm, .. } => {
                assert_eq!(pcm.len(), 2 * FRAME_SAMPLES);
                // The left channel carries the signal, the right one stays near silence: the whole
                // interleaved buffer is returned, not just its first `FRAME_SAMPLES` entries.
                let (left, right) = (channel_energy(&pcm, 0), channel_energy(&pcm, 1));
                assert!(left > 1e9, "left energy {left}");
                assert!(right < left / 100.0, "right energy {right} vs left {left}");
            }
            other => panic!("expected VoiceEvent::Audio, got {other:?}"),
        }
    }

    #[test]
    fn stereo_decode_of_a_mono_packet_is_interleaved_stereo() {
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));
        server.set_decode_channels(Channels::Stereo);
        let packet = relayed_audio_packet(&mut client, 5, 1, &opus_packet(1));
        match server.decode_packet(&packet).unwrap() {
            VoiceEvent::Audio { pcm, .. } => {
                assert_eq!(pcm.len(), 2 * FRAME_SAMPLES);
                let (left, right) = (channel_energy(&pcm, 0), channel_energy(&pcm, 1));
                assert!(left > 1e9 && right > 1e9, "left {left}, right {right}");
                assert!((left - right).abs() < left * 0.01, "mono upmix keeps both channels alike");
            }
            other => panic!("expected VoiceEvent::Audio, got {other:?}"),
        }
    }

    #[test]
    fn mono_decode_stays_the_default() {
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));
        assert_eq!(server.decode_channels(), Channels::Mono);
        let packet = relayed_audio_packet(&mut client, 5, 1, &opus_packet(1));
        match server.decode_packet(&packet).unwrap() {
            VoiceEvent::Audio { pcm, .. } => assert_eq!(pcm.len(), FRAME_SAMPLES),
            other => panic!("expected VoiceEvent::Audio, got {other:?}"),
        }
    }

    #[test]
    fn set_decode_channels_resets_decoders() {
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));
        let opus = opus_packet(1);
        let packet = relayed_audio_packet(&mut client, 5, 1, &opus);
        server.decode_packet(&packet).unwrap();
        assert_eq!(server.decoders.len(), 1);

        // Same layout again: decoder state is kept.
        server.set_decode_channels(Channels::Mono);
        assert_eq!(server.decoders.len(), 1);

        server.set_decode_channels(Channels::Stereo);
        assert_eq!(server.decode_channels(), Channels::Stereo);
        assert!(server.decoders.is_empty());
        let packet = relayed_audio_packet(&mut client, 5, 2, &opus);
        server.decode_packet(&packet).unwrap();
        let decoder = server.decoders.get(5).unwrap();
        assert_eq!((decoder.channels(), decoder.phase_inversion()), (Channels::Stereo, PhaseInversion::Disabled));

        server.set_decode_channels(Channels::Mono);
        let packet = relayed_audio_packet(&mut client, 5, 3, &opus);
        match server.decode_packet(&packet).unwrap() {
            VoiceEvent::Audio { pcm, .. } => assert_eq!(pcm.len(), FRAME_SAMPLES),
            other => panic!("expected VoiceEvent::Audio, got {other:?}"),
        }
    }

    #[test]
    fn decode_packet_raw_returns_the_opus_payload_untouched() {
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));
        let opus = opus_packet(1);
        let packet = relayed_audio_packet(&mut client, 7, 11, &opus);
        match server.decode_packet_raw(&packet).unwrap() {
            RawVoiceEvent::Audio {
                sender_session,
                frame_number,
                context,
                volume_adjustment: _,
                opus_data,
                position: _,
                is_terminator,
            } => {
                assert_eq!((sender_session, frame_number, context, is_terminator), (7, 11, 2, true));
                assert_eq!(opus_data, opus);
            }
            other => panic!("expected RawVoiceEvent::Audio, got {other:?}"),
        }
        assert!(server.decoders.is_empty(), "the raw path creates no decoder");

        let ping = client.encode_ping(77).unwrap();
        assert_eq!(server.decode_packet_raw(&ping).unwrap(), RawVoiceEvent::Ping { timestamp: 77 });
    }

    #[test]
    fn raw_and_decoded_paths_agree_on_metadata() {
        let (mut client, mut decoded_server) = session_pair(Some(&modern_server_version()));
        let (_, mut raw_server) = session_pair(Some(&modern_server_version()));
        let packet = client.encode_audio_frame(&sine_wave_i16(FRAME_SAMPLES), 0, 9, true).unwrap();

        let decoded = decoded_server.decode_packet(&packet).unwrap();
        let raw = raw_server.decode_packet_raw(&packet).unwrap();
        match (decoded, raw) {
            (
                VoiceEvent::Audio { sender_session, frame_number, context, is_terminator, .. },
                RawVoiceEvent::Audio {
                    sender_session: raw_sender,
                    frame_number: raw_frame,
                    context: raw_context,
                    is_terminator: raw_terminator,
                    ..
                },
            ) => {
                assert_eq!(sender_session, raw_sender);
                assert_eq!(frame_number, raw_frame);
                assert_eq!(context, raw_context);
                assert_eq!(is_terminator, raw_terminator);
            }
            other => panic!("expected two audio events, got {other:?}"),
        }
    }

    #[test]
    fn decode_packet_raw_updates_the_crypt_counters_like_decode_packet() {
        let (mut client, mut decoded_server) = session_pair(Some(&modern_server_version()));
        let (_, mut raw_server) = session_pair(Some(&modern_server_version()));
        let packets: Vec<_> = (0..4).map(|n| client.encode_ping(n).unwrap()).collect();

        // Deliver 0, 1 and 3 (2 is lost), then 2 late.
        for index in [0, 1, 3, 2] {
            decoded_server.decode_packet(&packets[index]).unwrap();
            raw_server.decode_packet_raw(&packets[index]).unwrap();
        }
        let (decoded, raw) = (decoded_server.crypt_state(), raw_server.crypt_state());
        assert_eq!((raw.good(), raw.late(), raw.lost()), (decoded.good(), decoded.late(), decoded.lost()));
        assert_eq!(raw.good(), 4);
        assert_eq!(raw.late(), 1);
    }

    #[test]
    fn decode_packet_raw_rejects_a_corrupted_packet() {
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));
        let mut packet = client.encode_ping(1).unwrap().to_vec();
        let last = packet.len() - 1;
        packet[last] ^= 0xFF;
        assert!(matches!(server.decode_packet_raw(&packet), Err(VoiceSessionError::Decrypt(_))));
    }

    #[cfg(feature = "legacy-udp")]
    #[test]
    fn decode_packet_raw_handles_the_legacy_format() {
        let (mut client, mut server) = session_pair(Some(&ancient_server_version()));

        let opus = opus_packet(1);
        let mut payload = vec![(udp::legacy::LegacyType::VoiceOpus as u8) << 5];
        let mut writer = udp::legacy::VarintWriter::new();
        writer.write_u64(9); // senderSession
        writer.write_u64(1); // frameNumber
        payload.extend_from_slice(&writer.into_inner());
        let mut opus_writer = udp::legacy::VarintWriter::new();
        opus_writer.write_u64((opus.len() as u64) | 0x2000); // size + end-of-transmission flag
        payload.extend_from_slice(&opus_writer.into_inner());
        payload.extend_from_slice(&opus);

        let packet = client.crypt.encrypt(&payload).unwrap();
        match server.decode_packet_raw(&packet).unwrap() {
            RawVoiceEvent::Audio { sender_session, frame_number, opus_data, is_terminator, .. } => {
                assert_eq!((sender_session, frame_number, is_terminator), (9, 1, true));
                assert_eq!(opus_data, opus);
            }
            other => panic!("expected RawVoiceEvent::Audio, got {other:?}"),
        }

        let mut celt_packet = vec![(udp::legacy::LegacyType::VoiceCeltAlpha as u8) << 5];
        let mut writer = udp::legacy::VarintWriter::new();
        writer.write_u64(3);
        writer.write_u64(0);
        celt_packet.extend_from_slice(&writer.into_inner());
        celt_packet.push(0x00);
        let packet = client.crypt.encrypt(&celt_packet).unwrap();
        match server.decode_packet_raw(&packet).unwrap() {
            RawVoiceEvent::UnsupportedLegacyCodec { sender_session, codec, .. } => {
                assert_eq!(sender_session, 3);
                assert_eq!(codec, udp::legacy::LegacyVoiceCodec::CeltAlpha);
            }
            other => panic!("expected RawVoiceEvent::UnsupportedLegacyCodec, got {other:?}"),
        }
    }

    // ---- TCP tunnel: plaintext voice, packet size ----

    const FRAME_SAMPLES_20MS: usize = (codec::SAMPLE_RATE as usize / 1000) * 20;

    /// Deterministic noise (xorshift64, fixed seed), full-scale, so Opus needs its maximum bitrate.
    fn loud_noise(samples: usize) -> Vec<i16> {
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        (0..samples)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 48) as u16 as i16
            })
            .collect()
    }

    /// A session pair whose encoders are stereo, at the highest bitrate Opus accepts, constant bitrate.
    fn stereo_max_bitrate_pair() -> (VoiceSession, VoiceSession) {
        let (mut client, server) = session_pair(Some(&modern_server_version()));
        client.encoder = Encoder::new(Channels::Stereo, codec::SAMPLE_RATE, codec::Preset::Audio).unwrap();
        client.set_encoder_bitrate(codec::Bitrate::Bits(510_000)).unwrap();
        client.encoder.set_vbr(codec::Vbr::Off).unwrap();
        (client, server)
    }

    fn tunnel_payload_of(session: &mut VoiceSession, pcm: &[i16], frame_number: u64, terminator: bool) -> BytesMut {
        let mut out = BytesMut::new();
        session.encode_tunnel_audio_frame_into(pcm, 0, frame_number, terminator, &mut out).unwrap();
        out
    }

    #[test]
    fn tunnel_frame_is_plain_udp_format() {
        let (mut client, _server) = session_pair(Some(&modern_server_version()));
        let mut out = BytesMut::new();
        client.encode_tunnel_audio_frame_into(&sine_wave_i16(FRAME_SAMPLES_20MS), 5, 11, true, &mut out).unwrap();

        match udp::decode(&out).unwrap() {
            udp::UdpMessage::Audio(audio) => {
                assert_eq!(audio.header, Some(mumble_proto::udp::audio::Header::Target(5)));
                assert_eq!(audio.frame_number, 11);
                assert!(audio.is_terminator);
                assert_eq!(codec::packet_channels(&audio.opus_data).unwrap(), Channels::Mono);
                assert_eq!(
                    codec::packet_samples(&audio.opus_data, codec::SAMPLE_RATE).unwrap(),
                    FRAME_SAMPLES_20MS as u32
                );
            }
            other => panic!("expected Audio, got {other:?}"),
        }
    }

    #[test]
    fn encrypted_frame_is_not_a_plain_tunnel_payload() {
        // The encrypted output of `encode_audio_frame` for the fixed key and nonces of `session_pair`
        // starts with an IV byte and ends in an authentication tag: it is not the UDP format, so it must
        // not be sent through the tunnel.
        let (mut client, _server) = session_pair(Some(&modern_server_version()));
        let packet = client.encode_audio_frame(&sine_wave_i16(FRAME_SAMPLES_20MS), 0, 1, false).unwrap();
        assert!(udp::decode(&packet).is_err());
    }

    #[test]
    fn tunnel_encode_leaves_crypt_state_untouched() {
        let (mut client, _server) = session_pair(Some(&modern_server_version()));
        let iv = client.crypt_state().encrypt_iv();
        let counters = |s: &VoiceSession| {
            (s.crypt_state().good(), s.crypt_state().late(), s.crypt_state().lost(), s.crypt_state().resync())
        };
        let before = counters(&client);

        tunnel_payload_of(&mut client, &sine_wave_i16(FRAME_SAMPLES_20MS), 1, false);

        assert_eq!(client.crypt_state().encrypt_iv(), iv);
        assert_eq!(counters(&client), before);
    }

    #[test]
    fn tunnel_encode_error_leaves_out_unchanged() {
        let (mut legacy, _server) = session_pair(Some(&ancient_server_version()));
        let mut out = BytesMut::from(&b"prefix"[..]);
        let err = legacy.encode_tunnel_audio_frame_into(&[0i16; 960], 0, 1, false, &mut out).unwrap_err();
        assert!(matches!(err, VoiceSessionError::LegacySendingNotSupported));
        assert_eq!(&out[..], b"prefix");

        // An encoder error (a PCM length that is not a valid Opus frame size) leaves `out` alone too.
        let (mut client, _server) = session_pair(Some(&modern_server_version()));
        let err = client.encode_tunnel_audio_frame_into(&[0i16; 10], 0, 1, false, &mut out).unwrap_err();
        assert!(matches!(err, VoiceSessionError::Opus(_)));
        assert_eq!(&out[..], b"prefix");
    }

    #[test]
    fn two_calls_append_two_payloads() {
        let (mut client, _server) = session_pair(Some(&modern_server_version()));
        let pcm = sine_wave_i16(FRAME_SAMPLES_20MS);
        let mut both = BytesMut::new();
        client.encode_tunnel_audio_frame_into(&pcm, 0, 1, false, &mut both).unwrap();
        let first_len = both.len();
        client.encode_tunnel_audio_frame_into(&pcm, 0, 2, true, &mut both).unwrap();

        for (payload, frame_number) in [(&both[..first_len], 1), (&both[first_len..], 2)] {
            match udp::decode(payload).unwrap() {
                udp::UdpMessage::Audio(audio) => assert_eq!(audio.frame_number, frame_number),
                other => panic!("expected Audio, got {other:?}"),
            }
        }
    }

    #[test]
    fn tunnel_frame_never_exceeds_max_udp_packet_size() {
        let (mut client, _server) = stereo_max_bitrate_pair();
        let pcm = loud_noise(FRAME_SAMPLES_20MS * 2);
        let mut out = BytesMut::new();
        let mut largest_opus = 0;
        for frame_number in 0..20 {
            out.clear();
            client.encode_tunnel_audio_frame_into(&pcm, 0, frame_number, false, &mut out).unwrap();
            assert!(out.len() <= MAX_UDP_PACKET_SIZE, "tunnel payload of {} bytes", out.len());
            match udp::decode(&out).unwrap() {
                udp::UdpMessage::Audio(audio) => {
                    assert!(
                        audio.opus_data.len() <= MAX_OPUS_PAYLOAD,
                        "opus payload of {} bytes",
                        audio.opus_data.len()
                    );
                    largest_opus = largest_opus.max(audio.opus_data.len());
                }
                other => panic!("expected Audio, got {other:?}"),
            }
        }
        // The input really drives the encoder to the cap, so the test exercises it.
        assert!(largest_opus > 900, "largest opus payload was only {largest_opus} bytes");
    }

    #[test]
    fn udp_frame_respects_opus_cap() {
        let (mut client, mut server) = stereo_max_bitrate_pair();
        let pcm = loud_noise(FRAME_SAMPLES_20MS * 2);
        for frame_number in 0..20 {
            let packet = client.encode_audio_frame(&pcm, 0, frame_number, false).unwrap();
            assert!(packet.len() <= MAX_UDP_PACKET_SIZE, "datagram of {} bytes", packet.len());
            match server.decode_packet_raw(&packet).unwrap() {
                RawVoiceEvent::Audio { opus_data, .. } => assert!(opus_data.len() <= MAX_OPUS_PAYLOAD),
                other => panic!("expected Audio, got {other:?}"),
            }
        }
    }

    #[test]
    fn tunnel_decode_parses_plaintext_and_leaves_crypt_state_untouched() {
        let (mut client, server) = session_pair(Some(&modern_server_version()));
        let payload = tunnel_payload_of(&mut client, &sine_wave_i16(FRAME_SAMPLES_20MS), 4, true);
        let iv = server.crypt_state().encrypt_iv();
        let counters = |s: &VoiceSession| {
            (s.crypt_state().good(), s.crypt_state().late(), s.crypt_state().lost(), s.crypt_state().resync())
        };
        let before = counters(&server);

        match server.decode_tunnel_packet_raw(&payload).unwrap() {
            RawVoiceEvent::Audio { frame_number, context, opus_data, is_terminator, .. } => {
                assert_eq!(frame_number, 4);
                assert_eq!(context, 0);
                assert!(!opus_data.is_empty());
                assert!(is_terminator);
            }
            other => panic!("expected Audio, got {other:?}"),
        }
        assert_eq!(server.crypt_state().encrypt_iv(), iv);
        assert_eq!(counters(&server), before);

        let ping = udp::encode(&udp::UdpMessage::Ping(mumble_proto::udp::Ping { timestamp: 99, ..Default::default() }));
        assert_eq!(server.decode_tunnel_packet_raw(&ping).unwrap(), RawVoiceEvent::Ping { timestamp: 99 });
    }

    #[test]
    fn tunnel_decode_rejects_short_and_empty_audio() {
        let (_client, server) = session_pair(Some(&modern_server_version()));
        for short in [&[][..], &[0][..], &[1][..]] {
            assert!(matches!(server.decode_tunnel_packet_raw(short), Err(VoiceSessionError::UnrecognizedPacket)));
        }

        let empty_audio =
            udp::encode(&udp::UdpMessage::Audio(mumble_proto::udp::Audio { frame_number: 3, ..Default::default() }));
        assert!(empty_audio.len() > 1);
        assert!(matches!(server.decode_tunnel_packet_raw(&empty_audio), Err(VoiceSessionError::UnrecognizedPacket)));
        // The UDP decoders keep accepting what they accepted before (the stricter rule is tunnel-only).
        assert!(matches!(server.parse_plaintext(&empty_audio), Ok(RawVoiceEvent::Audio { .. })));
    }

    #[test]
    fn tunnel_decode_of_one_encrypted_vector_fails() {
        // Proves only that this one encrypted packet is rejected; an encrypted packet cannot be told
        // apart from plaintext in general (see the module docs), so the transport picks the decoder.
        let (mut client, server) = session_pair(Some(&modern_server_version()));
        let packet = client.encode_audio_frame(&sine_wave_i16(FRAME_SAMPLES_20MS), 0, 1, false).unwrap();
        assert!(server.decode_tunnel_packet_raw(&packet).is_err());
    }

    #[test]
    fn tunnel_round_trip_decodes_pcm() {
        let (mut client, mut server) = session_pair(Some(&modern_server_version()));
        let payload = tunnel_payload_of(&mut client, &sine_wave_i16(FRAME_SAMPLES_20MS), 8, false);
        match server.decode_tunnel_packet(&payload).unwrap() {
            VoiceEvent::Audio { frame_number, pcm, is_terminator, .. } => {
                assert_eq!(frame_number, 8);
                assert_eq!(pcm.len(), FRAME_SAMPLES_20MS);
                assert!(!is_terminator);
            }
            other => panic!("expected Audio, got {other:?}"),
        }
        let ping = udp::encode(&udp::UdpMessage::Ping(mumble_proto::udp::Ping { timestamp: 5, ..Default::default() }));
        assert_eq!(server.decode_tunnel_packet(&ping).unwrap(), VoiceEvent::Ping { timestamp: 5 });
    }

    #[test]
    fn a_large_tunnel_frame_leaves_no_residue_in_the_next_one() {
        let (mut client, server) = session_pair(Some(&modern_server_version()));
        let big = tunnel_payload_of(&mut client, &loud_noise(FRAME_SAMPLES_20MS), 1, false);
        let small = tunnel_payload_of(&mut client, &[0i16; FRAME_SAMPLES_20MS], 2, true);
        assert!(small.len() < big.len());
        match server.decode_tunnel_packet_raw(&small).unwrap() {
            RawVoiceEvent::Audio { opus_data, frame_number, .. } => {
                assert_eq!(frame_number, 2);
                assert_eq!(codec::packet_samples(&opus_data, codec::SAMPLE_RATE).unwrap(), FRAME_SAMPLES_20MS as u32);
            }
            other => panic!("expected Audio, got {other:?}"),
        }
    }

    #[test]
    fn encode_tunnel_ping_into_matches_udp_encode() {
        let (client, mut server) = session_pair(Some(&modern_server_version()));
        let before = client.crypt_state().encrypt_iv();
        let mut out = BytesMut::from(&b"prefix"[..]);
        client.encode_tunnel_ping_into(77, &mut out).unwrap();
        let expected =
            udp::encode(&udp::UdpMessage::Ping(mumble_proto::udp::Ping { timestamp: 77, ..Default::default() }));
        assert_eq!(&out[..6], b"prefix");
        assert_eq!(&out[6..], &expected[..]);
        assert_eq!(client.crypt_state().encrypt_iv(), before);
        assert_eq!(server.decode_tunnel_packet(&out[6..]).unwrap(), VoiceEvent::Ping { timestamp: 77 });

        let (legacy, _server) = session_pair(Some(&ancient_server_version()));
        let mut out = BytesMut::from(&b"prefix"[..]);
        let err = legacy.encode_tunnel_ping_into(77, &mut out).unwrap_err();
        assert!(matches!(err, VoiceSessionError::LegacySendingNotSupported));
        assert_eq!(&out[..], b"prefix");
    }

    #[test]
    fn a_tunnelled_ping_is_never_shorter_than_murmur_accepts() {
        let (client, _server) = session_pair(Some(&modern_server_version()));
        let mut out = BytesMut::new();
        client.encode_tunnel_ping_into(0, &mut out).unwrap();
        assert!(out.len() >= 2, "Murmur drops tunnelled messages under 2 bytes: {out:?}");
        let expected =
            udp::encode(&udp::UdpMessage::Ping(mumble_proto::udp::Ping { timestamp: 1, ..Default::default() }));
        assert_eq!(&out[..], &expected[..]);
    }

    fn secs(start: Instant, ms: u64) -> Instant {
        start + Duration::from_millis(ms)
    }

    #[test]
    fn resync_waits_for_five_quiet_seconds() {
        let start = Instant::now();
        let mut rule = ResyncRule::new(start);
        assert!(!rule.on_decrypt_failure(secs(start, 1_000)));
        assert!(!rule.on_decrypt_failure(secs(start, 5_000)));
        assert!(rule.on_decrypt_failure(secs(start, 5_001)));
    }

    #[test]
    fn resync_requests_are_more_than_five_seconds_apart() {
        let start = Instant::now();
        let mut rule = ResyncRule::new(start);
        assert!(rule.on_decrypt_failure(secs(start, 10_000)));
        assert!(!rule.on_decrypt_failure(secs(start, 12_000)));
        assert!(!rule.on_decrypt_failure(secs(start, 15_000)));
        assert!(rule.on_decrypt_failure(secs(start, 15_001)));
    }

    #[test]
    fn a_decrypted_datagram_postpones_the_resync() {
        let start = Instant::now();
        let mut rule = ResyncRule::new(start);
        rule.on_decrypted(secs(start, 9_000));
        assert!(!rule.on_decrypt_failure(secs(start, 10_000)));
        assert!(!rule.on_decrypt_failure(secs(start, 14_000)));
        assert!(rule.on_decrypt_failure(secs(start, 14_001)));
    }

    #[test]
    fn resync_rule_observe_datagram_follows_the_contract() {
        let start = Instant::now();
        let ok: Result<(), VoiceSessionError> = Ok(());
        let unrecognized: Result<(), VoiceSessionError> = Err(VoiceSessionError::UnrecognizedPacket);
        let rejected: Result<(), VoiceSessionError> = Err(VoiceSessionError::Decrypt(DecryptError::Rejected));
        let too_short: Result<(), VoiceSessionError> = Err(VoiceSessionError::Decrypt(DecryptError::TooShort));
        let too_long: Result<(), VoiceSessionError> = Err(VoiceSessionError::Decrypt(DecryptError::TooLong));

        // A datagram that decrypted, decoded or not, postpones the request: the failure at 10 s is not yet due.
        for decrypted in [&ok, &unrecognized] {
            let mut rule = ResyncRule::new(start);
            assert!(!rule.observe_datagram(decrypted, secs(start, 9_000)));
            assert!(!rule.observe_datagram(&rejected, secs(start, 10_000)));
            assert!(rule.observe_datagram(&rejected, secs(start, 14_001)));
        }

        // A rejected datagram is a failure: due after five quiet seconds, once per five seconds.
        let mut rule = ResyncRule::new(start);
        assert!(!rule.observe_datagram(&rejected, secs(start, 5_000)));
        assert!(rule.observe_datagram(&rejected, secs(start, 5_001)));
        assert!(!rule.observe_datagram(&rejected, secs(start, 6_000)));

        // Dropped before decryption: neither a failure nor good. They never request, and they do not postpone one.
        for dropped in [&too_short, &too_long] {
            let mut rule = ResyncRule::new(start);
            assert!(!rule.observe_datagram(dropped, secs(start, 9_000)));
            assert!(!rule.observe_datagram(dropped, secs(start, 20_000)));
            assert!(rule.observe_datagram(&rejected, secs(start, 20_001)));
        }
    }

    /// Something like a sung vowel, which libopus takes for speech: harmonics of 150 Hz, from the sample `from` on.
    fn vowel(from: usize, samples: usize) -> Vec<i16> {
        let at = |i: usize, harmonic: f32| {
            (std::f32::consts::TAU * 150.0 * harmonic * i as f32 / codec::SAMPLE_RATE as f32).sin() / harmonic
        };
        (from..from + samples).map(|i| ((1..=12).map(|k| at(i, k as f32)).sum::<f32>() * 5000.0) as i16).collect()
    }

    /// Twenty packets of 20 ms, silent up to the tenth, where a vowel begins.
    fn onset_at_packet_ten(fec: InbandFec) -> Vec<BytesMut> {
        let (mut client, _server) = twin_senders(1, 40_000);
        client.set_encoder_loss_protection(fec, 5).unwrap();
        (0..20)
            .map(|packet| {
                let pcm =
                    if packet < 10 { vec![0; FRAME_SAMPLES] } else { vowel(packet * FRAME_SAMPLES, FRAME_SAMPLES) };
                tunnel_payload_of(&mut client, &pcm, packet as u64 * 2, packet == 19)
            })
            .collect()
    }

    /// Decodes the packets with these numbers, and returns for each what was filled in before it and its own sound.
    fn receive(packets: &[BytesMut], arrive: &[usize]) -> Vec<(Vec<i16>, Vec<i16>)> {
        let (_client, mut server) = session_pair(Some(&modern_server_version()));
        server.set_loss_concealment(LossConcealment::On);
        arrive
            .iter()
            .map(|&packet| {
                let mut pcm = Vec::new();
                match server.decode_tunnel_packet_into(&packets[packet], &mut pcm).unwrap() {
                    DecodedVoice::Audio { concealed_len, pcm_len, .. } => {
                        let own = pcm.split_off(concealed_len);
                        assert_eq!(own.len(), pcm_len);
                        (pcm, own)
                    }
                    other => panic!("{other:?}"),
                }
            })
            .collect()
    }

    #[test]
    fn a_lost_packet_is_recovered_from_the_copy_in_the_next_one() {
        let without_ten: Vec<usize> = (0..20).filter(|&packet| packet != 10).collect();
        let onset = |fec| {
            let received = receive(&onset_at_packet_ten(fec), &without_ten);
            assert!(received
                .iter()
                .enumerate()
                .all(|(i, (filled, _))| filled.len() == if i == 10 { FRAME_SAMPLES } else { 0 }));
            channel_energy(&received[10].0, 0)
        };
        let (made_up, recovered) = (onset(InbandFec::Off), onset(InbandFec::On));
        assert!(recovered > 1e6 && recovered > 100.0 * made_up, "{recovered} {made_up}");
    }

    #[test]
    fn only_what_can_be_a_loss_is_filled_in() {
        let packets = onset_at_packet_ten(InbandFec::On);
        let filled = |arrive: &[usize]| -> Vec<usize> {
            receive(&packets, arrive).iter().map(|(filled, _)| filled.len() / SAMPLES_PER_FRAME).collect()
        };
        assert_eq!(filled(&[5, 6]), [0, 0], "someone who was speaking already");
        assert_eq!(filled(&[0, 7, 15]), [0, 12, 0], "up to 120 ms");
        assert_eq!(filled(&[0, 2, 1, 3]), [0, 2, 0, 0], "overtaken");
        assert_eq!(filled(&[0, 0, 1]), [0, 0, 0], "twice");
        assert_eq!(filled(&[19, 0, 1]), [0, 0, 0], "numbers that begin anew");

        let (mut client, mut server) = session_pair(Some(&modern_server_version()));
        server.set_loss_concealment(LossConcealment::On);
        let mut pcm = Vec::new();
        for (number, terminator) in [(0, true), (4, false), (u64::MAX, false), (3, false)] {
            let payload = tunnel_payload_of(&mut client, &vowel(0, FRAME_SAMPLES), number, terminator);
            let decoded = server.decode_tunnel_packet_into(&payload, &mut pcm).unwrap();
            assert!(matches!(decoded, DecodedVoice::Audio { concealed_len: 0, .. }), "after the end, and at the limit");
        }
    }

    #[test]
    fn nothing_is_filled_in_unless_asked_for() {
        let packets = onset_at_packet_ten(InbandFec::On);
        let (_client, mut server) = session_pair(Some(&modern_server_version()));
        assert_eq!(server.loss_concealment(), LossConcealment::Off);
        let mut pcm = Vec::new();
        for packet in [0, 2] {
            server.decode_tunnel_packet_into(&packets[packet], &mut pcm).unwrap();
        }
        assert_eq!(pcm.len(), 2 * FRAME_SAMPLES);

        server.set_loss_concealment(LossConcealment::On);
        match server.decode_tunnel_packet(&packets[4]).unwrap() {
            VoiceEvent::Audio { pcm, .. } => {
                assert_eq!(pcm.len(), FRAME_SAMPLES, "the owned event is the packet alone")
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn what_was_said_goes_on_when_nothing_arrives_and_fades() {
        let packets = onset_at_packet_ten(InbandFec::Off);
        for channels in [Channels::Mono, Channels::Stereo] {
            let (_client, mut server) = session_pair(Some(&modern_server_version()));
            server.set_decode_channels(channels);
            let mut pcm = Vec::new();
            assert_eq!(server.conceal_into(0, SAMPLES_PER_FRAME, &mut pcm).unwrap(), 0, "a sender never heard");
            assert_eq!(server.decoder_count(), 0);
            for packet in &packets[..15] {
                server.decode_tunnel_packet_into(packet, &mut pcm).unwrap();
            }
            let energies: Vec<f64> = (0..30)
                .map(|_| {
                    pcm.clear();
                    let appended = server.conceal_into(0, SAMPLES_PER_FRAME, &mut pcm).unwrap();
                    assert_eq!((appended, pcm.len()), (SAMPLES_PER_FRAME * channels.count(), appended));
                    channel_energy(&pcm, 0)
                })
                .collect();
            assert!(energies[0] > 1e6 && energies[29] < energies[0] / 1000.0, "{energies:?}");
            assert!(server.conceal_into(0, 100, &mut pcm).is_err());
            server.set_loss_concealment(LossConcealment::On);
            let mut filled = |packet: usize| match server.decode_tunnel_packet_into(&packets[packet], &mut pcm).unwrap()
            {
                DecodedVoice::Audio { concealed_len, .. } => concealed_len / channels.count() / SAMPLES_PER_FRAME,
                other => panic!("{other:?}"),
            };
            assert_eq!(filled(16), 0, "what was made up stands for the packet that is missing");
            assert_eq!(filled(18), 2, "but not for the next one");
            assert_eq!(
                server.conceal_into(0, 1_000_000, &mut pcm).unwrap(),
                MAX_FRAME_SAMPLES_PER_CHANNEL * channels.count()
            );
        }
    }
}
