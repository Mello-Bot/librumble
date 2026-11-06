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
//! Carried forward as an open question since STEP_3 → STEP_5 → STEP_6 → STEP_8: `classify_crypt_setup`
//! resolves it, confirmed against **both** sides' real upstream handlers (not just the client's), since
//! understanding what the server does with the shapes a client itself sends was necessary to get this
//! right: `mumble/src/mumble/Messages.cpp:1075-1099` (`MainWindow::msgCryptSetup`, client-received) and
//! `mumble/src/murmur/Messages.cpp:2116-2133` (`Server::msgCryptSetup`, server-received — read to
//! understand the symmetric request/reply shapes a client itself must be able to *send*).

use std::collections::hash_map::Entry;
use std::collections::HashMap;

use bytes::Bytes;
use mumble_crypto::{KEY_SIZE, NONCE_SIZE};

use crate::codec::{self, Bitrate, Decoder, Encoder, OpusError, Preset};
use crate::handshake;
use crate::udp;
use crate::voice_crypto::{DecryptError, EncryptError, VoiceCryptState};

/// Opus's maximum frame duration (120ms) at Mumble's fixed 48kHz mono sample rate — sized generously
/// so decode buffers never truncate a legitimately large frame, not a tuned/typical value (Mumble
/// itself typically uses 10-60ms frames).
const MAX_OPUS_FRAME_SAMPLES: usize = (codec::SAMPLE_RATE as usize / 1000) * 120;
/// A generous upper bound for one encoded Opus frame's byte size — Mumble's actual frames are far
/// smaller (tens to low hundreds of bytes) but this avoids the encoder ever truncating output.
const MAX_OPUS_PACKET_BYTES: usize = 4000;

/// §5.1's two UDP wire formats, resolved once per session (see module docs for why not per-packet).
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

/// Decides `WireFormat` from the server's negotiated version the same way upstream's real client does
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
    match server_version.and_then(|v| v.version_v2) {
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

/// Classifies a decoded `CryptSetup` message into one of §6.1 point 4's three shapes. Mirrors
/// upstream's exact `if (has_key && has_client_nonce && has_server_nonce) ... else if (has_server_nonce)
/// ... else` structure (`Messages.cpp:1082-1098`) rather than pattern-matching on `(key, client_nonce,
/// server_nonce)` tuples directly, since the real condition's second branch does *not* require
/// `client_nonce` to be absent — only that the first branch didn't already match.
pub fn classify_crypt_setup(
    msg: &mumble_proto::tcp::CryptSetup,
) -> Result<CryptSetupUpdate, CryptSetupFieldLengthError> {
    if let (Some(key), Some(client_nonce), Some(server_nonce)) = (&msg.key, &msg.client_nonce, &msg.server_nonce) {
        return Ok(CryptSetupUpdate::InitialKeyExchange {
            key: fixed_bytes("key", key)?,
            client_nonce: fixed_bytes("client_nonce", client_nonce)?,
            server_nonce: fixed_bytes("server_nonce", server_nonce)?,
        });
    }
    if let Some(server_nonce) = &msg.server_nonce {
        return Ok(CryptSetupUpdate::ServerInitiatedDecryptIvResync {
            server_nonce: fixed_bytes("server_nonce", server_nonce)?,
        });
    }
    Ok(CryptSetupUpdate::UnexpectedShape)
}

/// Builds the empty client-initiated resync-*request* shape (§6.1 point 4's third shape, in its
/// *sent* form): after repeated UDP decrypt failures, a client asks the server to resend its key
/// material by sending a `CryptSetup` with nothing set at all
/// (`mumble/src/murmur/Messages.cpp:2122-2126` confirms the server's reply behavior when it receives
/// exactly this: `!msg.has_client_nonce()` → treat as a request, reply with `server_nonce`). **When**
/// to send this — a failure-count/cooldown policy (upstream's real client: 5 failed decrypts within
/// 5s of the last request) — is deliberately left to the caller, consistent with this crate's existing
/// precedent of not baking timer-driven policy into the library itself (`ping.rs`'s own deferred
/// driver loop, for the identical reason).
pub fn build_resync_request() -> mumble_proto::tcp::CryptSetup {
    mumble_proto::tcp::CryptSetup::default()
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

/// One received voice-channel event, after OCB2 decryption and full wire-format dispatch.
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
        /// Decoded mono PCM, `i16`-interleaved (there is only one channel, so "interleaved" is
        /// vacuous, but matches `codec::Decoder::decode_i16`'s signature).
        pcm: Vec<i16>,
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

/// A client-side voice pipeline: one OCB2 crypto session (`voice_crypto::VoiceCryptState`), this
/// client's own Opus encoder, and one Opus decoder per remote sender (`sender_session`) — decoder
/// state (packet-loss-concealment continuity) must not be shared across independent senders' audio
/// streams, unlike the crypto session, which is single, shared with the server on both directions.
pub struct VoiceSession {
    crypt: VoiceCryptState,
    encoder: Encoder,
    decoders: HashMap<u32, Decoder>,
    format: WireFormat,
    /// Reused decode target for [`Self::decode_opus_payload`], sized once to
    /// [`MAX_OPUS_FRAME_SAMPLES`] and never shrunk — avoids re-zeroing that (worst-case, rarely-hit)
    /// upper bound on every incoming voice packet (50-100/s per active speaker) just to decode a
    /// typically much shorter real frame into it. The decoded PCM handed back to the caller is still a
    /// fresh, exactly-sized copy (it outlives this call, stored in the caller's jitter buffer) — this
    /// buffer only avoids redundant zero-initialization of the scratch space, not the final allocation.
    opus_decode_scratch: Vec<i16>,
    /// Same reasoning as `opus_decode_scratch`, for [`Self::encode_audio_frame`]'s Opus-encode target
    /// ([`MAX_OPUS_PACKET_BYTES`]).
    opus_encode_scratch: Vec<u8>,
}

impl VoiceSession {
    /// Builds a new session from the handshake's initial `CryptSetup` (§6.1 point 4, shape 1) and the
    /// server's `Version` (`handshake::HandshakeOutcome::server_version`, used only to pick
    /// `WireFormat` — see the module docs). `encoder` is this client's own outgoing Opus encoder,
    /// already configured by the caller (channel count, preset, bitrate — `rumble`'s concern, not
    /// this library's).
    pub fn new(
        crypt_setup: &mumble_proto::tcp::CryptSetup,
        server_version: Option<&mumble_proto::tcp::Version>,
        encoder: Encoder,
    ) -> Result<Self, VoiceSessionError> {
        match classify_crypt_setup(crypt_setup)? {
            CryptSetupUpdate::InitialKeyExchange { key, client_nonce, server_nonce } => Ok(Self {
                crypt: VoiceCryptState::new(&key, client_nonce, server_nonce),
                encoder,
                decoders: HashMap::new(),
                format: wire_format_for(server_version),
                opus_decode_scratch: vec![0i16; MAX_OPUS_FRAME_SAMPLES],
                opus_encode_scratch: vec![0u8; MAX_OPUS_PACKET_BYTES],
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
    pub fn apply_crypt_setup_update(
        &mut self,
        msg: &mumble_proto::tcp::CryptSetup,
    ) -> Result<CryptSetupUpdate, VoiceSessionError> {
        let update = classify_crypt_setup(msg)?;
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

    /// Encodes `pcm` (mono, `Encoder::channels()`-interleaved) as one outgoing Opus/`Audio` frame and
    /// OCB2-encrypts it, ready to send as a UDP datagram or a TCP `UDPTunnel` payload (identical bytes
    /// either way, §5.1 — the caller decides which transport and, in the tunnel case, wraps this in a
    /// `Message::UdpTunnel`/`MessageType::UdpTunnel` frame via `Connection::send_raw`... actually via
    /// the raw `tcp`/`message` layer, since `UdpTunnel`'s payload is these exact bytes verbatim, not a
    /// `prost::Message` — see `message::Message::UdpTunnel`'s docs).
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
        if self.format != WireFormat::Protobuf {
            return Err(VoiceSessionError::LegacySendingNotSupported);
        }

        self.opus_encode_scratch.resize(MAX_OPUS_PACKET_BYTES, 0);
        let len = self.encoder.encode_i16(pcm, &mut self.opus_encode_scratch)?;

        let audio = mumble_proto::udp::Audio {
            header: Some(mumble_proto::udp::audio::Header::Target(target)),
            frame_number,
            opus_data: self.opus_encode_scratch[..len].to_vec(),
            is_terminator,
            ..Default::default()
        };
        let plaintext = udp::encode(&udp::UdpMessage::Audio(audio));
        Ok(self.crypt.encrypt(&plaintext)?.into())
    }

    /// Encodes+encrypts one outgoing UDP-protobuf `Ping` (§6.1 point 6 — sent alongside, not instead
    /// of, the TCP `Ping` `Connection::send_ping` already covers).
    pub fn encode_ping(&mut self, timestamp: u64) -> Result<Bytes, VoiceSessionError> {
        let plaintext =
            udp::encode(&udp::UdpMessage::Ping(mumble_proto::udp::Ping { timestamp, ..Default::default() }));
        Ok(self.crypt.encrypt(&plaintext)?.into())
    }

    /// Decrypts one incoming UDP-format packet (from a real socket, or an unwrapped
    /// `Message::UdpTunnel` payload — identical bytes either way, §5.1) and dispatches it.
    pub fn decode_packet(&mut self, packet: &[u8]) -> Result<VoiceEvent, VoiceSessionError> {
        let plaintext = self.crypt.decrypt(packet)?;
        self.decode_plaintext(&plaintext)
    }

    fn decode_plaintext(&mut self, plaintext: &[u8]) -> Result<VoiceEvent, VoiceSessionError> {
        // Upstream's own carve-out (`MumbleProtocol.cpp:614-624`): a protobuf-tagged Ping is
        // recognized regardless of the negotiated mode, since ping probing can arrive in the new
        // format even before/around version negotiation settling.
        if plaintext.first() == Some(&(udp::UdpMessageType::Ping as u8)) {
            if let Ok(udp::UdpMessage::Ping(ping)) = udp::decode(plaintext) {
                return Ok(VoiceEvent::Ping { timestamp: ping.timestamp });
            }
        }

        match self.format {
            WireFormat::Protobuf => match udp::decode(plaintext) {
                Ok(udp::UdpMessage::Ping(ping)) => Ok(VoiceEvent::Ping { timestamp: ping.timestamp }),
                Ok(udp::UdpMessage::Audio(audio)) => self.decode_protobuf_audio(audio),
                Err(_) => Err(VoiceSessionError::UnrecognizedPacket),
            },
            WireFormat::Legacy => self.decode_legacy_format(plaintext),
        }
    }

    fn decode_protobuf_audio(&mut self, audio: mumble_proto::udp::Audio) -> Result<VoiceEvent, VoiceSessionError> {
        let context = match audio.header {
            Some(mumble_proto::udp::audio::Header::Context(c)) => c,
            // A server shouldn't send `Target` (that's the client->server direction's field), but
            // degrade gracefully rather than discarding an otherwise-decodable frame over it.
            Some(mumble_proto::udp::audio::Header::Target(t)) => t,
            None => 0,
        };
        let pcm = self.decode_opus_payload(audio.sender_session, &audio.opus_data)?;
        Ok(VoiceEvent::Audio {
            sender_session: audio.sender_session,
            frame_number: audio.frame_number,
            context,
            pcm,
            is_terminator: audio.is_terminator,
        })
    }

    #[cfg(feature = "legacy-udp")]
    fn decode_legacy_format(&mut self, plaintext: &[u8]) -> Result<VoiceEvent, VoiceSessionError> {
        if let Some(legacy_ping) = udp::legacy::parse_legacy_ping(plaintext) {
            let timestamp = match legacy_ping {
                udp::legacy::LegacyPing::Short { timestamp, .. } | udp::legacy::LegacyPing::Full { timestamp, .. } => {
                    timestamp
                }
            };
            return Ok(VoiceEvent::Ping { timestamp });
        }

        let (header, mut reader) =
            udp::legacy::parse_legacy_voice_header(plaintext).map_err(|_| VoiceSessionError::UnrecognizedPacket)?;
        let sender_session = header.sender_session as u32;

        match header.codec {
            udp::legacy::LegacyVoiceCodec::Opus => {
                let (payload, is_last_frame) =
                    udp::legacy::parse_opus_frame(&mut reader).map_err(|_| VoiceSessionError::UnrecognizedPacket)?;
                let pcm = self.decode_opus_payload(sender_session, &payload)?;
                Ok(VoiceEvent::Audio {
                    sender_session,
                    frame_number: header.frame_number,
                    context: header.target_or_context as u32,
                    pcm,
                    is_terminator: is_last_frame,
                })
            }
            other => Ok(VoiceEvent::UnsupportedLegacyCodec {
                sender_session,
                frame_number: header.frame_number,
                codec: other,
            }),
        }
    }

    #[cfg(not(feature = "legacy-udp"))]
    fn decode_legacy_format(&mut self, _plaintext: &[u8]) -> Result<VoiceEvent, VoiceSessionError> {
        Err(VoiceSessionError::UnrecognizedPacket)
    }

    /// Lazily creates (mono — Mumble voice is always single-channel, independent of what channel
    /// count this session's own *encoder* uses for outgoing audio) and reuses one `Decoder` per
    /// `sender_session`, then decodes `opus_data` through it.
    fn decode_opus_payload(&mut self, sender_session: u32, opus_data: &[u8]) -> Result<Vec<i16>, VoiceSessionError> {
        let decoder = match self.decoders.entry(sender_session) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(Decoder::new(1, codec::SAMPLE_RATE)?),
        };

        self.opus_decode_scratch.resize(MAX_OPUS_FRAME_SAMPLES, 0);
        let samples = decoder.decode_i16(opus_data, &mut self.opus_decode_scratch, false)?;
        Ok(self.opus_decode_scratch[..samples].to_vec())
    }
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

    fn initial_key_exchange_message() -> mumble_proto::tcp::CryptSetup {
        let (key, client_nonce, server_nonce) = key_and_nonces();
        mumble_proto::tcp::CryptSetup {
            key: Some(key.to_vec()),
            client_nonce: Some(client_nonce.to_vec()),
            server_nonce: Some(server_nonce.to_vec()),
        }
    }

    fn mono_encoder() -> Encoder {
        Encoder::new(1, codec::SAMPLE_RATE, codec::Preset::Voip).unwrap()
    }

    /// A connected client+server pair of `VoiceSession`s sharing one `CryptSetup`'s key material, with
    /// encrypt/decrypt nonces cross-wired the same way `voice_crypto::tests::pair` does (client's
    /// encrypt nonce is the server's decrypt nonce, and vice versa).
    fn session_pair(server_version: Option<&mumble_proto::tcp::Version>) -> (VoiceSession, VoiceSession) {
        let (key, client_nonce, server_nonce) = key_and_nonces();
        let client_crypt_setup = mumble_proto::tcp::CryptSetup {
            key: Some(key.to_vec()),
            client_nonce: Some(client_nonce.to_vec()),
            server_nonce: Some(server_nonce.to_vec()),
        };
        let server_crypt_setup = mumble_proto::tcp::CryptSetup {
            key: Some(key.to_vec()),
            client_nonce: Some(server_nonce.to_vec()),
            server_nonce: Some(client_nonce.to_vec()),
        };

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

    #[test]
    fn classify_crypt_setup_recognizes_all_three_shapes() {
        let (key, client_nonce, server_nonce) = key_and_nonces();

        assert_eq!(
            classify_crypt_setup(&initial_key_exchange_message()).unwrap(),
            CryptSetupUpdate::InitialKeyExchange { key, client_nonce, server_nonce }
        );

        let resync = mumble_proto::tcp::CryptSetup { server_nonce: Some(server_nonce.to_vec()), ..Default::default() };
        assert_eq!(
            classify_crypt_setup(&resync).unwrap(),
            CryptSetupUpdate::ServerInitiatedDecryptIvResync { server_nonce }
        );

        assert_eq!(
            classify_crypt_setup(&mumble_proto::tcp::CryptSetup::default()).unwrap(),
            CryptSetupUpdate::UnexpectedShape
        );
    }

    #[test]
    fn classify_crypt_setup_rejects_a_wrong_length_field() {
        let bad = mumble_proto::tcp::CryptSetup { server_nonce: Some(vec![1, 2, 3]), ..Default::default() };
        let err = classify_crypt_setup(&bad).unwrap_err();
        assert_eq!(err, CryptSetupFieldLengthError { field: "server_nonce", expected: NONCE_SIZE, actual: 3 });
    }

    #[test]
    fn voice_session_new_rejects_a_non_initial_crypt_setup() {
        let resync = mumble_proto::tcp::CryptSetup { server_nonce: Some(vec![0u8; NONCE_SIZE]), ..Default::default() };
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
    fn apply_crypt_setup_update_resync_updates_the_crypt_state() {
        let (mut client, server) = session_pair(Some(&modern_server_version()));
        assert_eq!(client.crypt_state().resync(), 0);

        let new_server_nonce = server.crypt_state().encrypt_iv();
        let resync_msg =
            mumble_proto::tcp::CryptSetup { server_nonce: Some(new_server_nonce.to_vec()), ..Default::default() };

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
            VoiceEvent::Audio { sender_session, frame_number, context, pcm, is_terminator } => {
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
            let mut buf = vec![0u8; MAX_OPUS_PACKET_BYTES];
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
}
