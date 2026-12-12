//! Doc tests that pin the `#[non_exhaustive]` attribute of every public error enum (plan WP-L07, L7-1).
//!
//! Each enum has two doc tests. The `compile_fail` one matches every variant and has no wildcard arm, so it fails to
//! build from outside the crate exactly while the enum is `#[non_exhaustive]`: removing the attribute from one enum
//! makes that doc test build, and fail. The twin adds a wildcard arm under `deny(unreachable_patterns)`; it builds
//! only while the attribute is present and the variant list is complete, so a new variant also shows up here.

/// ```compile_fail,E0004
/// use mumble_client::connection::SendError;
///
/// fn classify(error: &SendError) -> u8 {
///     match error {
///         SendError::Rejected(..) => 0,
///         SendError::Failed(..) => 0,
///     }
/// }
/// ```
pub fn send_error_matched_without_a_wildcard() {}

/// ```
/// #![deny(unreachable_patterns)]
/// use mumble_client::connection::SendError;
///
/// fn classify(error: &SendError) -> u8 {
///     match error {
///         SendError::Rejected(..) => 0,
///         SendError::Failed(..) => 0,
///         _ => 1,
///     }
/// }
/// ```
pub fn send_error_matched_with_a_wildcard() {}

/// ```compile_fail,E0004
/// use mumble_client::message::MessageError;
///
/// fn classify(error: &MessageError) -> u8 {
///     match error {
///         MessageError::Framing(..) => 0,
///         MessageError::Decode(..) => 0,
///     }
/// }
/// ```
pub fn message_error_matched_without_a_wildcard() {}

/// ```
/// #![deny(unreachable_patterns)]
/// use mumble_client::message::MessageError;
///
/// fn classify(error: &MessageError) -> u8 {
///     match error {
///         MessageError::Framing(..) => 0,
///         MessageError::Decode(..) => 0,
///         _ => 1,
///     }
/// }
/// ```
pub fn message_error_matched_with_a_wildcard() {}

/// ```compile_fail,E0004
/// use mumble_client::tcp::FramingError;
///
/// fn classify(error: &FramingError) -> u8 {
///     match error {
///         FramingError::Io(..) => 0,
///         FramingError::PayloadTooLarge(..) => 0,
///     }
/// }
/// ```
pub fn framing_error_matched_without_a_wildcard() {}

/// ```
/// #![deny(unreachable_patterns)]
/// use mumble_client::tcp::FramingError;
///
/// fn classify(error: &FramingError) -> u8 {
///     match error {
///         FramingError::Io(..) => 0,
///         FramingError::PayloadTooLarge(..) => 0,
///         _ => 1,
///     }
/// }
/// ```
pub fn framing_error_matched_with_a_wildcard() {}

/// ```compile_fail,E0004
/// use mumble_client::handshake::HandshakeError;
///
/// fn classify(error: &HandshakeError) -> u8 {
///     match error {
///         HandshakeError::Message(..) => 0,
///         HandshakeError::Rejected(..) => 0,
///         HandshakeError::LimitExceeded(..) => 0,
///         HandshakeError::MissingSession => 0,
///     }
/// }
/// ```
pub fn handshake_error_matched_without_a_wildcard() {}

/// ```
/// #![deny(unreachable_patterns)]
/// use mumble_client::handshake::HandshakeError;
///
/// fn classify(error: &HandshakeError) -> u8 {
///     match error {
///         HandshakeError::Message(..) => 0,
///         HandshakeError::Rejected(..) => 0,
///         HandshakeError::LimitExceeded(..) => 0,
///         HandshakeError::MissingSession => 0,
///         _ => 1,
///     }
/// }
/// ```
pub fn handshake_error_matched_with_a_wildcard() {}

/// ```compile_fail,E0004
/// use mumble_client::handshake::RejectKind;
///
/// fn classify(kind: RejectKind) -> u8 {
///     match kind {
///         RejectKind::None => 0,
///         RejectKind::WrongVersion => 0,
///         RejectKind::InvalidUsername => 0,
///         RejectKind::WrongUserPassword => 0,
///         RejectKind::WrongServerPassword => 0,
///         RejectKind::UsernameInUse => 0,
///         RejectKind::ServerFull => 0,
///         RejectKind::NoCertificate => 0,
///         RejectKind::AuthenticatorFail => 0,
///         RejectKind::NoNewConnections => 0,
///         RejectKind::Unknown(..) => 0,
///     }
/// }
/// ```
pub fn reject_kind_matched_without_a_wildcard() {}

/// ```
/// #![deny(unreachable_patterns)]
/// use mumble_client::handshake::RejectKind;
///
/// fn classify(kind: RejectKind) -> u8 {
///     match kind {
///         RejectKind::None => 0,
///         RejectKind::WrongVersion => 0,
///         RejectKind::InvalidUsername => 0,
///         RejectKind::WrongUserPassword => 0,
///         RejectKind::WrongServerPassword => 0,
///         RejectKind::UsernameInUse => 0,
///         RejectKind::ServerFull => 0,
///         RejectKind::NoCertificate => 0,
///         RejectKind::AuthenticatorFail => 0,
///         RejectKind::NoNewConnections => 0,
///         RejectKind::Unknown(..) => 0,
///         _ => 1,
///     }
/// }
/// ```
pub fn reject_kind_matched_with_a_wildcard() {}

/// ```compile_fail,E0004
/// use mumble_client::voice::VoiceSessionError;
///
/// fn classify(error: &VoiceSessionError) -> u8 {
///     match error {
///         VoiceSessionError::Decrypt(..) => 0,
///         VoiceSessionError::Encrypt(..) => 0,
///         VoiceSessionError::Opus(..) => 0,
///         VoiceSessionError::CryptSetup(..) => 0,
///         VoiceSessionError::NotAnInitialKeyExchange => 0,
///         VoiceSessionError::UnrecognizedPacket => 0,
///         VoiceSessionError::LegacySendingNotSupported => 0,
///     }
/// }
/// ```
pub fn voice_session_error_matched_without_a_wildcard() {}

/// ```
/// #![deny(unreachable_patterns)]
/// use mumble_client::voice::VoiceSessionError;
///
/// fn classify(error: &VoiceSessionError) -> u8 {
///     match error {
///         VoiceSessionError::Decrypt(..) => 0,
///         VoiceSessionError::Encrypt(..) => 0,
///         VoiceSessionError::Opus(..) => 0,
///         VoiceSessionError::CryptSetup(..) => 0,
///         VoiceSessionError::NotAnInitialKeyExchange => 0,
///         VoiceSessionError::UnrecognizedPacket => 0,
///         VoiceSessionError::LegacySendingNotSupported => 0,
///         _ => 1,
///     }
/// }
/// ```
pub fn voice_session_error_matched_with_a_wildcard() {}

/// ```compile_fail,E0004
/// use mumble_client::voice_crypto::EncryptError;
///
/// fn classify(error: &EncryptError) -> u8 {
///     match error {
///         EncryptError::PlaintextTooLarge => 0,
///         EncryptError::EmptyPlaintext => 0,
///     }
/// }
/// ```
pub fn encrypt_error_matched_without_a_wildcard() {}

/// ```
/// #![deny(unreachable_patterns)]
/// use mumble_client::voice_crypto::EncryptError;
///
/// fn classify(error: &EncryptError) -> u8 {
///     match error {
///         EncryptError::PlaintextTooLarge => 0,
///         EncryptError::EmptyPlaintext => 0,
///         _ => 1,
///     }
/// }
/// ```
pub fn encrypt_error_matched_with_a_wildcard() {}

/// ```compile_fail,E0004
/// use mumble_client::voice_crypto::DecryptError;
///
/// fn classify(error: &DecryptError) -> u8 {
///     match error {
///         DecryptError::TooShort => 0,
///         DecryptError::Rejected => 0,
///         DecryptError::TooLong => 0,
///     }
/// }
/// ```
pub fn decrypt_error_matched_without_a_wildcard() {}

/// ```
/// #![deny(unreachable_patterns)]
/// use mumble_client::voice_crypto::DecryptError;
///
/// fn classify(error: &DecryptError) -> u8 {
///     match error {
///         DecryptError::TooShort => 0,
///         DecryptError::Rejected => 0,
///         DecryptError::TooLong => 0,
///         _ => 1,
///     }
/// }
/// ```
pub fn decrypt_error_matched_with_a_wildcard() {}

/// ```compile_fail,E0004
/// use mumble_client::udp::UdpDecodeError;
///
/// fn classify(error: &UdpDecodeError) -> u8 {
///     match error {
///         UdpDecodeError::Empty => 0,
///         UdpDecodeError::UnknownType(..) => 0,
///         UdpDecodeError::Decode(..) => 0,
///     }
/// }
/// ```
pub fn udp_decode_error_matched_without_a_wildcard() {}

/// ```
/// #![deny(unreachable_patterns)]
/// use mumble_client::udp::UdpDecodeError;
///
/// fn classify(error: &UdpDecodeError) -> u8 {
///     match error {
///         UdpDecodeError::Empty => 0,
///         UdpDecodeError::UnknownType(..) => 0,
///         UdpDecodeError::Decode(..) => 0,
///         _ => 1,
///     }
/// }
/// ```
pub fn udp_decode_error_matched_with_a_wildcard() {}

/// ```compile_fail,E0004
/// use mumble_client::codec::OpusError;
///
/// fn classify(error: &OpusError) -> u8 {
///     match error {
///         OpusError::Codec { .. } => 0,
///     }
/// }
/// ```
pub fn opus_error_matched_without_a_wildcard() {}

/// ```
/// #![deny(unreachable_patterns)]
/// use mumble_client::codec::OpusError;
///
/// fn classify(error: &OpusError) -> u8 {
///     match error {
///         OpusError::Codec { .. } => 0,
///         _ => 1,
///     }
/// }
/// ```
pub fn opus_error_matched_with_a_wildcard() {}

/// ```compile_fail,E0004
/// use mumble_client::codec::OpusErrorKind;
///
/// fn classify(error: &OpusErrorKind) -> u8 {
///     match error {
///         OpusErrorKind::BadArg => 0,
///         OpusErrorKind::BufferTooSmall => 0,
///         OpusErrorKind::InternalError => 0,
///         OpusErrorKind::InvalidPacket => 0,
///         OpusErrorKind::Unimplemented => 0,
///         OpusErrorKind::InvalidState => 0,
///         OpusErrorKind::AllocFail => 0,
///         OpusErrorKind::Unknown => 0,
///     }
/// }
/// ```
pub fn opus_error_kind_matched_without_a_wildcard() {}

/// ```
/// #![deny(unreachable_patterns)]
/// use mumble_client::codec::OpusErrorKind;
///
/// fn classify(error: &OpusErrorKind) -> u8 {
///     match error {
///         OpusErrorKind::BadArg => 0,
///         OpusErrorKind::BufferTooSmall => 0,
///         OpusErrorKind::InternalError => 0,
///         OpusErrorKind::InvalidPacket => 0,
///         OpusErrorKind::Unimplemented => 0,
///         OpusErrorKind::InvalidState => 0,
///         OpusErrorKind::AllocFail => 0,
///         OpusErrorKind::Unknown => 0,
///         _ => 1,
///     }
/// }
/// ```
pub fn opus_error_kind_matched_with_a_wildcard() {}

#[cfg(feature = "legacy-udp")]
/// ```compile_fail,E0004
/// use mumble_client::udp::legacy::LegacyVoiceError;
///
/// fn classify(error: &LegacyVoiceError) -> u8 {
///     match error {
///         LegacyVoiceError::Empty => 0,
///         LegacyVoiceError::UnknownType(..) => 0,
///         LegacyVoiceError::NotVoice => 0,
///         LegacyVoiceError::Varint(..) => 0,
///     }
/// }
/// ```
pub fn legacy_voice_error_matched_without_a_wildcard() {}

#[cfg(feature = "legacy-udp")]
/// ```
/// #![deny(unreachable_patterns)]
/// use mumble_client::udp::legacy::LegacyVoiceError;
///
/// fn classify(error: &LegacyVoiceError) -> u8 {
///     match error {
///         LegacyVoiceError::Empty => 0,
///         LegacyVoiceError::UnknownType(..) => 0,
///         LegacyVoiceError::NotVoice => 0,
///         LegacyVoiceError::Varint(..) => 0,
///         _ => 1,
///     }
/// }
/// ```
pub fn legacy_voice_error_matched_with_a_wildcard() {}

/// A struct literal of `HandshakeOutcome` does not build from outside the crate (the struct is `#[non_exhaustive]`);
/// `default()` and assignments do.
///
/// ```compile_fail,E0639
/// use mumble_client::handshake::HandshakeOutcome;
///
/// let outcome = HandshakeOutcome { session: 1, ..Default::default() };
/// ```
///
/// ```
/// use mumble_client::handshake::HandshakeOutcome;
///
/// let mut outcome = HandshakeOutcome::default();
/// outcome.session = 1;
/// assert_eq!(outcome.session, 1);
/// ```
pub fn handshake_outcome_is_built_by_assignment() {}
