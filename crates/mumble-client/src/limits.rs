//! Text and image size limits a Mumble server announces, and the checks an outgoing message has to pass.
//!
//! A server announces `message_length`, `image_message_length` and `allow_html` in `ServerConfig`, right
//! after `ServerSync` and again as a partial `ServerConfig` carrying only the changed field when an
//! administrator changes one live. [`ServerTextLimits`] holds the three values with the upstream client's
//! semantics: it starts at [`ServerTextLimits::CLIENT_DEFAULT`] and [`ServerTextLimits::apply_server_config`]
//! overwrites only the fields a `ServerConfig` carries.
//!
//! The checks mirror `Server::isTextAllowed` of the upstream server and **report only certain
//! rejections**: a message that passes a check may still be refused by the server (for example with
//! `PermissionDenied { type: TextTooLong }`), because replicating the server's HTML filtering would need an
//! XML parser. Whenever the outcome depends on that filtering, the check passes and the server decides.
//!
//! Lengths of text are counted in UTF-16 code units, as the server does (`QString::length`). A limit of
//! zero means unlimited. Texture sizes are counted in bytes.
//!
//! [`OutgoingMessage`] ties the checks to the wire messages: a connection runs
//! [`OutgoingMessage::check_limits`] against its tracked limits before it encodes a message.

use std::fmt;
use std::num::NonZeroU32;

use mumble_proto::tcp::ServerConfig;

/// A message exceeds a size limit and was refused locally, before anything was written.
///
/// Never fatal: the connection stays usable. Lengths of text are UTF-16 code units, as the server counts
/// them; texture lengths are bytes.
///
/// Non-exhaustive: a further server limit adds a variant without a breaking change, so a `match` needs a
/// wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LimitExceeded {
    /// The text is longer than `message_length` and carries no markup the server could shorten.
    TextTooLong {
        /// Length of the text in UTF-16 code units (after whitespace simplification in plain-text mode).
        length: usize,
        /// The announced limit.
        limit: u32,
    },
    /// The text is longer than `image_message_length`: the server always rejects it, markup or not.
    MessageTooLong {
        /// Length of the text in UTF-16 code units.
        length: usize,
        /// The announced limit.
        limit: u32,
    },
    /// A texture is larger than `image_message_length`.
    TextureTooLarge {
        /// Size of the texture in bytes.
        length: usize,
        /// The announced limit in bytes.
        limit: u32,
    },
    /// The encoded payload is larger than the protocol maximum of a frame.
    FrameTooLarge {
        /// Size of the encoded payload in bytes.
        length: usize,
    },
}

impl fmt::Display for LimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LimitExceeded::TextTooLong { length, limit } => {
                write!(f, "text message too long: {length} UTF-16 units, the server allows {limit}")
            }
            LimitExceeded::MessageTooLong { length, limit } => {
                write!(f, "message too long: {length} UTF-16 units, the server allows {limit} including images")
            }
            LimitExceeded::TextureTooLarge { length, limit } => {
                write!(f, "image too large: {length} bytes, the server allows {limit}")
            }
            LimitExceeded::FrameTooLarge { length } => {
                write!(f, "message too large for one frame: {length} bytes")
            }
        }
    }
}

impl std::error::Error for LimitExceeded {}

/// The text and image limits of a server, as tracked by an upstream client.
///
/// See the [module documentation](self) for the semantics. The type is `Copy`; its fields are private so
/// that further limits can be added without breaking callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerTextLimits {
    allow_html: bool,
    message_length: u32,
    image_message_length: u32,
}

impl ServerTextLimits {
    /// What the upstream client assumes until the server's `ServerConfig` arrives: HTML allowed, text
    /// messages up to 5000 and images up to 131072 UTF-16 units (`serverConnected` in the upstream client).
    pub const CLIENT_DEFAULT: Self = Self { allow_html: true, message_length: 5000, image_message_length: 131_072 };

    /// Overwrites the fields `config` carries and leaves the others untouched, so the full
    /// `ServerConfig` after `ServerSync` and every partial live update are handled alike.
    pub fn apply_server_config(&mut self, config: &ServerConfig) {
        if let Some(allow_html) = config.allow_html {
            self.allow_html = allow_html;
        }
        if let Some(message_length) = config.message_length {
            self.message_length = message_length;
        }
        if let Some(image_message_length) = config.image_message_length {
            self.image_message_length = image_message_length;
        }
    }

    /// Whether the server accepts HTML in text messages.
    pub fn allow_html(&self) -> bool {
        self.allow_html
    }

    /// Longest text message in UTF-16 code units, `None` when unlimited.
    pub fn message_length(&self) -> Option<NonZeroU32> {
        NonZeroU32::new(self.message_length)
    }

    /// Longest message including images (UTF-16 code units) and longest texture (bytes), `None` when
    /// unlimited.
    pub fn image_message_length(&self) -> Option<NonZeroU32> {
        NonZeroU32::new(self.image_message_length)
    }

    /// Checks a text (message, comment or channel description) against the limits.
    ///
    /// | Server state | Text | Result |
    /// | --- | --- | --- |
    /// | both limits 0 | any | accepted |
    /// | HTML allowed, image limit set | longer than the image limit | `MessageTooLong` |
    /// | HTML allowed | within the text limit, or no text limit | accepted |
    /// | HTML allowed | over the text limit, no `<` | `TextTooLong` |
    /// | HTML allowed | over the text limit, contains `<` | accepted (the server strips image data) |
    /// | plain text, no `<` | whitespace-simplified length over the text limit | `TextTooLong` |
    /// | plain text, contains `<` | any | accepted (the server filters the markup) |
    ///
    /// Whitespace simplification follows Qt's `QString::simplified`: leading and trailing whitespace is
    /// removed and each inner run collapses to one space. [`char::is_whitespace`] stands in for
    /// `QChar::isSpace`; both cover the same code points (the ASCII whitespace controls, U+0085, U+00A0,
    /// U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F and U+3000).
    ///
    /// # Errors
    ///
    /// [`LimitExceeded::MessageTooLong`] or [`LimitExceeded::TextTooLong`] as per the table.
    pub fn check_text(&self, text: &str) -> Result<(), LimitExceeded> {
        if self.message_length == 0 && self.image_message_length == 0 {
            return Ok(());
        }
        if self.allow_html {
            let length = utf16_len(text);
            if self.image_message_length != 0 && length > self.image_message_length as usize {
                return Err(LimitExceeded::MessageTooLong { length, limit: self.image_message_length });
            }
            if self.message_length == 0 || length <= self.message_length as usize || text.contains('<') {
                return Ok(());
            }
            return Err(LimitExceeded::TextTooLong { length, limit: self.message_length });
        }
        if self.message_length == 0 || text.contains('<') {
            return Ok(());
        }
        let length = simplified_utf16_len(text);
        if length > self.message_length as usize {
            return Err(LimitExceeded::TextTooLong { length, limit: self.message_length });
        }
        Ok(())
    }

    /// Checks a texture (avatar image) against the image limit, in bytes.
    ///
    /// # Errors
    ///
    /// [`LimitExceeded::TextureTooLarge`] when the image limit is set and `texture` is larger.
    pub fn check_texture(&self, texture: &[u8]) -> Result<(), LimitExceeded> {
        if self.image_message_length != 0 && texture.len() > self.image_message_length as usize {
            return Err(LimitExceeded::TextureTooLarge { length: texture.len(), limit: self.image_message_length });
        }
        Ok(())
    }
}

impl Default for ServerTextLimits {
    fn default() -> Self {
        Self::CLIENT_DEFAULT
    }
}

fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

/// UTF-16 length of `text` after Qt-style `simplified()`, computed without allocating.
fn simplified_utf16_len(text: &str) -> usize {
    let mut total = 0;
    for (index, word) in text.split_whitespace().enumerate() {
        if index > 0 {
            total += 1;
        }
        total += utf16_len(word);
    }
    total
}

/// A message a connection can send. The connection runs [`check_limits`](Self::check_limits) against the
/// limits it tracks before it encodes the message; an `Err` means nothing is written.
///
/// Implemented for every `mumble_proto::tcp` message. Only the messages that carry user text override
/// the check: `TextMessage` (message), `UserState` (comment, texture) and `ChannelState` (description).
/// The trait is not sealed: a caller may implement it for its own prost message.
pub trait OutgoingMessage: prost::Message {
    /// Checks the message against the server's limits.
    ///
    /// # Errors
    ///
    /// The [`LimitExceeded`] variant naming the limit the message breaks. The default accepts everything.
    fn check_limits(&self, _limits: &ServerTextLimits) -> Result<(), LimitExceeded> {
        Ok(())
    }
}

macro_rules! unlimited_messages {
    ($($message:ident),* $(,)?) => {
        $(impl OutgoingMessage for mumble_proto::tcp::$message {})*
    };
}

unlimited_messages!(
    Version,
    UdpTunnel,
    Authenticate,
    Ping,
    Reject,
    ServerSync,
    ChannelRemove,
    UserRemove,
    BanList,
    PermissionDenied,
    Acl,
    QueryUsers,
    CryptSetup,
    ContextActionModify,
    ContextAction,
    UserList,
    VoiceTarget,
    PermissionQuery,
    CodecVersion,
    UserStats,
    RequestBlob,
    ServerConfig,
    SuggestConfig,
    PluginDataTransmission,
);

impl OutgoingMessage for mumble_proto::tcp::TextMessage {
    fn check_limits(&self, limits: &ServerTextLimits) -> Result<(), LimitExceeded> {
        limits.check_text(&self.message)
    }
}

impl OutgoingMessage for mumble_proto::tcp::UserState {
    fn check_limits(&self, limits: &ServerTextLimits) -> Result<(), LimitExceeded> {
        if let Some(comment) = &self.comment {
            limits.check_text(comment)?;
        }
        if let Some(texture) = &self.texture {
            limits.check_texture(texture)?;
        }
        Ok(())
    }
}

impl OutgoingMessage for mumble_proto::tcp::ChannelState {
    fn check_limits(&self, limits: &ServerTextLimits) -> Result<(), LimitExceeded> {
        match &self.description {
            Some(description) => limits.check_text(description),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mumble_proto::tcp::{ChannelState, CryptSetup, Ping, TextMessage, UserRemove, UserState};

    fn limits(allow_html: bool, message_length: u32, image_message_length: u32) -> ServerTextLimits {
        ServerTextLimits { allow_html, message_length, image_message_length }
    }

    #[test]
    fn client_default_matches_upstream() {
        let defaults = ServerTextLimits::CLIENT_DEFAULT;
        assert!(defaults.allow_html());
        assert_eq!(defaults.message_length().map(NonZeroU32::get), Some(5000));
        assert_eq!(defaults.image_message_length().map(NonZeroU32::get), Some(131_072));
        assert_eq!(ServerTextLimits::default(), defaults);
    }

    #[test]
    fn apply_server_config_overrides_only_present_fields() {
        let mut state = ServerTextLimits::CLIENT_DEFAULT;
        state.apply_server_config(&ServerConfig {
            allow_html: Some(false),
            message_length: Some(100),
            image_message_length: Some(1_048_576),
            ..Default::default()
        });
        assert_eq!(state, limits(false, 100, 1_048_576));

        // A live change announces only the changed field.
        state.apply_server_config(&ServerConfig { message_length: Some(200), ..Default::default() });
        assert_eq!(state, limits(false, 200, 1_048_576));
        state.apply_server_config(&ServerConfig { max_users: Some(10), ..Default::default() });
        assert_eq!(state, limits(false, 200, 1_048_576));
        state.apply_server_config(&ServerConfig { allow_html: Some(true), ..Default::default() });
        assert_eq!(state, limits(true, 200, 1_048_576));
    }

    #[test]
    fn zero_limits_mean_unlimited() {
        let unlimited = limits(true, 0, 0);
        assert_eq!(unlimited.message_length(), None);
        assert_eq!(unlimited.image_message_length(), None);
        assert_eq!(unlimited.check_text(&"x".repeat(1_000_000)), Ok(()));
        assert_eq!(limits(false, 0, 0).check_text(&"x".repeat(1_000_000)), Ok(()));
        assert_eq!(unlimited.check_texture(&vec![0; 1_000_000]), Ok(()));
        // Text limit unlimited, image limit set: only the image limit applies.
        let only_image = limits(true, 0, 10);
        assert_eq!(only_image.check_text("0123456789"), Ok(()));
        assert!(only_image.check_text("01234567890").is_err());
    }

    #[test]
    fn length_is_counted_in_utf16_code_units() {
        let state = limits(true, 4, 0);
        // Two emoji are four UTF-16 units but two chars and eight bytes.
        assert_eq!(state.check_text("\u{1F600}\u{1F600}"), Ok(()));
        assert_eq!(state.check_text("\u{1F600}\u{1F600}a"), Err(LimitExceeded::TextTooLong { length: 5, limit: 4 }));
        // Multi-byte BMP characters count once each.
        assert_eq!(state.check_text("\u{00e9}\u{00e9}\u{00e9}\u{00e9}"), Ok(()));
    }

    #[test]
    fn over_image_limit_is_rejected_even_with_markup() {
        let state = limits(true, 10, 20);
        let text = format!("<b>{}</b>", "x".repeat(30));
        assert_eq!(state.check_text(&text), Err(LimitExceeded::MessageTooLong { length: 37, limit: 20 }));
    }

    #[test]
    fn over_text_limit_without_markup_is_rejected() {
        let state = limits(true, 10, 1000);
        assert_eq!(state.check_text("0123456789"), Ok(()));
        assert_eq!(state.check_text("01234567890"), Err(LimitExceeded::TextTooLong { length: 11, limit: 10 }));
    }

    #[test]
    fn over_text_limit_with_markup_is_left_to_the_server() {
        let state = limits(true, 10, 1000);
        assert_eq!(state.check_text("<img src=\"data:image/png;base64,AAAA\"/>"), Ok(()));
    }

    #[test]
    fn plain_text_mode_counts_the_simplified_text() {
        let state = limits(false, 5, 0);
        // 5 units after simplification although 15 before.
        assert_eq!(state.check_text("   ab \t\n  cd   "), Ok(()));
        assert_eq!(state.check_text("ab  cd  e"), Err(LimitExceeded::TextTooLong { length: 7, limit: 5 }));
        // The image limit does not apply in plain-text mode.
        assert_eq!(limits(false, 0, 3).check_text("long text"), Ok(()));
    }

    #[test]
    fn plain_text_mode_with_markup_is_left_to_the_server() {
        let state = limits(false, 5, 0);
        assert_eq!(state.check_text("<b>much longer than five</b>"), Ok(()));
    }

    #[test]
    fn texture_over_image_limit_is_rejected() {
        let state = limits(true, 5000, 100);
        assert_eq!(state.check_texture(&[0; 100]), Ok(()));
        assert_eq!(state.check_texture(&[0; 101]), Err(LimitExceeded::TextureTooLarge { length: 101, limit: 100 }));
    }

    #[test]
    fn outgoing_text_message_checks_message() {
        let state = limits(true, 3, 0);
        let ok = TextMessage { message: "abc".into(), ..Default::default() };
        let too_long = TextMessage { message: "abcd".into(), ..Default::default() };
        assert_eq!(ok.check_limits(&state), Ok(()));
        assert_eq!(too_long.check_limits(&state), Err(LimitExceeded::TextTooLong { length: 4, limit: 3 }));
    }

    #[test]
    fn outgoing_user_state_checks_comment_and_texture() {
        let state = limits(true, 3, 8);
        assert_eq!(UserState::default().check_limits(&state), Ok(()));
        let comment = UserState { comment: Some("abcd".into()), ..Default::default() };
        assert_eq!(comment.check_limits(&state), Err(LimitExceeded::TextTooLong { length: 4, limit: 3 }));
        let texture = UserState { texture: Some(vec![0; 9]), ..Default::default() };
        assert_eq!(texture.check_limits(&state), Err(LimitExceeded::TextureTooLarge { length: 9, limit: 8 }));
        let fine = UserState { comment: Some("abc".into()), texture: Some(vec![0; 8]), ..Default::default() };
        assert_eq!(fine.check_limits(&state), Ok(()));
    }

    #[test]
    fn outgoing_channel_state_checks_description() {
        let state = limits(true, 3, 0);
        assert_eq!(ChannelState::default().check_limits(&state), Ok(()));
        let long = ChannelState { description: Some("abcd".into()), ..Default::default() };
        assert_eq!(long.check_limits(&state), Err(LimitExceeded::TextTooLong { length: 4, limit: 3 }));
        // A long name is not a description.
        let named = ChannelState { name: Some("x".repeat(100)), ..Default::default() };
        assert_eq!(named.check_limits(&state), Ok(()));
    }

    #[test]
    fn outgoing_other_messages_are_never_limited() {
        let tight = limits(false, 1, 1);
        assert_eq!(
            UserRemove { session: 1, reason: Some("x".repeat(100)), ..Default::default() }.check_limits(&tight),
            Ok(())
        );
        assert_eq!(CryptSetup { key: Some(vec![0; 100]), ..Default::default() }.check_limits(&tight), Ok(()));
        assert_eq!(Ping::default().check_limits(&tight), Ok(()));
    }

    #[test]
    fn limit_exceeded_display_names_the_limit() {
        let text = LimitExceeded::TextTooLong { length: 7, limit: 5 }.to_string();
        assert!(text.contains('7') && text.contains('5'), "{text}");
        assert!(LimitExceeded::FrameTooLarge { length: 9 }.to_string().contains('9'));
    }
}
