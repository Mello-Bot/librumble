//! How a server sends the long values of users and channels: comments, avatars ("textures") and descriptions.
//!
//! A short value travels whole. Of a longer one the server announces only a hash, and a client that wants it asks with
//! a `RequestBlob`. The answer is an ordinary `UserState` or `ChannelState` that carries the content and no hash, so it
//! looks like a change. [`BlobUpdate`] tells the cases apart.
//!
//! This module only reads messages. Whether and where content is kept, in memory or on disk, is up to the consumer.

use std::fmt;

use mumble_proto::tcp::{ChannelState, UserState};

/// The length from which Murmur announces a value by hash: UTF-16 units for texts, bytes for textures
/// (`Server::hashAssign`).
pub const BLOB_INLINE_LIMIT: usize = 128;

/// What one message says about one comment, texture or description.
///
/// The enum is exhaustive on purpose: a new case would need the consumer to act.
///
/// `Debug` prints the length of content, never the content.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BlobUpdate<'a> {
    /// The message does not mention the field.
    Unchanged,
    /// The field has no content any more.
    Cleared,
    /// The field has this content.
    Inline(&'a [u8]),
    /// The field has new content, of which the server sent only this hash.
    Announced(&'a [u8]),
    /// The content of the hash announced before. The field itself did not change.
    ///
    /// Messages arrive in order, so this is always the content of the last hash announced. A server does not answer
    /// at all when the content is gone.
    Answer(&'a [u8]),
}

impl fmt::Debug for BlobUpdate<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, len) = match self {
            Self::Unchanged => return f.write_str("Unchanged"),
            Self::Cleared => return f.write_str("Cleared"),
            Self::Inline(content) => ("Inline", content.len()),
            Self::Announced(hash) => ("Announced", hash.len()),
            Self::Answer(content) => ("Answer", content.len()),
        };
        f.debug_struct(name).field("len", &len).finish()
    }
}

/// What the consumer holds for a field before it reads a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobKnown {
    /// Nothing, or content that arrived whole.
    Content,
    /// A hash the server announced, whether or not its content was fetched since.
    Hash,
}

impl<'a> BlobUpdate<'a> {
    /// What `message` says about the user's comment.
    pub fn comment(message: &'a UserState, known: BlobKnown) -> Self {
        Self::text(message.comment.as_deref(), message.comment_hash.as_deref(), known, message.actor)
    }

    /// What `message` says about the user's texture.
    pub fn texture(message: &'a UserState, known: BlobKnown) -> Self {
        let content = message.texture.as_deref().map(|bytes| (bytes, bytes.len()));
        Self::read(content, message.texture_hash.as_deref(), known, message.actor)
    }

    /// What `message` says about the channel's description.
    pub fn description(message: &'a ChannelState, known: BlobKnown) -> Self {
        Self::text(message.description.as_deref(), message.description_hash.as_deref(), known, None)
    }

    fn text(content: Option<&'a str>, hash: Option<&'a [u8]>, known: BlobKnown, actor: Option<u32>) -> Self {
        let content = content.map(|text| (text.as_bytes(), text.encode_utf16().count()));
        Self::read(content, hash, known, actor)
    }

    /// `content` comes with its length in the unit [`BLOB_INLINE_LIMIT`] counts. A hash wins over content beside it.
    fn read(content: Option<(&'a [u8], usize)>, hash: Option<&'a [u8]>, known: BlobKnown, actor: Option<u32>) -> Self {
        match (hash, content) {
            (Some([]), _) | (None, Some(([], _))) => Self::Cleared,
            (Some(hash), _) => Self::Announced(hash),
            // An answer names no actor; a change that someone made does.
            (None, Some((content, len))) if known == BlobKnown::Hash && actor.is_none() && len >= BLOB_INLINE_LIMIT => {
                Self::Answer(content)
            }
            (None, Some((content, _))) => Self::Inline(content),
            (None, None) => Self::Unchanged,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn comment(text: &str) -> UserState {
        UserState { session: Some(1), comment: Some(text.into()), ..UserState::default() }
    }

    #[test]
    fn a_message_without_the_field_changes_nothing() {
        let message = UserState::default();
        assert_eq!(BlobUpdate::comment(&message, BlobKnown::Hash), BlobUpdate::Unchanged);
        assert_eq!(BlobUpdate::texture(&message, BlobKnown::Content), BlobUpdate::Unchanged);
        assert_eq!(BlobUpdate::description(&ChannelState::default(), BlobKnown::Hash), BlobUpdate::Unchanged);
    }

    #[test]
    fn an_empty_value_or_an_empty_hash_clears_the_field() {
        assert_eq!(BlobUpdate::comment(&comment(""), BlobKnown::Hash), BlobUpdate::Cleared);
        let message = UserState { texture_hash: Some(vec![]), ..UserState::default() };
        assert_eq!(BlobUpdate::texture(&message, BlobKnown::Hash), BlobUpdate::Cleared);
    }

    #[test]
    fn long_content_after_a_hash_is_the_answer() {
        let text = "a".repeat(BLOB_INLINE_LIMIT);
        let message = comment(&text);
        assert_eq!(BlobUpdate::comment(&message, BlobKnown::Hash), BlobUpdate::Answer(text.as_bytes()));
        assert_eq!(BlobUpdate::comment(&message, BlobKnown::Content), BlobUpdate::Inline(text.as_bytes()));

        let message = ChannelState { description: Some(text.clone()), ..ChannelState::default() };
        assert_eq!(BlobUpdate::description(&message, BlobKnown::Hash), BlobUpdate::Answer(text.as_bytes()));

        let message = UserState { texture: Some(vec![7; BLOB_INLINE_LIMIT]), ..UserState::default() };
        assert_eq!(BlobUpdate::texture(&message, BlobKnown::Hash), BlobUpdate::Answer(&[7; BLOB_INLINE_LIMIT]));
    }

    #[test]
    fn content_someone_set_is_not_an_answer() {
        let message = UserState { actor: Some(2), ..comment(&"a".repeat(300)) };
        assert!(matches!(BlobUpdate::comment(&message, BlobKnown::Hash), BlobUpdate::Inline(_)));
    }

    #[test]
    fn content_too_short_for_a_hash_is_not_an_answer() {
        // 60 characters outside the BMP: 120 UTF-16 units, 240 bytes.
        let message = comment(&"\u{1F600}".repeat(60));
        assert!(matches!(BlobUpdate::comment(&message, BlobKnown::Hash), BlobUpdate::Inline(_)));
        let message = comment(&"\u{1F600}".repeat(64));
        assert!(matches!(BlobUpdate::comment(&message, BlobKnown::Hash), BlobUpdate::Answer(_)));
    }

    #[test]
    fn a_hash_wins_over_content_beside_it() {
        let message = UserState { comment_hash: Some(vec![9; 20]), ..comment(&"a".repeat(300)) };
        assert_eq!(BlobUpdate::comment(&message, BlobKnown::Hash), BlobUpdate::Announced(&[9; 20]));
    }

    #[test]
    fn debug_does_not_print_content() {
        let text = "secret".repeat(30);
        let printed = format!("{:?}", BlobUpdate::comment(&comment(&text), BlobKnown::Content));
        assert_eq!(printed, "Inline { len: 180 }");
    }
}
