//! The permission bits of Mumble's access control.

use std::ops::{BitOr, BitOrAssign};

/// A set of permission bits, as a server reports them in `PermissionQuery`, `PermissionDenied` and `ServerSync`.
///
/// The set is what the server granted, not a decision: the server checks every action again. It never answers a
/// `PermissionQuery` of the SuperUser (user id 0), which is allowed almost everything.
/// The values are those of upstream's `ChanACL::Perm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Permissions(u32);

impl Permissions {
    /// No permission.
    pub const NONE: Self = Self(0x0);
    /// Edit the channel and its ACL.
    pub const WRITE: Self = Self(0x1);
    /// Reach the channel through the tree.
    pub const TRAVERSE: Self = Self(0x2);
    /// Enter the channel.
    pub const ENTER: Self = Self(0x4);
    /// Speak in the channel.
    pub const SPEAK: Self = Self(0x8);
    /// Mute and deafen other users.
    pub const MUTE_DEAFEN: Self = Self(0x10);
    /// Move other users.
    pub const MOVE: Self = Self(0x20);
    /// Create sub-channels.
    pub const MAKE_CHANNEL: Self = Self(0x40);
    /// Link channels.
    pub const LINK_CHANNEL: Self = Self(0x80);
    /// Whisper to the channel.
    pub const WHISPER: Self = Self(0x100);
    /// Send text messages to the channel and its users.
    pub const TEXT_MESSAGE: Self = Self(0x200);
    /// Create temporary sub-channels.
    pub const MAKE_TEMP_CHANNEL: Self = Self(0x400);
    /// Listen to the channel without joining it.
    pub const LISTEN: Self = Self(0x800);
    /// Kick users (root channel only).
    pub const KICK: Self = Self(0x1_0000);
    /// Ban users (root channel only).
    pub const BAN: Self = Self(0x2_0000);
    /// Register other users (root channel only).
    pub const REGISTER: Self = Self(0x4_0000);
    /// Register oneself (root channel only).
    pub const SELF_REGISTER: Self = Self(0x8_0000);
    /// Reset the comment or texture of other users (root channel only).
    pub const RESET_USER_CONTENT: Self = Self(0x10_0000);
    /// Marks a cached permission value on the wire; never part of a grant.
    pub const CACHED: Self = Self(0x800_0000);

    /// Every permission bit except [`Permissions::CACHED`].
    pub const ALL: Self = Self(
        Self::WRITE.0
            | Self::TRAVERSE.0
            | Self::ENTER.0
            | Self::SPEAK.0
            | Self::MUTE_DEAFEN.0
            | Self::MOVE.0
            | Self::MAKE_CHANNEL.0
            | Self::LINK_CHANNEL.0
            | Self::WHISPER.0
            | Self::TEXT_MESSAGE.0
            | Self::MAKE_TEMP_CHANNEL.0
            | Self::LISTEN.0
            | Self::KICK.0
            | Self::BAN.0
            | Self::REGISTER.0
            | Self::SELF_REGISTER.0
            | Self::RESET_USER_CONTENT.0,
    );

    /// Builds a set from raw wire bits; unknown bits are kept.
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// The raw wire bits.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Whether every bit of `other` is set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether no bit is set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl BitOr for Permissions {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for Permissions {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_bits_match_upstream_values() {
        let expected = [
            (Permissions::WRITE, 0x1),
            (Permissions::TRAVERSE, 0x2),
            (Permissions::ENTER, 0x4),
            (Permissions::SPEAK, 0x8),
            (Permissions::MUTE_DEAFEN, 0x10),
            (Permissions::MOVE, 0x20),
            (Permissions::MAKE_CHANNEL, 0x40),
            (Permissions::LINK_CHANNEL, 0x80),
            (Permissions::WHISPER, 0x100),
            (Permissions::TEXT_MESSAGE, 0x200),
            (Permissions::MAKE_TEMP_CHANNEL, 0x400),
            (Permissions::LISTEN, 0x800),
            (Permissions::KICK, 0x1_0000),
            (Permissions::BAN, 0x2_0000),
            (Permissions::REGISTER, 0x4_0000),
            (Permissions::SELF_REGISTER, 0x8_0000),
            (Permissions::RESET_USER_CONTENT, 0x10_0000),
            (Permissions::CACHED, 0x800_0000),
        ];
        for (permission, bits) in expected {
            assert_eq!(permission.bits(), bits);
        }
        assert_eq!(Permissions::ALL.bits(), 0x1f_0fff);
        assert!(!Permissions::ALL.contains(Permissions::CACHED));
    }

    #[test]
    fn permissions_contains_requires_every_bit() {
        let set = Permissions::MOVE | Permissions::KICK;
        assert!(set.contains(Permissions::MOVE));
        assert!(set.contains(Permissions::MOVE | Permissions::KICK));
        assert!(!set.contains(Permissions::MOVE | Permissions::BAN));
        assert!(set.contains(Permissions::NONE));
        assert!(!Permissions::NONE.contains(Permissions::MOVE));
        assert!(Permissions::NONE.is_empty());
        assert!(!set.is_empty());
    }

    #[test]
    fn permissions_keep_unknown_bits_and_or_assign() {
        let mut set = Permissions::from_bits(0x4000_0000);
        assert_eq!(set.bits(), 0x4000_0000);
        set |= Permissions::SPEAK;
        assert_eq!(set.bits(), 0x4000_0008);
        assert_eq!(Permissions::default(), Permissions::NONE);
    }
}
