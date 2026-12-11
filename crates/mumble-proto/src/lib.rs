pub mod tcp {
    include!(concat!(env!("OUT_DIR"), "/mumble_proto.rs"));
}

pub mod udp {
    include!(concat!(env!("OUT_DIR"), "/mumble_udp.rs"));
}

/// The field layout of every message of `MumbleTCP.proto`, generated from the descriptors at build time.
///
/// Generated, no stability guarantee: the contents follow the pinned `.proto` files, so they may change
/// with any protocol update. Meant for `mumble-client`'s lenient decoder only.
#[doc(hidden)]
pub mod tcp_fields {
    include!(concat!(env!("OUT_DIR"), "/tcp_fields.rs"));
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroize;

    #[test]
    fn crypt_setup_zeroizes() {
        let mut setup = super::tcp::CryptSetup {
            key: Some(vec![0xAB; 16]),
            client_nonce: Some(vec![0xCD; 16]),
            server_nonce: Some(vec![0xEF; 16]),
        };
        setup.zeroize();
        assert_eq!(setup, super::tcp::CryptSetup::default());

        // A message with only one field set is wiped the same way.
        let mut resync = super::tcp::CryptSetup { server_nonce: Some(vec![1; 16]), ..Default::default() };
        resync.zeroize();
        assert_eq!(resync.server_nonce, None);
    }

    use super::tcp_fields::{message_fields, FieldKind, MessageFields};

    fn table(name: &str) -> &'static MessageFields {
        message_fields(name).unwrap_or_else(|| panic!("no field table for {name}"))
    }

    fn kind_of(message: &MessageFields, number: u32) -> &FieldKind {
        &message.fields.iter().find(|(n, _)| *n == number).unwrap_or_else(|| panic!("no field {number}")).1
    }

    fn assert_string(message: &str, numbers: &[u32]) {
        let table = table(message);
        for &number in numbers {
            assert!(matches!(kind_of(table, number), FieldKind::String), "{message}.{number}");
        }
    }

    fn message_name(kind: &FieldKind) -> &'static str {
        match kind {
            FieldKind::Message(inner) => inner.full_name,
            other => panic!("expected an embedded message, got {other:?}"),
        }
    }

    #[test]
    fn field_table_matches_descriptors() {
        assert_string("MumbleProto.TextMessage", &[5]);
        assert_string("MumbleProto.UserState", &[3, 13, 14, 15, 20]);
        assert_string("MumbleProto.ChannelState", &[3, 5]);
        assert_string("MumbleProto.PluginDataTransmission", &[4]);
        assert_string("MumbleProto.BanList.BanEntry", &[3, 4, 5, 6]);
        assert_string("MumbleProto.Version", &[2, 3, 4]);

        let user_state = table("MumbleProto.UserState");
        assert!(matches!(kind_of(user_state, 23), FieldKind::Message(_)));
        assert_eq!(message_name(kind_of(user_state, 23)), "MumbleProto.UserState.VolumeAdjustment");
        assert!(matches!(kind_of(user_state, 11), FieldKind::Bytes));
        assert!(matches!(kind_of(user_state, 1), FieldKind::Scalar { wire: 0, packable: false }));
        assert!(matches!(kind_of(user_state, 21), FieldKind::Scalar { wire: 0, packable: true }));
        assert!(matches!(
            kind_of(table("MumbleProto.UserState.VolumeAdjustment"), 2),
            FieldKind::Scalar { wire: 5, .. }
        ));

        assert_eq!(message_name(kind_of(table("MumbleProto.ACL"), 3)), "MumbleProto.ACL.ChanGroup");
        assert_string("MumbleProto.ACL.ChanGroup", &[1]);

        // A message embedded under a different name than the top-level one it resembles.
        let stats = table("MumbleProto.UserStats");
        assert_eq!(message_name(kind_of(stats, 12)), "MumbleProto.Version");
    }

    #[test]
    fn field_table_covers_nested_messages_and_excludes_the_udp_proto() {
        assert!(message_fields("MumbleProto.UserStats.Stats").is_some());
        assert!(message_fields("MumbleProto.ACL.ChanACL").is_some());
        assert!(message_fields("MumbleUDP.Audio").is_none());
        assert!(message_fields("MumbleProto.NoSuchMessage").is_none());
    }

    #[test]
    fn field_table_has_no_duplicate_field_numbers() {
        // Spot check on the messages with the most fields.
        for name in ["MumbleProto.UserState", "MumbleProto.ChannelState", "MumbleProto.UserStats"] {
            let fields = table(name).fields;
            for (i, (number, _)) in fields.iter().enumerate() {
                assert!(fields[i + 1..].iter().all(|(other, _)| other != number), "{name}: duplicate {number}");
            }
        }
    }
}
