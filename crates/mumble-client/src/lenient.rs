//! Repair of control-message payloads that strict protobuf decoding rejects but the C++ protobuf runtime of
//! the official client and of Murmur accepts.
//!
//! prost is stricter than that runtime in three ways, and a single such field in a message another user
//! caused the server to forward would end the whole connection:
//! - a `string` field holding invalid UTF-8 is an error (C++ proto2 does not validate it; the official
//!   client reads such text through `QString::fromUtf8`, which yields U+FFFD);
//! - a known field arriving with an unexpected wire type is an error (C++ keeps it as an unknown field,
//!   which no reader looks at);
//! - an unknown group is skipped by prost as well, but only up to its depth limit; the repair copies it
//!   under the same limit (99 nested groups pass, the 100th level is refused).
//!
//! [`repair`] re-encodes a payload so that strict decoding accepts it. It is a fallback: the caller decodes
//! strictly first and repairs only after an error, so a valid payload costs nothing extra and nothing is
//! ever rewritten that prost accepts. The repair is driven by the generated field table of
//! [`mumble_proto::tcp_fields`].
//!
//! A payload that is structurally malformed (a truncated length or varint, a field number of zero, an
//! unmatched end-group tag, nesting beyond the depth limit) is not repaired: the C++ runtime rejects it as
//! well, and a server does not forward such a message.

use bytes::Bytes;
use mumble_proto::tcp_fields::{message_fields, FieldKind, MessageFields};
use prost::encoding::{decode_varint, encode_varint};

use crate::tcp::MessageType;

/// The nesting limit of prost (`prost-0.14.4/src/lib.rs:30`), applied to embedded messages and to unknown
/// groups alike.
const RECURSION_LIMIT: u32 = 100;

const WIRE_VARINT: u8 = 0;
const WIRE_FIXED64: u8 = 1;
const WIRE_LEN: u8 = 2;
const WIRE_START_GROUP: u8 = 3;
const WIRE_END_GROUP: u8 = 4;
const WIRE_FIXED32: u8 = 5;

/// The field table of the message a frame of `message_type` carries; `None` for `UdpTunnel`, whose payload
/// is not a protobuf message, and for `CryptSetup`: the server builds it for this client alone and never forwards
/// another user's text through it, so there is nothing to repair, and the repair would rebuild the payload in
/// growing buffers that leave key bytes in freed memory.
pub(crate) fn fields_for(message_type: MessageType) -> Option<&'static MessageFields> {
    let name = match message_type {
        MessageType::Version => "MumbleProto.Version",
        MessageType::UdpTunnel => return None,
        MessageType::Authenticate => "MumbleProto.Authenticate",
        MessageType::Ping => "MumbleProto.Ping",
        MessageType::Reject => "MumbleProto.Reject",
        MessageType::ServerSync => "MumbleProto.ServerSync",
        MessageType::ChannelRemove => "MumbleProto.ChannelRemove",
        MessageType::ChannelState => "MumbleProto.ChannelState",
        MessageType::UserRemove => "MumbleProto.UserRemove",
        MessageType::UserState => "MumbleProto.UserState",
        MessageType::BanList => "MumbleProto.BanList",
        MessageType::TextMessage => "MumbleProto.TextMessage",
        MessageType::PermissionDenied => "MumbleProto.PermissionDenied",
        MessageType::Acl => "MumbleProto.ACL",
        MessageType::QueryUsers => "MumbleProto.QueryUsers",
        MessageType::CryptSetup => return None,
        MessageType::ContextActionModify => "MumbleProto.ContextActionModify",
        MessageType::ContextAction => "MumbleProto.ContextAction",
        MessageType::UserList => "MumbleProto.UserList",
        MessageType::VoiceTarget => "MumbleProto.VoiceTarget",
        MessageType::PermissionQuery => "MumbleProto.PermissionQuery",
        MessageType::CodecVersion => "MumbleProto.CodecVersion",
        MessageType::UserStats => "MumbleProto.UserStats",
        MessageType::RequestBlob => "MumbleProto.RequestBlob",
        MessageType::ServerConfig => "MumbleProto.ServerConfig",
        MessageType::SuggestConfig => "MumbleProto.SuggestConfig",
        MessageType::PluginDataTransmission => "MumbleProto.PluginDataTransmission",
    };
    message_fields(name)
}

/// Re-encodes `payload`, a message described by `fields`, so that strict decoding accepts what the C++
/// protobuf runtime accepts.
///
/// - A known `string` field with invalid UTF-8 gets U+FFFD in place of each invalid sequence, as
///   [`String::from_utf8_lossy`] writes it.
/// - A known field with a wire type other than the expected one (a group included) is dropped.
/// - Embedded messages are repaired recursively, with their new length.
/// - Unknown fields are copied, unknown groups included (up to the depth limit).
///
/// `depth` is the current nesting; callers pass `0`. Returns `None` when nothing needed changing or when
/// the payload is structurally malformed; the caller then keeps the error of the strict decode.
pub(crate) fn repair(fields: &MessageFields, payload: &[u8], depth: u32) -> Option<Bytes> {
    rewrite(fields, payload, depth).ok().flatten().map(Bytes::from)
}

/// A structural defect no repair can fix.
#[derive(Debug)]
struct Malformed;

/// `Ok(None)`: `payload` needs no change; `Ok(Some(_))`: the repaired encoding.
fn rewrite(fields: &MessageFields, payload: &[u8], depth: u32) -> Result<Option<Vec<u8>>, Malformed> {
    if depth >= RECURSION_LIMIT {
        return Err(Malformed);
    }
    let mut out = Output { payload, buf: None };
    let mut rest = payload;

    while !rest.is_empty() {
        let field_start = rest;
        let key = decode_varint(&mut rest).map_err(|_| Malformed)?;
        let wire = (key & 7) as u8;
        let number = key >> 3;
        if number == 0 || number > u64::from(u32::MAX >> 3) {
            return Err(Malformed);
        }
        // Bounded above, so the narrowing is lossless.
        let number = number as u32;
        let key_len = field_start.len() - rest.len();

        // The body of the field after its key; `rest` is advanced past it.
        let body: &[u8] = match wire {
            WIRE_VARINT => {
                let before = rest;
                decode_varint(&mut rest).map_err(|_| Malformed)?;
                &before[..before.len() - rest.len()]
            }
            WIRE_FIXED64 => take(&mut rest, 8)?,
            WIRE_FIXED32 => take(&mut rest, 4)?,
            WIRE_LEN => {
                let length = decode_varint(&mut rest).map_err(|_| Malformed)?;
                let length = usize::try_from(length).map_err(|_| Malformed)?;
                take(&mut rest, length)?
            }
            WIRE_START_GROUP => {
                let used = scan_group(rest, number, 1)?;
                let (group, after) = rest.split_at(used);
                rest = after;
                group
            }
            // An end-group without its start, or a reserved wire type.
            _ => return Err(Malformed),
        };
        let raw = &field_start[..field_start.len() - rest.len()];

        let Some((_, kind)) = fields.fields.iter().find(|(n, _)| *n == number) else {
            out.keep(raw);
            continue;
        };

        // Where the field starts in `payload`, for `Output::change`.
        let offset = payload.len() - field_start.len();
        match kind {
            FieldKind::String if wire == WIRE_LEN => match std::str::from_utf8(body) {
                Ok(_) => out.keep(raw),
                Err(_) => {
                    // The replacement text is written straight into the output in one pass, so a large
                    // field is never held a second time as a `String`. Its length is not known before
                    // the pass, so the length prefix is a fixed-width varint patched afterwards.
                    let buf = out.change(offset);
                    buf.extend_from_slice(&raw[..key_len]);
                    // Worst case, every byte is invalid and becomes three bytes. Only the written part is
                    // ever touched, and the buffer does not regrow (and copy) while it is filled.
                    buf.reserve(PADDED_LENGTH_LEN + REPLACEMENT.len() * body.len());
                    let length_at = buf.len();
                    buf.extend_from_slice(&[0; PADDED_LENGTH_LEN]);
                    write_lossy(body, buf);
                    let length = buf.len() - length_at - PADDED_LENGTH_LEN;
                    patch_padded_length(&mut buf[length_at..length_at + PADDED_LENGTH_LEN], length);
                }
            },
            FieldKind::Bytes if wire == WIRE_LEN => out.keep(raw),
            FieldKind::Message(inner) if wire == WIRE_LEN => match rewrite(inner, body, depth + 1)? {
                None => out.keep(raw),
                Some(fixed) => {
                    let buf = out.change(offset);
                    buf.extend_from_slice(&raw[..key_len]);
                    encode_varint(fixed.len() as u64, buf);
                    buf.extend_from_slice(&fixed);
                }
            },
            FieldKind::Scalar { wire: expected, packable } if wire == *expected || (*packable && wire == WIRE_LEN) => {
                out.keep(raw);
            }
            // A known field with an unexpected wire type: the C++ runtime keeps it as an unknown field and
            // no reader looks at it.
            _ => {
                out.change(offset);
            }
        }
    }

    Ok(out.buf)
}

/// The repaired encoding under construction. Nothing is copied while every field is kept: the buffer
/// starts at the first change, with the unchanged prefix of the payload, so a payload that needs no
/// repair allocates nothing.
struct Output<'a> {
    payload: &'a [u8],
    buf: Option<Vec<u8>>,
}

impl Output<'_> {
    /// Keeps the bytes of one unchanged field.
    fn keep(&mut self, raw: &[u8]) {
        if let Some(buf) = &mut self.buf {
            buf.extend_from_slice(raw);
        }
    }

    /// Marks the payload as changed from the field that starts at `offset` and returns the buffer, which
    /// holds everything before that field when this is the first change.
    fn change(&mut self, offset: usize) -> &mut Vec<u8> {
        self.buf.get_or_insert_with(|| {
            let mut buf = Vec::with_capacity(self.payload.len());
            buf.extend_from_slice(&self.payload[..offset]);
            buf
        })
    }
}

/// The width of the length prefix written for a repaired string: a varint padded to this many bytes
/// (non-canonical, which every protobuf decoder accepts). Four bytes carry up to 2^28 - 1, above any
/// repaired string of a frame of at most `PROTOCOL_MAX_PAYLOAD_LEN` bytes (3 bytes of U+FFFD per
/// invalid byte).
const PADDED_LENGTH_LEN: usize = 4;

/// Writes `length` into `slot` as a varint padded to `slot.len()` bytes.
fn patch_padded_length(slot: &mut [u8], mut length: usize) {
    let last = slot.len() - 1;
    for (index, byte) in slot.iter_mut().enumerate() {
        // The low seven bits; the cast cannot truncate.
        let bits = (length & 0x7f) as u8;
        *byte = if index < last { bits | 0x80 } else { bits };
        length >>= 7;
    }
    debug_assert_eq!(length, 0, "length exceeds the padded varint");
}

/// Appends `bytes` read as UTF-8 to `out`, each invalid sequence replaced by U+FFFD: the same text as
/// [`String::from_utf8_lossy`], without the intermediate string.
fn write_lossy(bytes: &[u8], out: &mut Vec<u8>) {
    for chunk in bytes.utf8_chunks() {
        out.extend_from_slice(chunk.valid().as_bytes());
        if !chunk.invalid().is_empty() {
            out.extend_from_slice(REPLACEMENT.as_bytes());
        }
    }
}

/// U+FFFD in UTF-8.
const REPLACEMENT: &str = "\u{FFFD}";

/// Splits `length` bytes off the front of `rest`.
fn take<'a>(rest: &mut &'a [u8], length: usize) -> Result<&'a [u8], Malformed> {
    if length > rest.len() {
        return Err(Malformed);
    }
    let (head, tail) = rest.split_at(length);
    *rest = tail;
    Ok(head)
}

/// The number of bytes of the group body that starts at `rest` (after its start tag), end-group tag
/// included. `number` is the field number of the start tag; `depth` is 1 for the outermost group.
fn scan_group(rest: &[u8], number: u32, depth: u32) -> Result<usize, Malformed> {
    // prost rejects the group that would be the 100th level, so the scan does too.
    if depth >= RECURSION_LIMIT {
        return Err(Malformed);
    }
    let total = rest.len();
    let mut cursor = rest;
    loop {
        let key = decode_varint(&mut cursor).map_err(|_| Malformed)?;
        let wire = (key & 7) as u8;
        let inner = key >> 3;
        if inner == 0 || inner > u64::from(u32::MAX >> 3) {
            return Err(Malformed);
        }
        match wire {
            WIRE_VARINT => {
                decode_varint(&mut cursor).map_err(|_| Malformed)?;
            }
            WIRE_FIXED64 => {
                take(&mut cursor, 8)?;
            }
            WIRE_FIXED32 => {
                take(&mut cursor, 4)?;
            }
            WIRE_LEN => {
                let length = decode_varint(&mut cursor).map_err(|_| Malformed)?;
                take(&mut cursor, usize::try_from(length).map_err(|_| Malformed)?)?;
            }
            WIRE_START_GROUP => {
                let used = scan_group(cursor, inner as u32, depth + 1)?;
                cursor = &cursor[used..];
            }
            WIRE_END_GROUP => {
                // The end tag must close this group.
                return if inner == u64::from(number) { Ok(total - cursor.len()) } else { Err(Malformed) };
            }
            _ => return Err(Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use prost::Message as _;

    use super::*;
    use crate::message::{self, Message};
    use crate::tcp::Frame;

    /// Decodes `payload` as a frame of `message_type` the way a connection does.
    fn decode(message_type: MessageType, payload: &[u8]) -> Result<(Message, bool), crate::message::MessageError> {
        message::decode_frame_reporting(Frame {
            type_id: message_type.into(),
            payload: Bytes::copy_from_slice(payload),
        })
    }

    fn fields(message_type: MessageType) -> &'static MessageFields {
        fields_for(message_type).expect("a protobuf message type")
    }

    const LOSSY: &str = "h\u{FFFD}\u{FFFD}";

    /// `UserState` and friends with one invalid-UTF-8 string `68 ff fe` in field `number`.
    fn invalid_string_field(number: u32, wire_prefix: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        encode_varint(u64::from(number) << 3 | 2, &mut payload);
        payload.extend_from_slice(wire_prefix);
        payload.extend_from_slice(&[3, 0x68, 0xff, 0xfe]);
        payload
    }

    #[test]
    fn direct_lossy_text_equals_from_utf8_lossy() {
        let samples: [&[u8]; 9] = [
            b"",
            b"plain",
            "h\u{e9}llo \u{1F600}".as_bytes(),
            &[0xff],
            &[0xff, 0xfe, 0x68],
            &[0x68, 0xc3],
            &[0xe2, 0x82],
            &[0xf0, 0x9f, 0x98, 0x41],
            &[0xed, 0xa0, 0x80, 0x61, 0xc0, 0xaf],
        ];
        for sample in samples {
            let expected = String::from_utf8_lossy(sample);
            let mut out = Vec::new();
            write_lossy(sample, &mut out);
            assert_eq!(out, expected.as_bytes(), "{sample:02x?}");
        }
    }

    #[test]
    fn padded_length_round_trips_as_a_varint() {
        for length in [0usize, 1, 127, 128, 300, 16_383, 16_384, 1 << 21, (1 << 28) - 1] {
            let mut slot = [0u8; PADDED_LENGTH_LEN];
            patch_padded_length(&mut slot, length);
            let mut cursor = &slot[..];
            assert_eq!(decode_varint(&mut cursor).unwrap(), length as u64);
            assert!(cursor.is_empty(), "the padded varint is read whole");
        }
    }

    #[test]
    fn every_message_type_has_a_field_table() {
        for id in 0..=26u16 {
            let message_type = MessageType::try_from(id).expect("every id of the catalog is known");
            match message_type {
                MessageType::UdpTunnel | MessageType::CryptSetup => assert!(fields_for(message_type).is_none()),
                other => assert!(fields_for(other).is_some(), "no field table for {other:?}"),
            }
        }
    }

    #[test]
    fn invalid_utf8_in_live_forwarded_fields_is_replaced() {
        // UserState.comment, ChannelState.name and .description, PluginDataTransmission.dataID: the fields
        // through which Murmur forwards bytes of another client.
        let payload = invalid_string_field(14, &[]);
        assert!(mumble_proto::tcp::UserState::decode(payload.as_slice()).is_err());
        match decode(MessageType::UserState, &payload).unwrap() {
            (Message::UserState(state), true) => assert_eq!(state.comment.as_deref(), Some(LOSSY)),
            other => panic!("unexpected {other:?}"),
        }

        for (number, check) in [(3, "name"), (5, "description")] {
            let payload = invalid_string_field(number, &[]);
            assert!(mumble_proto::tcp::ChannelState::decode(payload.as_slice()).is_err(), "{check}");
            match decode(MessageType::ChannelState, &payload).unwrap() {
                (Message::ChannelState(state), true) => {
                    let value = if number == 3 { state.name } else { state.description };
                    assert_eq!(value.as_deref(), Some(LOSSY), "{check}");
                }
                other => panic!("unexpected {other:?}"),
            }
        }

        let payload = invalid_string_field(4, &[]);
        assert!(mumble_proto::tcp::PluginDataTransmission::decode(payload.as_slice()).is_err());
        match decode(MessageType::PluginDataTransmission, &payload).unwrap() {
            (Message::PluginDataTransmission(data), true) => assert_eq!(data.data_id.as_deref(), Some(LOSSY)),
            other => panic!("unexpected {other:?}"),
        }

        let payload = invalid_string_field(5, &[]);
        match decode(MessageType::TextMessage, &payload).unwrap() {
            (Message::TextMessage(text), true) => assert_eq!(text.message, LOSSY),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn invalid_utf8_in_nested_cross_and_repeated_fields_is_replaced() {
        // BanList.bans[0].name: a string inside an embedded message inside a repeated field.
        let mut entry = vec![0x0a, 0x01, 0x01, 0x10, 0x20];
        entry.extend(invalid_string_field(3, &[]));
        let mut list = vec![0x0a, entry.len() as u8];
        list.extend(entry);
        assert!(mumble_proto::tcp::BanList::decode(list.as_slice()).is_err());
        match decode(MessageType::BanList, &list).unwrap() {
            (Message::BanList(bans), true) => {
                assert_eq!(bans.bans.len(), 1);
                assert_eq!(bans.bans[0].name.as_deref(), Some(LOSSY));
                assert_eq!(bans.bans[0].address, vec![1]);
                assert_eq!(bans.bans[0].mask, 0x20);
            }
            other => panic!("unexpected {other:?}"),
        }

        // UserStats.version.release: the `Version` message of another top-level message, embedded.
        let version = invalid_string_field(2, &[]);
        let mut stats = vec![0x62, version.len() as u8];
        stats.extend(version);
        match decode(MessageType::UserStats, &stats).unwrap() {
            (Message::UserStats(stats), true) => {
                assert_eq!(stats.version.unwrap().release.as_deref(), Some(LOSSY));
            }
            other => panic!("unexpected {other:?}"),
        }

        // UserState.temporary_access_tokens: a repeated string; the valid element stays untouched.
        let mut tokens = vec![0xa2, 0x01, 0x02, b'o', b'k'];
        tokens.extend([0xa2, 0x01, 0x03, 0x68, 0xff, 0xfe]);
        match decode(MessageType::UserState, &tokens).unwrap() {
            (Message::UserState(state), true) => {
                assert_eq!(state.temporary_access_tokens, vec!["ok".to_owned(), LOSSY.to_owned()]);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn bytes_fields_are_not_touched() {
        let texture = [0x5a, 0x03, 0x68, 0xff, 0xfe];
        assert_eq!(repair(fields(MessageType::UserState), &texture, 0), None);

        let mut payload = texture.to_vec();
        payload.extend(invalid_string_field(14, &[]));
        match decode(MessageType::UserState, &payload).unwrap() {
            (Message::UserState(state), true) => {
                assert_eq!(state.texture, Some(vec![0x68, 0xff, 0xfe]));
                assert_eq!(state.comment.as_deref(), Some(LOSSY));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// A valid encoding of `fields` with every field set once (a repeated numeric field in both its
    /// unpacked and packed form), nested messages included.
    fn valid_payload(fields: &MessageFields, depth: u32) -> Vec<u8> {
        let mut out = Vec::new();
        for (number, kind) in fields.fields {
            let key = |wire: u8, out: &mut Vec<u8>| encode_varint(u64::from(*number) << 3 | u64::from(wire), out);
            match kind {
                FieldKind::String => {
                    key(WIRE_LEN, &mut out);
                    out.extend_from_slice(&[2, b'h', b'i']);
                }
                FieldKind::Bytes => {
                    key(WIRE_LEN, &mut out);
                    out.extend_from_slice(&[3, 0xff, 0x00, 0xfe]);
                }
                FieldKind::Message(inner) => {
                    let body = if depth < 3 { valid_payload(inner, depth + 1) } else { Vec::new() };
                    key(WIRE_LEN, &mut out);
                    encode_varint(body.len() as u64, &mut out);
                    out.extend(body);
                }
                FieldKind::Scalar { wire, packable } => {
                    key(*wire, &mut out);
                    match *wire {
                        WIRE_VARINT => out.push(1),
                        WIRE_FIXED64 => out.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]),
                        _ => out.extend_from_slice(&[1, 0, 0, 0]),
                    }
                    if *packable && *wire == WIRE_VARINT {
                        key(WIRE_LEN, &mut out);
                        out.extend_from_slice(&[2, 1, 2]);
                    }
                }
            }
        }
        out
    }

    #[test]
    fn valid_payloads_are_not_rewritten() {
        // One valid payload per message type, derived from its field table with every field present.
        for id in 0..=26u16 {
            let message_type = MessageType::try_from(id).unwrap();
            let Some(table) = fields_for(message_type) else { continue };
            let payload = valid_payload(table, 0);
            assert_eq!(repair(table, &payload, 0), None, "{message_type:?}");
            let (_, repaired) = decode(message_type, &payload).unwrap_or_else(|e| panic!("{message_type:?}: {e}"));
            assert!(!repaired, "{message_type:?} reported a repair for a valid payload");
        }
    }

    #[test]
    fn generated_valid_messages_are_not_rewritten() {
        let mut state: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let text = |n: u64| -> String {
            // Valid UTF-8 of varying length, multi-byte characters included.
            (0..(n % 24)).map(|i| char::from_u32(0x20 + ((n >> (i % 8)) % 0x400) as u32).unwrap_or('x')).collect()
        };
        for _ in 0..1000 {
            let user = mumble_proto::tcp::UserState {
                session: (next() % 2 == 0).then(|| next() as u32),
                name: (next() % 2 == 0).then(|| text(next())),
                comment: (next() % 2 == 0).then(|| text(next())),
                texture: (next() % 2 == 0).then(|| vec![next() as u8; (next() % 8) as usize]),
                temporary_access_tokens: (0..next() % 3).map(|_| text(next())).collect(),
                listening_channel_add: (0..next() % 4).map(|_| next() as u32).collect(),
                ..Default::default()
            };
            let payload = user.encode_to_vec();
            assert_eq!(repair(fields(MessageType::UserState), &payload, 0), None);

            let message = mumble_proto::tcp::TextMessage {
                actor: (next() % 2 == 0).then(|| next() as u32),
                session: (0..next() % 3).map(|_| next() as u32).collect(),
                message: text(next()),
                ..Default::default()
            };
            let payload = message.encode_to_vec();
            assert_eq!(repair(fields(MessageType::TextMessage), &payload, 0), None);
        }
    }

    #[test]
    fn wrong_wire_type_known_field_is_dropped() {
        // Field 5 (`message`) once as a string and once as a varint.
        match decode(MessageType::TextMessage, &[0x2a, 0x02, b'h', b'i', 0x28, 0x07]).unwrap() {
            (Message::TextMessage(text), true) => assert_eq!(text.message, "hi"),
            other => panic!("unexpected {other:?}"),
        }
        // Field 1 (`actor`, a varint) as a length-delimited field.
        match decode(MessageType::TextMessage, &[0x0a, 0x01, 0x41, 0x2a, 0x02, b'h', b'i']).unwrap() {
            (Message::TextMessage(text), true) => {
                assert_eq!(text.actor, None);
                assert_eq!(text.message, "hi");
            }
            other => panic!("unexpected {other:?}"),
        }
        // A fixed32 where a varint is expected, and a group on a known number.
        match decode(MessageType::UserState, &[0x0d, 1, 0, 0, 0, 0x08, 0x07]).unwrap() {
            (Message::UserState(state), true) => assert_eq!(state.session, Some(7)),
            other => panic!("unexpected {other:?}"),
        }
        match decode(MessageType::TextMessage, &[0x2b, 0x08, 0x07, 0x2c, 0x08, 0x09]).unwrap() {
            (Message::TextMessage(text), true) => {
                assert_eq!(text.message, "");
                assert_eq!(text.actor, Some(9));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn wrong_wire_type_inside_nested_message_is_dropped() {
        // BanList.bans[0] with `name` (field 3) as a varint.
        let entry = [0x0a, 0x01, 0x01, 0x10, 0x20, 0x18, 0x07];
        let mut list = vec![0x0a, entry.len() as u8];
        list.extend_from_slice(&entry);
        match decode(MessageType::BanList, &list).unwrap() {
            (Message::BanList(bans), true) => {
                assert_eq!(bans.bans.len(), 1);
                assert_eq!(bans.bans[0].name, None);
                assert_eq!(bans.bans[0].mask, 0x20);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn unknown_group_is_kept_and_invalid_utf8_is_repaired() {
        let payload = [0x2a, 0x03, 0x68, 0xff, 0xfe, 0x4b, 0x08, 0x07, 0x4c];
        match decode(MessageType::TextMessage, &payload).unwrap() {
            (Message::TextMessage(text), true) => assert_eq!(text.message, LOSSY),
            other => panic!("unexpected {other:?}"),
        }
        // The group itself is copied byte for byte.
        let repaired = repair(fields(MessageType::TextMessage), &payload, 0).unwrap();
        assert!(repaired.ends_with(&[0x4b, 0x08, 0x07, 0x4c]));
        // A valid message with an unknown group needs no repair at all.
        let valid = [0x2a, 0x02, b'h', b'i', 0x4b, 0x08, 0x07, 0x4c];
        assert_eq!(repair(fields(MessageType::TextMessage), &valid, 0), None);
    }

    #[test]
    fn unbalanced_group_keeps_original_error() {
        for payload in [&[0x4b, 0x08, 0x07][..], &[0x2a, 0x03, 0x68, 0xff, 0xfe, 0x4b, 0x08, 0x07][..]] {
            let expected = mumble_proto::tcp::TextMessage::decode(payload).unwrap_err();
            let error = decode(MessageType::TextMessage, payload).unwrap_err();
            assert_eq!(error.to_string(), format!("failed to decode message payload: {expected}"));
        }
        // An end tag that closes a different group is just as malformed.
        assert_eq!(repair(fields(MessageType::TextMessage), &[0x2a, 0x01, 0xff, 0x4b, 0x54], 0), None);
        // A stray end-group tag without a start.
        assert_eq!(repair(fields(MessageType::TextMessage), &[0x2a, 0x01, 0xff, 0x4c], 0), None);
    }

    /// `nesting` unknown groups (field 9) inside each other around a byte, after an invalid string so a
    /// repair is needed.
    fn nested_groups(nesting: usize) -> Vec<u8> {
        let mut payload = vec![0x2a, 0x03, 0x68, 0xff, 0xfe];
        payload.extend(std::iter::repeat_n(0x4b, nesting));
        payload.extend_from_slice(&[0x08, 0x07]);
        payload.extend(std::iter::repeat_n(0x4c, nesting));
        payload
    }

    #[test]
    fn group_scan_depth_is_capped() {
        let table = fields(MessageType::TextMessage);
        // The limit is the one of a real decode: 99 nested groups pass, 100 do not.
        assert!(repair(table, &nested_groups(99), 0).is_some());
        assert!(matches!(decode(MessageType::TextMessage, &nested_groups(99)), Ok((_, true))));
        for nesting in [100, 101] {
            assert_eq!(repair(table, &nested_groups(nesting), 0), None);
            assert!(decode(MessageType::TextMessage, &nested_groups(nesting)).is_err());
        }
    }

    #[test]
    fn structurally_malformed_payloads_are_not_repaired() {
        let table = fields(MessageType::TextMessage);
        let bad_string = [0x2a, 0x03, 0x68, 0xff, 0xfe];
        for tail in [
            &[0x00, 0x01][..],       // field number 0
            &[0x2f][..],             // reserved wire type 7
            &[0x2e][..],             // reserved wire type 6
            &[0x08, 0xff][..],       // truncated varint
            &[0x12, 0x05, 0x01][..], // length beyond the end
            &[0x0d, 0x01, 0x02][..], // truncated fixed32
            &[0x09, 0x01][..],       // truncated fixed64
            &[0x12][..],             // key without a length
        ] {
            let mut payload = bad_string.to_vec();
            payload.extend_from_slice(tail);
            assert_eq!(repair(table, &payload, 0), None, "{tail:02x?}");
            assert!(decode(MessageType::TextMessage, &payload).is_err(), "{tail:02x?}");
        }
    }

    #[test]
    fn the_depth_limit_stops_the_message_recursion() {
        let table = fields(MessageType::TextMessage);
        assert_eq!(rewrite(table, &[0x2a, 0x03, 0x68, 0xff, 0xfe], RECURSION_LIMIT).err().map(|_| ()), Some(()));
        assert!(rewrite(table, &[0x2a, 0x03, 0x68, 0xff, 0xfe], RECURSION_LIMIT - 1).unwrap().is_some());
    }
}
