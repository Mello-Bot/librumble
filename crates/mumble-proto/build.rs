use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::path::PathBuf;

use protox::prost_reflect::{DescriptorPool, FieldDescriptor, Kind, MessageDescriptor};

/// The proto file whose messages get a field table; its package is the prefix of every full name.
const TCP_PROTO: &str = "MumbleTCP.proto";

fn main() -> io::Result<()> {
    let proto_files = ["../../proto/MumbleTCP.proto", "../../proto/MumbleUDP.proto"];
    let include_dirs = ["../../proto"];

    // The same settings as `protox::compile`, so the descriptor set given to prost-build (and with it the
    // generated message code) is the one it always was.
    let mut compiler = protox::Compiler::new(include_dirs).map_err(io::Error::other)?;
    compiler.include_source_info(true).include_imports(true);
    compiler.open_files(proto_files).map_err(io::Error::other)?;

    // `CryptSetup` carries the OCB2 key and nonces: it implements `Zeroize` (not `Drop`, which would break
    // struct-update syntax and moves out of the message) so a consumer can wipe the copies it owns.
    prost_build::Config::new()
        .type_attribute("MumbleProto.CryptSetup", "#[derive(::zeroize::Zeroize)]")
        .skip_protoc_run()
        .compile_fds(compiler.file_descriptor_set())?;

    let pool = compiler.descriptor_pool();
    let table = generate_field_table(&pool)?;
    // The table must not depend on hash-map iteration order or any other run-to-run variation.
    if table != generate_field_table(&pool)? {
        return Err(io::Error::other("the generated field table is not deterministic"));
    }
    let out_dir = std::env::var_os("OUT_DIR").ok_or_else(|| io::Error::other("OUT_DIR is not set"))?;
    std::fs::write(PathBuf::from(out_dir).join("tcp_fields.rs"), table)?;

    for proto_file in proto_files {
        println!("cargo:rerun-if-changed={proto_file}");
    }

    Ok(())
}

/// The messages of `MumbleTCP.proto`, nested ones included, in descriptor order.
fn tcp_messages(pool: &DescriptorPool) -> Vec<MessageDescriptor> {
    pool.all_messages().filter(|message| message.parent_file().name() == TCP_PROTO).collect()
}

/// Source of `$OUT_DIR/tcp_fields.rs`: for every message of `MumbleTCP.proto`, the kind of each field as far
/// as the lenient decoder needs it (string, bytes, embedded message, or a scalar with its wire type).
fn generate_field_table(pool: &DescriptorPool) -> io::Result<String> {
    let messages = tcp_messages(pool);
    let index_of: HashMap<&str, usize> =
        messages.iter().enumerate().map(|(index, message)| (message.full_name(), index)).collect();

    let mut out = String::new();
    out.push_str(
        "/// What a field of a `MumbleTCP.proto` message holds, as far as lenient decoding needs to know.\n\
         #[derive(Debug)]\n\
         pub enum FieldKind {\n\
         \x20   /// A `string`: length-delimited, UTF-8 by contract.\n\
         \x20   String,\n\
         \x20   /// A `bytes` field: length-delimited, never inspected.\n\
         \x20   Bytes,\n\
         \x20   /// An embedded message: length-delimited, walked recursively.\n\
         \x20   Message(&'static MessageFields),\n\
         \x20   /// A numeric field. `wire` is its wire type (0 varint, 1 64-bit, 5 32-bit); `packable` is set for\n\
         \x20   /// repeated numeric fields, which may also arrive packed (wire type 2).\n\
         \x20   Scalar { wire: u8, packable: bool },\n\
         }\n\n\
         /// The fields of one message of `MumbleTCP.proto`.\n\
         #[derive(Debug)]\n\
         pub struct MessageFields {\n\
         \x20   /// The full protobuf name, for example `MumbleProto.TextMessage`.\n\
         \x20   pub full_name: &'static str,\n\
         \x20   /// `(field number, kind)` in declaration order.\n\
         \x20   pub fields: &'static [(u32, FieldKind)],\n\
         }\n\n",
    );

    for (index, message) in messages.iter().enumerate() {
        writeln!(out, "static M{index}: MessageFields = MessageFields {{").map_err(io::Error::other)?;
        writeln!(out, "    full_name: {:?},", message.full_name()).map_err(io::Error::other)?;
        out.push_str("    fields: &[\n");
        for field in message.fields() {
            let kind = field_kind(&field, &index_of)?;
            writeln!(out, "        ({}, {kind}),", field.number()).map_err(io::Error::other)?;
        }
        out.push_str("    ],\n};\n\n");
    }

    out.push_str(
        "/// The field table of a message of `MumbleTCP.proto` by its full name, for example\n\
         /// `\"MumbleProto.TextMessage\"`.\n\
         pub fn message_fields(full_name: &str) -> Option<&'static MessageFields> {\n\
         \x20   match full_name {\n",
    );
    for (index, message) in messages.iter().enumerate() {
        writeln!(out, "        {:?} => Some(&M{index}),", message.full_name()).map_err(io::Error::other)?;
    }
    out.push_str("        _ => None,\n    }\n}\n");
    Ok(out)
}

/// The `FieldKind` expression of `field`.
fn field_kind(field: &FieldDescriptor, index_of: &HashMap<&str, usize>) -> io::Result<String> {
    if field.is_group() {
        return Err(io::Error::other(format!(
            "{}: groups are not supported by the field table generator",
            field.full_name()
        )));
    }
    if field.is_map() {
        return Err(io::Error::other(format!(
            "{}: map fields are not supported by the field table generator",
            field.full_name()
        )));
    }
    let scalar = |wire: u8| format!("FieldKind::Scalar {{ wire: {wire}, packable: {} }}", field.is_list());
    Ok(match field.kind() {
        Kind::String => "FieldKind::String".to_owned(),
        Kind::Bytes => "FieldKind::Bytes".to_owned(),
        Kind::Message(message) => match index_of.get(message.full_name()) {
            Some(index) => format!("FieldKind::Message(&M{index})"),
            None => {
                return Err(io::Error::other(format!(
                    "{}: message type {} is not part of {TCP_PROTO}",
                    field.full_name(),
                    message.full_name()
                )));
            }
        },
        Kind::Int32 | Kind::Int64 | Kind::Uint32 | Kind::Uint64 | Kind::Sint32 | Kind::Sint64 | Kind::Bool => scalar(0),
        Kind::Enum(_) => scalar(0),
        Kind::Fixed64 | Kind::Sfixed64 | Kind::Double => scalar(1),
        Kind::Fixed32 | Kind::Sfixed32 | Kind::Float => scalar(5),
    })
}
