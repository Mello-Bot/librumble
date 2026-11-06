use std::io;

fn main() -> io::Result<()> {
    let proto_files = ["../../proto/MumbleTCP.proto", "../../proto/MumbleUDP.proto"];
    let include_dirs = ["../../proto"];

    let file_descriptor_set = protox::compile(proto_files, include_dirs)
        .map_err(io::Error::other)?;

    prost_build::Config::new()
        .skip_protoc_run()
        .compile_fds(file_descriptor_set)?;

    for proto_file in proto_files {
        println!("cargo:rerun-if-changed={proto_file}");
    }

    Ok(())
}
