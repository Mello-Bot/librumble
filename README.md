# librumble

A from-scratch Rust implementation of the Mumble client protocol, split into small crates:

- `mumble-proto` - Protobuf message types generated from `proto/` (TCP control channel and UDP voice).
- `mumble-crypto` - OCB2-AES128 voice encryption primitives.
- `mumble-client` - framing, TLS, handshake, ping, voice (Opus) and a connection API on top of tokio.
- `mumble-server` - reserved for optional server-side support (behind the `server` feature of `mumble-client`).

## Status

Unpublished and early-stage: the protocol layers are implemented and have been checked against a real
Mumble 1.5 server, but the API may still change. Design notes and per-step logs live in `porting/`.

A live compatibility check is available as an example; it needs a reachable server:

```sh
MUMBLE_TEST_HOST=... MUMBLE_TEST_PASSWORD=... cargo run -p mumble-client --example live_compat
```

## Licence

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. The files in
`proto/` come from Mumble and are BSD 3-clause licensed (see `proto/README.md`).
