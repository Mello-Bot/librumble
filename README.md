# librumble

A from-scratch Rust implementation of the Mumble client protocol, split into small crates:

- `mumble-proto` - Protobuf message types generated from `proto/` (TCP control channel and UDP voice).
- `mumble-crypto` - OCB2-AES128 voice encryption primitives.
- `mumble-client` - framing, TLS, handshake, ping, voice (Opus) and a connection API on top of tokio.
- `mumble-server` - reserved for optional server-side support.

> [!WARNING]
> **AI-written code.** This library is "vibe-coded": its code, tests and documentation were written almost
> entirely by AI coding agents (Claude Code). A human maintainer set the goals, took the design decisions and
> approved every merge, and the work followed a written process (plans, adversarial reviews, tests,
> conformance runs against a real Mumble server), recorded in `porting/`. No independent human expert has
> audited the code, the cryptography (OCB2-AES128) and the TLS handling included.
>
> Use it at your own risk: it is provided "as is", without warranty of any kind (see the licences). Review it
> yourself before relying on it where a defect or a security flaw could cause harm.

## Status

Early-stage: the protocol layers are implemented and have been checked against a real Mumble 1.5 server,
but the API may still change between releases. The crates are not published on crates.io; depend on them
through git, pinned to a tag or a commit:

```toml
mumble-client = { git = "https://github.com/Mello-Bot/librumble", tag = "v2.1.17" }
```

Design notes and per-step logs live in `porting/`.

Suitable as the base of a long-running client or bot:

- Incoming frames are bounded (`FrameLimit`, default the protocol maximum `0x7fffff`, adjustable per
  connection) and `next_event` is cancel-safe, so it can sit in a `select!` arm.
- Each message is written from one reused buffer with a single write call; a connection splits into a reader
  and a writer half for separate tasks (`Connection::into_split`).
- The connection tracks the server's text and image limits and refuses an over-limit message with a
  recoverable `SendError::Rejected` (nothing written, connection usable); only `SendError::Failed` is fatal.
- TLS client certificates are supported (`tls::client_config_with_client_auth`).
- The official client's time rules are available with its defaults (`connect::Timeouts`): TCP connect plus
  TLS handshake under a 30 s window per address (`connect::connect_host`, `connect::connect_address`), the
  Mumble handshake bounded at 25 s (`Connection::establish`), and a keep-alive timer that declares the
  connection dead at the fifth tick with four pings unanswered (`ping::KeepAlive`). An optional overall
  deadline caps every stage and the error still names the stage that timed out. The connection itself runs
  no timer; retrying and connection budgets stay with the caller.
- The voice hot path can run without heap allocations: `VoiceSession::encode_audio_frame_into`,
  `encode_ping_into`, `decode_packet_into`, `decode_packet_raw_ref` and their tunnel counterparts work in
  buffers the caller reuses, also for rejected and malformed packets (proven by a counting-allocator test);
  the owned-result functions allocate only what they return. The session's voice buffers are wiped on drop.
- The official client's voice transport rule is available without I/O (`transport::TransportPolicy`): start
  on UDP, fall back to the TCP tunnel when the good-packet counters of either direction stop rising (20 s and
  4 UDP pings), keep probing UDP and return when 4 datagrams got through each way, Force TCP, and a hint of
  what to remember per server (the caller persists it). Upstream's crypt-resync rule is `voice::ResyncRule`.
- The server certificate can be verified by the application's policy, which the library does not hold:
  `tls::CertificatePin` (`sha256:<hex>` of the leaf certificate), `tls::pin_server_certificate` (a pinned
  handshake that fails before any Mumble message), `tls::pin_or_pkix_server_certificate` (the official client's
  "valid, or pinned", with roots the application supplies), and `tls::peer_pin` and the typed
  `CertificatePinMismatch` to record the first certificate of a server without interaction (trust on first use,
  for a client with no user) or to show it. `tls::client_config` still accepts any certificate.
- `connect::connect_host_with` takes the caller's connection budget: it awaits a reservation per resolved
  address, and the reservation's hook dates the TCP connect. A `VoiceSession` keeps at most
  `max_decoders()` Opus decoders (256 by default, least recently heard dropped first); the legacy varint is
  decoded without recursion and a tunnelled voice payload above `MAX_UDP_PACKET_SIZE` is refused.
  `CryptSetupUpdate` wipes its key on drop and `mumble_proto::tcp::CryptSetup` implements `Zeroize`.
- Secrets (passwords, tokens, voice keys) are redacted in `Debug` output. `handshake::Credentials` is a builder over
  wiping buffers, and a received `CryptSetup` travels in `message::SecretCryptSetup`, which wipes itself on drop, as
  do the read-path copies of its frame (`porting/WP-L07.md` lists what stays out of reach).
- The state a server sends before `ServerSync` is bounded (`handshake::HandshakeLimits`, set with
  `ConnectionOptions::with_handshake_limits`), a `ServerSync` without a session ends the handshake, a refusal is a
  typed `handshake::Reject`, and datagrams above `voice_crypto::MAX_DATAGRAM_LEN` are refused before decryption.
- The codec API is typed (`codec::Channels`, `Vbr`, `PhaseInversion`) and the public error enums are
  `#[non_exhaustive]`. The release that brought these changes is breaking; `porting/MIGRATION-L07.md` lists every change
  and the notes per consumer.

Opus is bound through the `opus` 0.4 crate over `opusic-sys`, which vendors and statically links libopus
1.6.1: building needs a C compiler and CMake, and nothing from the system. The work package log is
`porting/WP-L01.md`.

A live compatibility check is available as an example; it needs a reachable server:

```sh
MUMBLE_TEST_HOST=... MUMBLE_TEST_PASSWORD=... cargo run -p mumble-client --example live_compat
```

## Security

`tls::client_config` accepts any server certificate: a client built on it sends its password to whoever
answers, a man in the middle included. Verify the server with `tls::pin_server_certificate` or
`tls::pin_or_pkix_server_certificate` (see above). The open items, security ones included, are listed in
`porting/FOLLOW-UPS.md`.

Please report vulnerabilities privately, through the repository's "Security" tab, rather than in a public
issue.

## Sources

librumble ports and completes these projects, which served as references for the protocol and its behaviour:

- [libmumble](https://github.com/mumble-voip/libmumble), the Mumble protocol library this project ports.
- [Mumble](https://github.com/mumble-voip/mumble), the official client and server: the behaviour libmumble
  does not cover (timeouts, keep-alive, UDP and TCP-tunnel voice transport, crypt resync, certificate trust)
  follows it, and the protocol definitions in `proto/` come from it.
- [pymumble-typed](https://github.com/Mello-Bot/pymumble-typed), used in the early phases to compare the
  wire format and the order of messages.

## Licence

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

Parts of this project are derived from libmumble, Copyright (C) 2022 The Mumble Developers, and are
distributed under the BSD 3-clause licence; its full text, which must be kept, is in
[LICENSE-BSD-libmumble](LICENSE-BSD-libmumble). The files in `proto/` come from Mumble and are BSD 3-clause
licensed as well (see `proto/README.md`).
