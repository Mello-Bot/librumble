# Follow-ups

The register of librumble's open items: decisions that wait for the owner, work requested by a consumer (rumble,
librumble-bot) and technical items nobody works on. The columns and the status legend are those of
`librumble-bot/docs/FOLLOW-UPS.md`; an item a consumer asked for also has a row there, with the status *upstream*.

**Status legend.** *owner* (needs an owner decision, not yet asked), *open* (nobody works on it, or planned in the wave
named), *upstream* (another repository does the work), *accepted* (a known limit kept on purpose), *watch* (no action
until something changes). A row that is closed moves to "Closed" at the end with what closed it.

Waves (owner, 2026-12-11): wave 1 is additive only (WP-L06); wave 2 is one release with every breaking change, with the
consumers' pins moved together.

## Open

| Id | Item | Source | Status |
| --- | --- | --- | --- |
| F-R1-8 | Project rules not enforced by tools: no workspace `[lints]` table, missing docs (161 items in `mumble-client`), `#[allow]` without `reason` | review 8 | owner |
| F-R1-13 | Comments that are not timeless, and 21 references to `PORTING.md`, which is not in the repository | review 13 | owner |
| F-R1-10b | SPKI pins (`CertificatePin` constructor over the public key; needs an X.509 parser) | WP-L06 D-2 | open |
| F-R1-10c | Check Grumble against the 1024-byte tunnel limit | WP-L06 plan 2.1 | open |
| F-R1-10d | The bot's certificate support and its default policy (pins, roots, first-use record) | WP-L06 D-14 | upstream (librumble-bot) |
| F-R1-10e | near stores a pin per Mumble client or records the first certificate, and shows a changed one | WP-L06 D-14 | upstream (near) |
| F-R1-5b | Measure the libopus decoder state size (`opus_decoder_get_size`) and correct the estimate in the rustdoc of `DEFAULT_MAX_DECODERS` | WP-L06 D-6 | open |
| F-R1-A1 | Shared server-state model (roster reducer): rumble (`state/roster.rs`) and librumble-bot (`state/apply.rs`) each have one, with different `ChannelRemove` semantics. Against PORTING §10: a separate plan and an ADR after both waves (owner, 2026-12-11) | review "b" 1; librumble-bot review A1 | owner (separate plan) |
| F-R1-A2 | Blob model (empty, inline or hash field; Murmur's 128 UTF-16 rule; `RequestBlob` answer recognition); rumble does not handle hash-only textures | librumble-bot review A2 | open |
| F-R1-A3 | Adaptive frame limit after `ServerConfig` in `Connection`/`ConnectionReader` | librumble-bot review A3 | open |
| F-R1-A4 | Typed `PermissionDenied` kinds (the typed `Reject` half is closed by WP-L07; the bot already types `PermissionDenied`, an additive method later) | librumble-bot review A4 | open |
| F-R1-A5 | A small voice driver: decrypt-IV answer, resync request, UDP ping numbering and RTT (`PingClock`), also filling the `Ping` fields `PingStats` lacks | review "b" 5; librumble-bot review A5 | open |
| F-R1-W3 | `udp::peek_audio_sender(&[u8]) -> Option<u32>`, so the bot drops its hand-written varint parser | librumble-bot review W3 | open |
| F-R1-W4 | Return the frame length with `Event::Message` (or `ConnectionReader::last_frame_len()`), so the bot stops recomputing it | librumble-bot review W4 | open |
| F-R1-W5 | An `establish` option that waits for the first `ServerConfig` after `ServerSync` | librumble-bot review W5 | open |
| F-R1-UDP | The UDP socket loop around `VoiceSession`, duplicated in both consumers; the library owns no socket by choice. Low priority, behind a feature if the owner wants it | review "b" 6 | owner |
| F-L07-1 | A decoded `Message::Authenticate` keeps the password and tokens in plain `String`s: a written exception of the rule that secrets live in wiping types (a client never receives one; it matters for `mumble-server`) | WP-L07 plan R7-08 | deferred (reopened by `mumble-server`) |
| F-L07-2 | Copies of `CryptSetup` key material that are not wiped: rustls's own buffers, the exact-read functions (`tcp::read_frame`, `message::read_message`), a repeated `bytes` field in one payload, stack copies, copies the consumers keep, swap. prost's intermediate `Bytes` copy of a `bytes` field was found by the scanning-allocator test and is wiped (`WipingSlice`) | WP-L07 plan section 3.3 | accepted (known limits) |
| F-L07-3 | One frame being decoded is outside the handshake byte estimate: decoding can make it up to about 16 times larger (empty repeated strings) before it can be measured | WP-L07 plan section 3.4 | accepted (belongs with F-R1-A3, the adaptive frame limit) |

## Closed

| Id | Item | Closed by |
| --- | --- | --- |
| F-R1-2 | `CryptOcb2::decrypt` authenticated nothing with an empty tag and panicked with one longer than 16 bytes (inherited from libmumble) | fix(mumble-crypto)! of Mello-Bot/librumble#9: the tag is always authenticated |
| F-R1-10g | A verifier that refuses every server certificate and reports the presented one in a `CertificatePinMismatch`, so that a client with no roots and no pin needs no sentinel pin (rumble's `client_cert_tls::no_roots_sentinel`, 32 zero bytes) | feat(tls): `refuse_server_certificate`, tests `a_refusing_config_refuses_the_server_and_reports_its_certificate` and `a_refusing_config_replaces_a_pinned_verifier`; rumble drops its sentinel when it moves its pin |
| F-R1-1 | Recursive decode of the legacy `0xF8` varint marker (`udp/legacy.rs`) and an unbounded `UDPTunnel` payload: a server that claims to be pre-1.5 can abort the process (stack overflow, reproduced) | fix(legacy-udp) and fix(voice) of WP-L06; a distinct error for over-nested markers is wave 2 (row below) |
| F-R1-5 | One Opus decoder per server-chosen `sender_session`, without a cap | feat(voice) of WP-L06 |
| F-R1-9 | `connect_host` dials every resolved address with no hook to reserve a connection budget per address (librumble-bot W2) | feat(connect) of WP-L06; the bot adopting it is a librumble-bot row |
| F-R1-10 | No help to pin or verify the server certificate; the bot verifies nothing. The method (TOFU, configured fingerprint, both) is decided on the WP-L06 plan | feat(tls) of WP-L06 (library part); the bot and near use it in their own work packages (D-14) |
| F-R1-11 | `late`/`lost` counters can go below zero and wrap to `u32::MAX` | fix(voice-crypto) of WP-L06 |
| F-R1-12 | `Debug` missing on `VoiceSession`, `VoiceCryptState`, `CryptOcb2`, `Encoder`, `Decoder` (redacted where secret) | feat(voice) and feat(mumble-crypto) of WP-L06 |
| F-R1-14 | `unwrap`/`assert` without a justification in library code | refactor(legacy-udp) and docs(voice-crypto) of WP-L06 |
| F-R1-P | `impl From<&VoiceCryptState> for PingStats`: both consumers build `PingStats` by hand | feat(ping) of WP-L06 |
| F-R1-10f (librumble-bot F-B05-6) | The rustdoc of the pin verifiers does not say that a matching pin is accepted before and without PKIX (no expiry, name or chain check), so a pin remembered from a PKIX acceptance could be passed as an accepting pin | docs(tls) and test(tls) of the pin-docs change: `# Security` sections on `pin_server_certificate`, `pin_or_pkix_server_certificate` and the verifier; tests `a_matching_pin_is_accepted_without_pkix_checks_of_expiry`, `..._of_the_name`, `a_matching_pin_is_still_refused_when_the_key_is_not_proven` |
| F-R1-3 | `handshake::Credentials` keeps the password and tokens in public, cloneable, never-zeroed `String`s (librumble-bot works around it, W1) | `feat(handshake)!` of WP-L07: `Credentials` is a builder over wiping buffers with a redacted `Debug` |
| F-R1-4 | OCB2 key and nonces travel in cloneable, never-zeroed types (`CryptSetup`, `HandshakeOutcome`, `Message`/`Event`). Wave 1 (WP-L06) did `CryptSetupUpdate` (zeroized on drop, `Clone` kept) and `Zeroize` for `CryptSetup`, so consumers wipe the copies they own; `Drop` on the prost type, `HandshakeOutcome`, `Message` and `Event` is breaking (E0509 in `CryptSetup { .., ..Default }` and in moves out of `HandshakeOutcome`) and moves to wave 2, with findings 3 and 17 | `feat(voice)!` and `fix(tcp)` of WP-L07: `SecretCryptSetup` (self-wiping, in `Message`, `HandshakeOutcome`, `VoiceSession`); residuals in F-L07-2 |
| F-R1-6 | State collected during the handshake, before `ServerSync`, has no limit | `feat(handshake)!` of WP-L07: `HandshakeLimits` (65,536 distinct channels, 65,536 distinct users, 16 MiB estimated) |
| F-R1-7 | Public error enums are not `#[non_exhaustive]`, unlike `ConnectError` | `refactor!` of WP-L07: the public error enums are `#[non_exhaustive]` (doc tests per enum) |
| F-R1-15 | Rough edges of the public API (`Channels` instead of `u8`, `&mut self` getters, `bool` toggles, unused `_now`, `ServerSync` without session becoming 0, `Reject` printed with `{:?}`) | `feat(codec)!`, `feat(handshake)!` and `refactor(transport)!` of WP-L07: `Channels`, `Vbr`, `PhaseInversion`, `&self` getters, `MissingSession`, typed `Reject`, `on_udp_ping_sent()` |
| F-R1-16 | Reserved or parallel surface: empty `openssl` feature, empty `server` crate, deprecated `UdpFallbackPolicy`, unbuffered free functions duplicating `Connection` | `refactor!` of WP-L07: features `openssl` and `server`, `UdpFallbackPolicy`, `perform_handshake` and `ping::send_ping` removed |
| F-R1-17 | Generated protocol types in the public API (`Message`, `HandshakeOutcome`, `VoiceSession::new`) | `feat(voice)!` of WP-L07 (rule of plan section 3.3: generated types stay where they are the wire) |
| F-R1-1b | A distinct error for a legacy varint that nests the `0xF8` marker more than 8 times (reported as `UnexpectedEof`, as upstream's single validity flag) | `feat(legacy-udp)!` of WP-L07: `VarintError::TooManyNegationMarkers` |
| F-R1-1c | `DecryptError::TooLong`: a pre-decryption limit on UDP datagrams (1024 like the official client, or 1028 like Murmur's largest), treated by `ResyncRule` as neither failure nor good | `feat(voice-crypto)!` and `feat(voice)` of WP-L07: `DecryptError::TooLong`, `MAX_DATAGRAM_LEN`, `ResyncRule::observe_datagram` |
| F-R1-4b | Wiping librumble's own read-path copies of a `CryptSetup` frame (`tcp.rs` frame buffer); rustls's own buffers stay out of reach | `fix(tcp)` of WP-L07: the read-path copies of a `CryptSetup` frame are wiped (residuals in F-L07-2) |
| F-R1-4c | A second `CryptSetup` during the handshake overwrites the first in `HandshakeOutcome` without wiping it (`handshake.rs:329`) | `feat(voice)!` of WP-L07: a second `CryptSetup` replaces the first and the replaced one wipes itself |
