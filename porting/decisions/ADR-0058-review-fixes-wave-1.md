# ADR-0058: librumble — review fixes, wave 1 (WP-L06): certificate verification, bounded decoders, budget hook, key wiping

**Status:** Accepted
**Date:** 2026-12-11
**Deciders:** Project owner
**Plan:** `porting/plans/WP-L06-review-fixes-wave-1.md` (rev. 3), review `WP-L06-review-fixes-wave-1.review.md`

## Context

A Rust review of librumble and its two consumers (2026-12-11) found, among others, a stack overflow that a server can
trigger through the legacy varint, an unbounded number of per-sender Opus decoders, no hook for the consumers'
connection budget in `connect_host`, no way to verify the server certificate (a bot sends its password to any TLS
server), key material left in freed memory, counters that wrap below zero, and missing `Debug` impls. WP-L06 fixes
the wave-1 findings without changing any existing public signature, so both consumers keep compiling. The plan was
reviewed adversarially (0 blocking, 4 major, 9 minor, all answered in rev. 2). The owner answered its open decisions
on 2026-12-11, all as recommended; the one addition concerns unattended bots (D-1).

## Decision

- **D-1 (d) Server certificate: "PKIX valid, or pinned", as the official client, plus the TOFU tools.** The library
  offers `pin_server_certificate` (pins only), `pin_or_pkix_server_certificate` (a chain that validates against roots
  supplied by the application, or a pin), `CertificatePin::of` and `tls::peer_pin` to read the pin of the presented
  leaf after the handshake, and a typed refusal that carries the presented certificate and its pin. The library
  stores nothing and carries no root store. **The owner adds** that bots have no interface: the application must be
  able to accept and record the first certificate of a server without interaction, and to obtain the fingerprint of
  the presented certificate from a refusal. Both are covered by the parts above and by a documented, tested flow.
  Rejected: (a) a `ServerTrustStore` trait called inside the handshake (synchronous I/O in the verifier, policy frozen
  in the library); (b) pins from configuration only (every renewal stops every bot); (c) without PKIX.
- **D-2 (A) What a pin covers:** the DER of the whole leaf certificate (rumble's stored digests, upstream's digest).
  Rejected: (B) SPKI through a parser dependency; (C) SPKI only, incompatible with stored digests.
- **D-3 (A) Where SHA-256 comes from:** `aws-lc-rs` as a direct, optional dependency of `mumble-client` under feature
  `rustls`. Rejected: (B) the provider's hash through a cipher suite (indirect, fallible); (C) `sha2` (a new package).
- **D-4 (A) Text form of a pin:** `sha256:` and the lower-case hex digest. Rejected: (B) `sha256-<base64>`;
  (C) `SHA256:<base64>`. *Withdrawn by the amendment of 2026-12-12 below: librumble defines no text form.*
- **D-5 (A) Budget hook:** `connect::connect_host_with(.., acquire)`; `acquire(address)` is awaited before each
  address and yields that attempt's `on_tcp_connected` hook; the wait is bounded by the overall deadline and reported
  as `ConnectStage::Budget`. Rejected: (B) a trait with a permit; (C) a synchronous notification (cannot wait).
- **D-6 (A) Decoders:** a public cap, default 256, least-recently-heard eviction, capacity reserved when the cap is
  set. Rejected: (B) an error variant (breaking); (C) only declared senders (needs the user list).
- **D-7 (A) Nested negation markers:** upstream's rule, up to 8, a ninth is an error. Rejected: (B) one marker.
- **D-8 (B) UDP datagram size:** no limit in wave 1 (a limit needs its own `DecryptError` variant, breaking until
  finding 7); tunnelled payloads above `MAX_UDP_PACKET_SIZE` are refused. Rejected: (A) a limit now.
- **D-9 (A) Key wiping:** `CryptSetupUpdate` zeroizes on drop; the prost `CryptSetup` implements `Zeroize`, no
  `Drop`; `Drop` on `CryptSetup`, `HandshakeOutcome`, `Message`, `Event` is wave 2. Row F-R1-4 is corrected
  accordingly. Rejected: (A+) wiping constructors; (B) a free function only; (D) `Drop` now (breaking).
- **D-10 (A) `zeroize`** recorded as an accepted dependency of `mumble-client` and `mumble-proto`.
- **D-11 (B) Counters:** `late`/`lost` follow upstream's code to the letter (a negative delta is subtracted only when
  the counter is strictly greater). Rejected: (A) a floor at zero (deviates from upstream).
- **D-12 (A) Order with Mello-Bot/librumble#9:** the tasks that touch `voice_crypto.rs` and `mumble-crypto`
  (L11, L12, L14) start after that PR has merged. Its `fix(mumble-crypto)!` makes the release that carries wave 1
  a major one.
- **D-13 (A) Consumers:** they align in their own work packages, when the owner says so.
- **D-14 (B) Policy of an unattended bot:** decided by the work packages of the bot and of near; the library decides
  no policy.

## Dependencies

| Dependency | Where | Reason | Licence | Build |
| --- | --- | --- | --- | --- |
| `aws-lc-rs` 1.x | `mumble-client`, optional, feature `rustls` | SHA-256 of the certificate for `CertificatePin`, the only place that names the hash | ISC AND (Apache-2.0 OR ISC) (`aws-lc-sys` adds OpenSSL-style terms) | Already compiled and linked as rustls's provider, musl verified (ADR-0012 D6); no new package in `Cargo.lock` |
| `zeroize` 1.9 (feature `derive`) | `mumble-client` (present since the import commit, recorded here), `mumble-proto` | Wiping key material on drop; `Zeroize` for the prost `CryptSetup` | Apache-2.0 OR MIT | Pure Rust, `no_std`, already in the lock |

No root-certificate dependency is added: the roots for the PKIX path belong to the application.

## Consequences

- librumble gains additive API only: `connect_host_with`, `ConnectStage::Budget`, the certificate pins and the
  pinning verifiers of `tls`, `voice::{DEFAULT_MAX_DECODERS}` with the decoder cap accessors, `Zeroize` on
  `CryptSetupUpdate` and on the prost `CryptSetup`, `From<&VoiceCryptState> for PingStats`, `Debug` on the voice,
  codec and crypto types. Existing behaviour changes only for input that was wrong: more than eight nested varint
  markers, tunnelled payloads above 1024 bytes, `late`/`lost` below zero.
- Crypto-agility (RFC 7696): the pin hash is named in one place (`PinAlgorithm`, a closed `#[non_exhaustive]` set
  chosen by the application), carried by the data (the `algorithm()` stored next to the digest; see the amendment of 2026-12-12) and replaceable by adding a variant; SHA-1 is
  deliberately absent.
- The consumers align afterwards: the bot adds pins, roots and a default policy, near stores a pin per client or
  records the first certificate; rumble keeps its own trust-store format and may use
  `CertificatePin::from_digest` for the comparison.

## Residuals

- **R-1** Zeroization is partial: rustls's plaintext buffers, the frame reader's buffer and stack copies of `Copy`
  arrays are not wiped; consumers wipe the prost copies they own.
- **R-2** A pin covers the whole certificate, so a renewed certificate with no PKIX path needs a new pin (several
  pins allow a planned change).
- **R-3** A UDP datagram limit before decryption and a distinct error for over-nested varints are wave 2.

## Amendment (owner, 2026-12-12): no text form for pins

The owner does not want librumble to define a storage or serialization format for certificate pins. Storing pins is
the client's job: rumble keeps its own file format, near stores fingerprints in its database; a format in the library
would impose one on every client. D-4 is withdrawn.

- `CertificatePin` no longer implements `Display` or `FromStr`; the private `PinAlgorithm::from_name` is gone.
  The structured API stays: `of`, `from_digest`, `algorithm`, `digest`, `matches`, and `PinAlgorithm` with `name`,
  `digest_len` and a `Display` that is a plain label for logs, not a storage format.
- The application stores `algorithm()` and `digest()` in its own format and rebuilds the pin with
  `CertificatePin::from_digest`. Keeping the algorithm next to the digest is still what makes a stored pin
  crypto-agile; the library only no longer prescribes how the two are written.
- `PinParseError` had one reachable case left, the wrong length from `from_digest`; it is replaced by the struct
  `PinLengthError { algorithm, expected, found }` (`#[non_exhaustive]`, public fields, read-only outside the crate):
  one error with one meaning needs no enum, and the name no longer speaks of parsing, which the library no longer does.
- `Debug` for `CertificatePin` prints `CertificatePin { algorithm: Sha256, digest: "<hex>" }`, a debug-only shape.
- The removal is breaking, done outside wave 2 because no consumer used the text form (rumble, librumble-bot and near
  were checked) and no consumer pin had moved to the WP-L06 merge (`27e057e`) yet. Register row F-R1-10f.
