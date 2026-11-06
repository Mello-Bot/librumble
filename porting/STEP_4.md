# STEP_4: TLS

## Status
DONE

## Goal
Wrap STEP_2's framing in TLS (§6.1 point 1: "TCP connect + TLS handshake" happens before
`Version`/`Authenticate`), with the `rustls` backend as default, per the master roadmap's step 4
(`libmumble/porting/PORTING.md` §12). Central requirement per §8: the transport must **accept any
peer certificate** (self-signed, expired, hostname-mismatched), matching `libmumble/src/TLS.cpp`'s
`verifyCallback` — Mumble's trust model leaves the actual trust decision (fingerprint pinning) to the
application layer, not the TLS transport.

## Master spec
See STEP_1.md's "Master spec" note — `libmumble/porting/PORTING.md` stays read-only; this repo owns
only its own execution logs. Relevant sections: §8 (TLS transport, in full — the accept-any-cert
requirement and its rationale), §6.1 point 1 (handshake sequence's TLS step), §3.1 (TLS backend feature
flags), §12 step 4.

## Prerequisites
STEP_2 (`tcp::{read_frame, write_frame}`, generic over `AsyncRead`/`AsyncWrite` per DEV-6), STEP_3
(`handshake::perform_handshake`, generic over the same bounds per DEV-8 — specifically so a TLS stream
could satisfy it unchanged, once this step exists).

## Scope

### Included
- `tls.rs`, gated behind the (already-declared, previously-empty) `rustls` feature:
  - `AcceptAnyServerCert`: a `rustls::client::danger::ServerCertVerifier` whose `verify_server_cert`
    unconditionally returns `Ok` — the direct counterpart of `TLS.cpp::verifyCallback` always returning
    `1`. Signature verification itself (`verify_tls12_signature`/`verify_tls13_signature`, i.e. that the
    server actually holds the private key for the certificate it presented) is still delegated to
    `rustls::crypto::{verify_tls12_signature, verify_tls13_signature}` — only the chain-of-trust check
    is skipped, not cryptographic signature validation.
  - `client_config()`: builds a `rustls::ClientConfig` using the `AcceptAnyServerCert` verifier and no
    TLS client certificate.
  - `connect()`: performs the TLS handshake over an already-TCP-connected, generic
    `AsyncRead + AsyncWrite` stream, returning a `tokio_rustls::client::TlsStream<IO>` (which itself
    implements `AsyncRead + AsyncWrite`, so `handshake::perform_handshake` runs over it unchanged).
  - `peer_certificates()`: exposes the peer's certificate chain (leaf first) for a future caller to
    implement fingerprint pinning on top — mirrors the fork's `Connection::peerCert()` (§8).
- Crypto provider: `aws-lc-rs` (rustls's own upstream default) — user's explicit choice over `ring`,
  made aware this pulls in `aws-lc-sys` (a vendored C library requiring `cmake` + a C/C++ toolchain to
  build) on top of the pure-Rust `rustls`/`tokio-rustls` crates.
- Unit tests: an in-process TLS round-trip (client `connect()` against a `rustls::ServerConfig`-backed
  `tokio_rustls::TlsAcceptor`, both ends of a `tokio::io::duplex`) using a **self-signed, untrusted**
  test certificate — proving the accept-any-cert verifier is actually exercised (a default `rustls`
  verifier would reject this handshake) — plus a second test re-running STEP_3's
  `handshake::perform_handshake` over the resulting TLS stream end-to-end, directly demonstrating this
  step's "re-run step 3's state machine over the now-TLS connection" acceptance note.

### Excluded (deferred)
- The `openssl` feature/backend. §8's own text: "absent a concrete reason found during implementation,
  `rustls` + accept-any-cert-verifier should be the default and is expected to be sufficient." No such
  reason surfaced while implementing this step. The `openssl` feature flag continues to exist in
  `Cargo.toml` (unimplemented placeholder, same status it already had after STEP_1) so downstream
  `Cargo.toml` consumers don't need a breaking change if/when it's implemented later.
- Real TCP socket usage (`tokio::net::TcpStream`) — `tls::connect` is generic over
  `AsyncRead + AsyncWrite + Unpin`, same rationale as DEV-6/DEV-8; a real `TcpStream` satisfies it
  unchanged. No example/binary wiring one up yet — that's `COMPAT_TESTING.md`'s job, blocked on this
  step landing (now unblocked).
- Fingerprint pinning / trust-on-first-use policy itself (§8: "the application layer is expected to do
  its own trust decision"). `peer_certificates()` exposes the raw chain; storing/comparing/prompting on
  a remembered fingerprint is an application-layer concern, not this library's — out of scope for the
  whole porting effort's `mumble-client` layer unless PORTING.md says otherwise later.
- `Cert`/`Key` (own client identity certificate generation/import, §3.1's mapping table row) — separate
  concept from the TLS *transport* this step covers; not needed to complete a TLS handshake as a client
  presenting no certificate of its own (`.with_no_client_auth()`).
- TLS client-certificate authentication (mutual TLS) — Mumble's client-cert usage, when present, is for
  the application-layer `Authenticate` flow's certificate-based login, not TLS client-cert auth; nothing
  in §6.1/§8 calls for the TLS layer itself to present a client certificate.

## Original-source references
- `mumble/src/mumble/ServerHandler.cpp:186-190` (`changeState(TLSHandshake);
  qtsSock->startClientEncryption();` — confirms the "connect, then immediately TLS-handshake" ordering
  this step's `connect()` assumes the caller already did the TCP-connect half of).
- `libmumble/src/TLS.cpp:51` (`SSL_VERIFY_PEER | SSL_VERIFY_CLIENT_ONCE`) and `:204-206`
  (`verifyCallback` unconditionally returning `1`) — the exact behavior `AcceptAnyServerCert` mirrors.
- `libmumble/include/mumble/Connection.hpp:54` (`peerCert()`) — the fork's public accessor this step's
  `peer_certificates()` is the Rust counterpart of.
- `mumble/src/mumble/ServerHandler.cpp:222-227` (`qbaDigest = sha1(qsc.publicKey().toDer())` —
  confirms Mumble's own fingerprint convention operates on the DER-encoded public key; noted here for
  whoever eventually implements pinning on top of `peer_certificates()`, not acted on in this step).

## C++ → Rust mapping
| C++ element | Rust counterpart | Crate/module |
|---|---|---|
| `TLS` (`libmumble/src/TLS.{hpp,cpp}`), OpenSSL-backed | `tokio_rustls::client::TlsStream` via `tls::connect` | `mumble-client::tls` |
| `TLS.cpp::verifyCallback` (`:204-206`, always returns `1`) | `AcceptAnyServerCert::verify_server_cert` (always `Ok`) | `mumble-client::tls` |
| `Connection::peerCert()` (`Connection.hpp:54`) | `tls::peer_certificates` | `mumble-client::tls` |
| `qtsSock->startClientEncryption()` (`ServerHandler.cpp:190`) | `tls::connect` | `mumble-client::tls` |

## Tasks
- [x] Choose and get sign-off on the `rustls` version (`0.23.42`, latest stable at implementation time)
      and `tokio-rustls` version (`0.26.4`) — no other new crates (`rustls::pki_types` re-export covers
      `ServerName`/`CertificateDer`/`UnixTime`, no direct `rustls-pki-types` dependency needed).
- [x] Get explicit sign-off on the crypto provider choice (`aws-lc-rs` vs `ring`) given its differing
      native build-tool footprint across platforms — user chose `aws-lc-rs` (rustls's own default).
- [x] Wire `rustls`/`tokio-rustls` as `optional = true` dependencies gated by the (pre-existing) `rustls`
      feature in `mumble-client/Cargo.toml` (`rustls = ["dep:rustls", "dep:tokio-rustls"]`).
- [x] `tls.rs`: `AcceptAnyServerCert`, `client_config()`, `connect()`, `peer_certificates()`.
- [x] Wire `#[cfg(feature = "rustls")] pub mod tls;` into `mumble-client`'s `src/lib.rs`.
- [x] Generate a static self-signed test certificate/key pair (ECDSA P-256, via the system `openssl`
      CLI — not a new Cargo dependency) as binary fixtures under `mumble-client/tests/fixtures/` for the
      in-process TLS round-trip tests.
- [x] Unit tests: TLS connect succeeds against the self-signed fixture and exposes its certificate via
      `peer_certificates`; `handshake::perform_handshake` completes end-to-end over the resulting
      `TlsStream`.
- [x] `cargo build --workspace`, `cargo test --workspace` (17 passing tests in `mumble-client`, up from
      15), `cargo clippy --workspace --all-targets` clean — verified both with the `rustls` feature
      (default) and with `--no-default-features --features legacy-udp` (confirms `tls.rs` is correctly
      compiled out when the feature is off).

## Deviations from the spec
- **[DEV-12] The `openssl` feature/backend is not implemented in this step.** See "Excluded" above —
  directly justified by §8's own wording that `rustls` alone is expected to be sufficient absent a
  concrete reason found during implementation, and none surfaced. The feature flag itself remains
  declared in `Cargo.toml` as an unimplemented placeholder (unchanged from its STEP_1 state), so this is
  a scope-narrowing deviation, not a silent drop of the flag.
- **[DEV-13] `tls::connect` is generic over `AsyncRead + AsyncWrite + Unpin`, not hard-wired to
  `tokio::net::TcpStream`.** Same rationale as DEV-6 (STEP_2) and DEV-8 (STEP_3): testable via
  `tokio::io::duplex` without real sockets or a real server, and a real `TcpStream` satisfies the bound
  unchanged. Continues the pattern those two deviations established; not re-litigated per-step from here
  on unless something actually needs `TcpStream` specifically.
- **[DEV-14] Crypto provider is `aws-lc-rs`, not `ring`.** Both are valid `rustls` 0.23 providers,
  `aws-lc-rs` is rustls's own upstream default; explicitly discussed with the user given the two differ
  in native build-tool requirements (`aws-lc-rs` needs `cmake` + a C/C++ toolchain via `aws-lc-sys`;
  `ring` needs only a C compiler, no `cmake`) — relevant to whichever cross-platform build matrix this
  project eventually sets up (`libmumble`'s own CI targets Linux/Windows/macOS). Recorded so a future
  step revisiting build/CI portability knows this was a deliberate, discussed choice, not a default that
  slipped in unexamined.
- **[DEV-15] Self-signed test certificate/key generated via the system `openssl` CLI, embedded as
  static DER fixtures, rather than generated at test-time via a Rust crate (e.g. `rcgen`).** Avoids
  adding a certificate-generation crate as a new dependency just for test fixtures — `Cert`/`Key`
  (§3.1's mapping table, real client-identity certificate generation/import) is explicitly a separate,
  not-yet-reached piece of scope, and pulling in `rcgen` now for tests only would preempt that step's own
  dependency choice. The fixture is a fixed, non-secret, self-signed test-only artifact (no real-world
  trust implications) checked in at `mumble-client/tests/fixtures/self_signed_{cert,key}.der`.

## Acceptance criteria
- [x] TLS `connect()` against a **self-signed, untrusted** certificate succeeds (proving
      `AcceptAnyServerCert` is actually wired in and exercised — a default `rustls` `ClientConfig`
      would reject this exact handshake).
- [x] `peer_certificates()` returns the peer's presented certificate chain, matching the test fixture
      byte-for-byte.
- [x] `handshake::perform_handshake` (STEP_3, unmodified) completes a full `Version` → `Authenticate` →
      `ServerSync` round trip over a `tls::connect()`-produced `TlsStream`, without any change to
      `handshake.rs` itself — confirms the DEV-8/DEV-13 generic-transport design choices actually pay
      off as intended.
- [x] `cargo build --workspace`, `cargo test --workspace`, `cargo clippy --workspace --all-targets` all
      clean, both with the `rustls` feature on (default) and with it off
      (`--no-default-features --features legacy-udp`).

## Notes / open questions carried forward
- Fingerprint pinning (trust-on-first-use, §8's "warn the user if [the certificate] changes") is not
  implemented — `peer_certificates()` only exposes the raw chain. §8 flags the exact
  first-connect-vs-known-cert comparison/prompt UI logic as ⚠️ TO VERIFY / not fully traced in the
  master doc itself; whoever builds the application-facing connection API (STEP 8) should revisit this
  against `mumble/src/mumble/ServerHandler.cpp:222-227`'s SHA-1-of-DER-public-key convention.
- `COMPAT_TESTING.md`'s "Blocking prerequisite: TLS (STEP 4)" section is now stale — this step is the
  thing it was waiting on. Its own status line and phase-1 plan should be revisited before building the
  actual `live_compat.rs` example, but that revisit is deliberately not done as part of *this* step
  (TLS implementation) to keep the two concerns — "does TLS work" vs. "build the real-server test
  client" — in separate, separately-reviewable commits/steps.
