# WP-L06: review fixes, wave 1 (additive only)

## Status
T0-T10 are done on the work branch `claude/vibrant-planck-m2scxi-wp-l06` (pushed), on top of `main` at `2d8949fc`
(Mello-Bot/librumble#9, the OCB2 tag fix, is merged, so D-12 is met and T8-T10 are included). T11 (consumer checks)
is done within the limits stated below. Not done: the reviewer's Murmur conformance run (column C of the plan), which
the plan assigns to the reviewer. The register rows are in `porting/FOLLOW-UPS.md` (see the end).

## Goal
Fix the wave-1 findings of the Rust review of 2026-12-11 without changing any existing public signature. Plan:
`porting/plans/WP-L06-review-fixes-wave-1.md` (rev. 3) and its review; decisions: `porting/decisions/ADR-0058-review-fixes-wave-1.md`
(all as recommended; the owner's addition under D-1: unattended bots must be able to accept and record the first
certificate and to read the fingerprint of a refused one).

## What changed

| Task | Change | Commit |
| --- | --- | --- |
| T0 | Plan rev. 3 "Accepted" with the owner decisions; ADR-0058 | `docs(porting): accept the WP-L06 plan and record ADR-0058` |
| T1 | `VarintReader::read_u64` decodes `0xF8` markers in a loop; a ninth nested marker is `UnexpectedEof` | `fix(legacy-udp): decode the 0xF8 varint marker without recursion` |
| T2 | Tunnelled voice above `MAX_UDP_PACKET_SIZE` is `UnrecognizedPacket` | `fix(voice): refuse tunnelled voice larger than MAX_UDP_PACKET_SIZE` |
| T3 | `DEFAULT_MAX_DECODERS` (256), `VoiceSession::{max_decoders, set_max_decoders, decoder_count}`, least-recently-heard eviction, room reserved | `feat(voice): cap the per-sender Opus decoders` |
| T4 | `CryptSetupUpdate`: `Zeroize`, `ZeroizeOnDrop`, `Drop`; then `Zeroize` for the prost `CryptSetup` (`mumble-proto` gains `zeroize`) | `feat(voice): zeroize CryptSetupUpdate on drop`; `feat(proto): implement Zeroize for CryptSetup` |
| T5 | `connect::connect_host_with`, `ConnectStage::Budget`; `connect_host` is built on it | `feat(connect): reserve a connection budget per address in connect_host_with` |
| T6 | `tls::{PinAlgorithm, CertificatePin, PinParseError, peer_pin}`; `aws-lc-rs` edge | `feat(tls): add certificate pins with a named hash algorithm` |
| T7 | `tls::{NoPins, CertificatePinMismatch, pin_mismatch, pin_server_certificate}`, `ConnectError::pin_mismatch`; then `pin_or_pkix_server_certificate` and the PKIX fixtures | `feat(tls): pin the server certificate in the TLS handshake`; `feat(tls): accept a PKIX-valid chain or a pinned certificate` |
| T8 | `late`/`lost` follow upstream's update rule, `good`/`resync` wrap; `From<&VoiceCryptState> for PingStats` | `fix(voice-crypto): keep the late and lost counters from wrapping below zero`; `feat(ping): build PingStats from a VoiceCryptState` |
| T9 | Redacting `Debug` for `VoiceSession`, `VoiceCryptState`, `Encoder`, `Decoder`; `CryptOcb2` | `feat(voice): implement redacting Debug for the voice and codec types`; `feat(mumble-crypto): implement Debug for CryptOcb2` |
| T10 | `parse_legacy_ping` and `read_f32` without `unwrap`/`expect`; the invariant comments at the two length asserts | `refactor(legacy-udp): parse legacy pings without unwrap`; `docs(voice-crypto): name the invariants of the length asserts` |
| T11, T12 | Consumer checks and this log | this commit |

## Deviations from the plan
- **`tls::peer_pin(&stream, algorithm)`** (new, additive) is in T6, from the owner's requirement for unattended bots
  (plan rev. 3, section 13): the pin of the presented leaf after the handshake, so a bot records the first certificate
  without a second connection. The `no_run` example of the `tls` module shows the first-use flow, and the test
  `trust_on_first_use_without_interaction` runs it.
- **Tunnel-size tests** pad the payload with an unknown protobuf field (number 15) instead of positional data, which
  reaches exactly 1024 and 1025 bytes for any frame; the legacy raw case pads with trailing zero bytes.
- **The 1028-byte datagram test** builds the datagram with the test-only `encrypt_oversize` (the encrypt side refuses
  more than 1020 bytes of plaintext), the one way to produce what Murmur sends.
- **T4 `Zeroize` test** cannot observe a destructor's effect after the drop; it checks `needs_drop` (a mutant that
  removes the `Drop` impl fails it) and the in-place `zeroize`.
- **The reordered-pair test** (`an_out_of_order_but_recent_packet_is_accepted_as_late_...`) expected `lost == 0`; under
  D-11 (B), upstream's code, it is 1 (the plan's section 3.7 states this value for the common case). Its comment says why.
- **Reservation bound:** `DecoderTable::reserve` is bounded at 65 536 entries so a huge cap cannot ask for a table of
  that size; above it the cap still holds but a new sender at the cap may allocate.
- **Not measured:** the libopus decoder state size (plan D-6, "T3 measures"): the `opus` crate exposes no
  `opus_decoder_get_size`. The figure of the rustdoc (about 18 KB mono, 26 KB stereo) stays an estimate.
- `cargo deny` is not installed on this machine, so it was not run for the two `Cargo.lock` changes (an edge each:
  `aws-lc-rs` under `mumble-client`, `zeroize` under `mumble-proto`; no package added, `cargo tree -d` shows no new
  duplicate).

## Tests
Every commit passed `cargo fmt --check`, `cargo clippy -p mumble-client --all-targets` (default features and
`--all-features`) with `-D warnings`, the whole suite of `mumble-client` with default features, with
`--no-default-features --features legacy-udp` and with `--no-default-features`, and `RUSTDOCFLAGS='-D warnings'
cargo doc --no-deps` (plus `mumble-proto` and `mumble-crypto` where touched).

Fail-before runs (scratch copy, own target directory, old code with the new tests):
- T1: `a_long_chain_of_negation_markers_is_an_error_not_a_stack_overflow` aborts with a stack overflow;
  `negation_markers_follow_upstream` fails.
- T2: `the_tunnel_size_boundary` and `the_tunnel_size_boundary_with_opus` fail without the size check.
- T8: `a_late_packet_never_takes_lost_below_zero`, `lost_follows_upstream_for_late_packets`,
  `good_and_resync_wrap_like_upstream`, the reordered-pair test and the two differential tests fail on the old update.
- T3, T4, T6, T9 tests exercise new API, so they have no fail-before run; their mutants are below.

### Mutants
| Task | Mutant | Killed by |
| --- | --- | --- |
| T3 | evict by `max(last_heard)` | `the_least_recently_heard_sender_is_evicted`, `an_evicted_sender_decodes_again`, `lowering_the_cap_evicts_at_once` |
| T3 | no capacity reservation | `churn_at_a_large_cap_allocates_nothing` |
| T4 | no `Drop` for `CryptSetupUpdate` | `crypt_setup_update_zeroizes` |
| T5 | no deadline check before the next acquire | `no_address_is_acquired_after_the_deadline` |
| T5 | budget wait inside the connect window | `the_wait_for_budget_is_not_in_the_connect_window` |
| T5 | hook run before the TCP result | `dial_times_out_in_tcp_connect`, `the_hook_runs_at_tcp_completion`, `the_hook_is_dropped_unrun_on_a_tcp_timeout` |
| T5 | next acquire after a TLS error | `a_tls_error_stops_before_the_next_acquire`, `addresses_stop_after_a_tls_error` |
| T7 | an empty pin list accepted by `pin_server_certificate` | `no_pins_is_refused_and_leaves_the_config_alone` |
| T7 | verifier accepts when its pin list is empty | **survived** at first (the state is unreachable through the API); `a_verifier_without_pins_accepts_nothing` was added and kills it |
| T7 | pinned verifier skips the handshake-signature check | `a_pin_does_not_replace_the_proof_of_the_key` |
| T7 | PKIX name check skipped | `pkix_or_pin_checks_the_name` |
| T7 | valid chain not accepted / invalid chain accepted | `pkix_or_pin_accepts_a_valid_chain` / the name and fallback tests |

No mutant survives.

## Test fixtures
`crates/mumble-client/tests/fixtures/{ca_cert,pkix_leaf_cert,pkix_leaf_key}.der`: a test CA and a leaf for
`librumble-test.invalid`, valid for 100 years from 2026-12-11, non-secret. Made with the `openssl` CLI:

```sh
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -new -x509 -key ca.key -subj "/CN=librumble-test-ca" -days 36500 \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -outform DER -out ca_cert.der
openssl ecparam -name prime256v1 -genkey -noout -out leaf_ec.key
openssl pkcs8 -topk8 -nocrypt -in leaf_ec.key -outform DER -out pkix_leaf_key.der
openssl req -new -key leaf_ec.key -subj "/CN=librumble-test.invalid" -out leaf.csr
openssl x509 -inform DER -in ca_cert.der -out ca.pem
printf 'subjectAltName=DNS:librumble-test.invalid\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' > ext.cnf
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 36500 -extfile ext.cnf -outform DER -out pkix_leaf_cert.der
```

## Consumer checks (T11)
Scratch `.cargo/config.toml` patches, never committed; both consumer checkouts were left clean (config and the
`Cargo.lock` change removed), scratch targets deleted.

- **librumble-bot** (`271e712`, pin `ac75709`): baseline and patched (WP head) runs of `cargo check --all-targets`,
  `cargo test -p mumble-bot` (427 unit, 18 + 4 + 2 + 60 + 27 + 31 + 32 + 17 + 5 integration, 4 doc tests; the 39
  Murmur conformance tests are `#[ignore]`d) and `cargo test -p mumble-bot-fake` (186). Every suite has the same
  counts and results in both runs, no failure.
- **(c) prototype** in a scratch copy of the bot: `TcpTlsConnector::connect_host` over `connect_host_with` with a hook
  that owns the bot's `Slot` (`slot.mark().connected(); drop(slot)`), and a connector with `pin_server_certificate`
  on a clone of the identity's `ClientConfig`. The signatures fit (the future is `Send`, as `Connector::connect`
  needs), the five tests of `connect_loopback.rs` pass, and a new prototype test shows the pin accepted, a wrong pin
  refused with `pin_mismatch` carrying the presented pin. Not committed.
- **rumble** (`5893ccd`, pin `c156822`): `cargo check -p rumble --all-targets` passes at its pin, at `ac75709`
  (WP-L05) and at the WP head. The gpui/cpal development packages are not installed and installing them was not
  approved, so the build used stub `.pc` files (scratch) for `cargo check`; for the tests the runtime libraries were
  linked from a scratch directory with unresolved symbols ignored (nothing of gpui runs in the `net` tests).
  `cargo test -p rumble net::` gives 97 passed, 0 failed at all three revisions. The `net` unit tests are the only
  rumble tests run.

## Open items (register rows)
`porting/FOLLOW-UPS.md` is updated in the same commit as this log: F-R1-1, -5, -9, -10, -11, -12, -14 and -P are
closed; F-R1-4 is amended (wave 1 did `CryptSetupUpdate` and `Zeroize`; `Drop` on the prost types, `HandshakeOutcome`,
`Message`, `Event` is wave 2); new rows: F-R1-1b (distinct error for over-nested markers), F-R1-1c
(`DecryptError::TooLong`), F-R1-10b (SPKI pins), -10c (Grumble tunnel limit), -10d (the bot's certificate policy),
-10e (near), F-R1-5b (decoder state size), F-R1-4b (read-path copies of `CryptSetup`).

## Review (2026-12-11) and its corrections

The independent review (`porting/reviews/2026-12-11-WP-L06-review.md`) approved the package with fixes: one minor
finding and four nits, all addressed on the branch. The pin parser now accepts after the prefix only plain hex or
bytes of two digits joined by single `:`, and rejects any other placement of `:` as `InvalidHex`
(`pin_parse_rejects_misplaced_colons`; fails on the previous parser). The register wording, the rustdoc of
`ConnectError::pin_mismatch` and the doc of `deliver_from` are corrected. In `DecoderTable::decoder_for` a comment
explains why the eviction may precede the construction of the decoder, which cannot fail with the fixed arguments.

## Addendum: what a pin means (F-R1-10f, requested by near WP-N31 R4)
A matching pin is accepted before, and without, PKIX validation: no expiry, name or chain check, only the handshake
signature. The `# Security` sections of `pin_server_certificate`, `pin_or_pkix_server_certificate` and the verifier
now say so, and that accepting pins are certificates a person accepted without a valid chain (or a first-use decision);
a pin remembered from a PKIX acceptance is used to classify, not to accept. Tests: an expired pinned leaf and a pinned
leaf under another name are accepted; a pinned leaf whose key the peer cannot prove is refused, in the pin-only and the
PKIX-or-pin config (`a_pin_does_not_replace_the_proof_of_the_key` covers the pin-only case with another key).
Fixture `expired_leaf_{cert,key}.der` (self-signed, valid 2020-01-01 to 2020-01-02, non-secret): the recipe is in the
comment above `EXPIRED_LEAF_CERT_DER` in `crates/mumble-client/src/tls.rs` (OpenSSL 3.0 has no `-not_before`, hence
`openssl ca -selfsign` with `-startdate`/`-enddate`).
