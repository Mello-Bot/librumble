# WP-L04: allocation-free voice hot path

## Status
T0-T8 and T10 are done on the work branch `wip/wp-l04`. T9 (the check against a real Murmur server) was **not
run**: the Docker daemon is not running on the work machine and starting one was out of scope. The example it
needs (`examples/l04_check.rs`) was not written either (see "Deviations"); the commands to run it are below.

## Goal
A consumer that keeps a few buffers of its own sends and receives voice over UDP, and parses tunnelled voice,
with zero Rust heap allocations per packet in steady state, proven by a test that counts allocations. Both
consumers asked for it: rumble (STEP 9.4 §6) and librumble-bot (WP-B01 review m-10, ADR-0014 D13). The design
and evidence are in the plan `porting/plans/WP-L04-allocation-free-voice.md` (rev. 2) and its review; the owner
decisions D-1..D-12 (all as recommended, D-7 = A') are in `porting/decisions/ADR-0051-allocation-free-voice.md`.
Compatibility bar: every change additive; both consumers compile and pass unchanged against the last commit.

## What changed

| Task | Change | Commit |
| --- | --- | --- |
| T0 | Plan status "Accepted"; ADR-0051 | `07a9467 docs(porting): accept the WP-L04 plan and record ADR-0051` |
| T1 | `tests/alloc_free_voice.rs`: thread-local counting `#[global_allocator]`, malformed corpus, baseline counts on the base code; `examples/l04_bench.rs` (old API only), run on the base code | `da5c79a test(voice): count the allocations of the voice hot path on the base code` |
| T2 | Oracle: verbatim `reference_encrypt`/`reference_decrypt`, shown equal to the unchanged functions | `5305381 test(voice-crypto): keep the base encrypt/decrypt as a test oracle` |
| T2 | `VoiceCryptState::encrypt_into`, `decrypt_into`; crate-private cores `encrypt_to_slice`, `decrypt_with`; `encrypt`/`decrypt` on the cores; unauthenticated plaintext zeroed on a failed tag check | `b19604e feat(voice-crypto): add encrypt_into and decrypt_into` |
| T3 | `udp::borrowed` (crate-private): `AudioRef`, `decode_audio_ref`, `decode_ping`, own varint/key/skip readers with prost's depth budget; `udp::legacy::parse_opus_frame_ref` (crate-private) under the unchanged `parse_opus_frame`; crate-private `udp::encoded_len`/`write_into` | `02badef feat(udp): add a borrowing, allocation-free parser of Audio and Ping` |
| T4 | Oracle: verbatim UDP encoders | `c562e7d test(voice): keep the base UDP encoders as a test oracle` |
| T4 | `VoiceSession::encode_audio_frame_into`, `encode_ping_into`; session buffer `plain`; the four voice buffers `Zeroizing`, grown only by replacement (D-7 A'); `encode_audio_frame`/`encode_ping` on the same path | `0788fb9 feat(voice): add allocation-free UDP encoders` |
| T5 | Oracle: verbatim decoders and their prost-based parsing (incl. legacy) | `dbaa12a test(voice): keep the base decoders as a test oracle` |
| T5 | `MAX_FRAME_SAMPLES_PER_CHANNEL`, `DecodedVoice`, `RawVoiceEventRef<'a>`, `From<RawVoiceEventRef> for RawVoiceEvent`, `decode_packet_into`, `decode_packet_raw_ref`, `decode_tunnel_packet_into`, `decode_tunnel_packet_raw_ref`; the four old decoders on top; baseline test tightened | `1c7eb05 feat(voice): add allocation-free UDP and tunnel decoders` |
| T6 | "Hot path" section of the `voice` module docs (table, sizing, `no_run` send/receive loop, what the session keeps), "Buffers" section of `voice_crypto` | `6fbb49d docs(voice): describe the allocation-free hot path` |
| T7 | Benchmark extended with the `_into`/`_ref` rows | `65e0e11 chore(examples): measure the _into and _ref paths in l04_bench` |
| T10 | This log, README "Status" bullet | this commit |

### Breaking changes for consumers
None. No existing signature, enum variant or error variant changed. `DecodedVoice` and `RawVoiceEventRef` are
exhaustive with the same `legacy-udp`-gated variant as their owned twins (D-10). `udp::legacy::parse_opus_frame`
keeps its signature and output. Neither consumer glob-imports `mumble_client::voice`.

### Behaviour changes for consumers
None in results: encoder output is byte-identical, decoder results and crypto counters equal the base
implementation (oracle tests). The UDP and tunnel receive paths no longer call prost's `Audio`/`Ping` decoder
(`udp::decode` stays public and unchanged); the replacement accepts exactly prost's inputs. Allocations drop as
in the table below without any consumer code change.

## Allocation counts (measured, `tests/alloc_free_voice.rs`)

Every count is per call, the same on each of 50 measured calls after a warm-up. "Base" was measured on the base
code in T1 (`da5c79a`) and matched the plan's §2.5 predictions exactly, so §2 needed no correction.

| Call (one packet) | Base | After, owned API | New API |
| --- | --- | --- | --- |
| `encode_audio_frame` | 3 | 1 | `encode_audio_frame_into`: **0** |
| `encode_ping` | 2 | 1 | `encode_ping_into`: **0** |
| `encode_tunnel_audio_frame_into` | 0 | — | 0 |
| `decode_packet`, audio | 4 | 1 | `decode_packet_into`: **0** |
| `decode_packet`, audio with 3 positional floats | 5 | 1 | **0** |
| `decode_packet`, ping | 1 | 0 | **0** |
| `decode_packet`, tag failure | 1 | 0 | **0** |
| `decode_packet`, duplicate / too short | 0 | 0 | 0 |
| `decode_packet_raw`, audio | 3 | 1 | `decode_packet_raw_ref`: **0** |
| `decode_tunnel_packet_raw`, audio | 2 | 1 | `decode_tunnel_packet_raw_ref`: **0** |
| `decode_tunnel_packet`, audio | 3 | 1 | `decode_tunnel_packet_into`: **0** |
| `decode_packet`, legacy Opus | 4 | 1 | **0** |
| `decode_packet_raw`, legacy Opus | 3 | 1 | **0** |
| `decode_packet`, legacy CELT | 1 | 0 | **0** |
| `VoiceCryptState::encrypt` / `decrypt` | 1 / 1 | 1 / 1 | `encrypt_into` / `decrypt_into`: **0** |

Malformed corpus (authenticated over UDP; through the tunnel one less, no decryption). Base counts: key with
wire type 7 or 6, field number 0, 11-byte key varint, stray end-group, unterminated group, mismatched end-group,
a field inside the 100th group, 101 nested groups: **2** each (plaintext + boxed `DecodeError`); `opus_data`
with wire type 0, `opus_data` longer than the rest, truncated `frame_number`, `target` with wire type 2, packed
positional data of 3 bytes, truncated `volume_adjustment`: **3** each (+ the error's field stack); `opus_data`
then a bad key: **4**; ping with a bad key: **3** and ping with a truncated timestamp: **5** (decoded twice,
carve-out and dispatch); unknown type byte: **1**. After: **0** for all of them, through every API, old and new.

Steady-state tests (50 warm-up, 1 000 measured packets, all 0): `udp_send_allocates_nothing` (mono 40 kb/s and
stereo 510 kb/s CBR loud noise, terminators), `udp_ping_send_allocates_nothing`, `udp_receive_allocates_nothing`
(three senders, mono and stereo Opus, positional audio, pings, late, lost and duplicate packets, mono and stereo
decode), `raw_receive_allocates_nothing`, `tunnel_paths_allocate_nothing`,
`rejected_and_malformed_packets_allocate_nothing`, `legacy_receive_allocates_nothing`,
`crypto_into_allocates_nothing`; `a_new_sender_costs_at_most_one` (senders 4-8: ≤ 1 on the first packet, the
decoder map's growth; 0 afterwards; the Opus decoder itself is a C allocation outside the count).

## Benchmark (informational, `cargo run --release -p mumble-client --example l04_bench`)
100 000 packets, median of 5 runs, 20 ms mono at 40 kb/s (Opus payload 135 bytes), ns per packet. Run-to-run
variation on the shared work machine is about ±10 %, larger than any difference measured here: the Opus codec
dominates the decoded paths, and the crypto/parsing path is under 1 µs either way. The allocations are gone; a
speed gain is not measurable on this machine.

| Path | Base (T1) | Wrapper (T7, two runs) | `_into` / `_ref` (T7, two runs) |
| --- | --- | --- | --- |
| Opus encode alone (scale) | 84 810 | 67 670 / 72 250 | — |
| Opus decode alone (scale) | 28 823 | 25 666 / 27 920 | — |
| encode | 78 051 | 69 515 / 69 419 | 70 862 / 68 443 |
| decode | 29 558 | 25 845 / 28 373 | 27 271 / 25 274 |
| raw decode | 604 | 475 / 569 | 544 / 497 |

## Parser evidence (T3)
- `audio_ref_round_trips_generated_messages`: 2 000 generated `Audio` values; `audio_ref_agrees_with_prost_on_mutated_input`:
  20 000 mutations (both outcomes > 2 000 each); `audio_ref_group_depth_boundary` (99/100 nested empty groups
  accepted; a varint, fixed32, fixed64, empty bytes field or a 101st group inside the 100th level rejected;
  mismatched end-group at levels 1/50/100, stray end-group, unterminated group at 1/100; also after valid
  fields); `ping_ref_agrees_with_prost` (the same for `Ping`); `varint_boundaries_agree_with_prost`;
  `packed_positional_data_of_every_length` (0..12, at the end and before another field). Floats compared by bits.
- The `#[ignore]`d million-case run in release (`audio_ref_agrees_with_prost_a_million_times`): **1 000 000
  mutated inputs, 140 083 accepted, 859 917 rejected, all in agreement with prost** (1.5 s).
- `cargo tree -e features -p mumble-client`: no `no-recursion-limit` feature of prost anywhere in the graph.
- `parse_opus_frame_ref_agrees_with_parse_opus_frame`: six Opus headers (incl. 0x1FFF, flags, bits above 13,
  a 9-byte header) and every truncation of each.

## Deviations from the plan
- **The decrypt core asks for its output lazily** (`decrypt_with(packet, impl FnOnce(usize) -> &mut [u8])`)
  instead of `decrypt_to_slice(packet, out: &mut [u8])`. The slice is requested only after the length, nonce
  and history checks, so the allocating `decrypt` keeps 0 allocations for packets those checks reject (as
  before), and the session sizes `plain` only for packets that reach OCB2.
- **The owned encoders use `encrypt`'s exact `Vec`, not `BytesMut::new()` + `freeze()`** (plan §3.2). A UDP
  ping with a timestamp below 128 is a 7-byte datagram, below `BytesMut`'s 8-byte minimum capacity, so
  `freeze()` would add a `Shared` box (measured: 2 allocations). `encrypt` allocates `vec![0; n]` of exactly
  `n` bytes, which `Bytes::from` takes over: 1 allocation for every size. The plan's "every packet is above
  these minimums" did not hold for small pings. The decoders' `Vec<i16>` has no such issue (1 allocation).
- **`encode_typed_into` was not made generic;** `udp` gained crate-private `encoded_len` and `write_into(impl
  BufMut)` over a shared `write_typed`, used for the session's `plain` (a `Vec<u8>`); `encode_into` is unchanged.
- **`opus_decode_scratch` is created for two channels** (11 520 samples) and `tunnel_payload` with capacity
  `MAX_OPUS_PAYLOAD`, so neither ever grows (a stereo switch used to `resize` the scratch in place). The
  replacement paths stay in the code. `opus_encode_scratch` is never resized any more.
- **The owned decoders allocate 0 (not 1) for a ping, a rejected or a malformed packet**, since they allocate
  only what they return; legacy CELT 1 → 0. The plan's §2.5 "after" column already said so for most rows.
- **Oracle detail:** the decoder oracle decodes Opus into a local scratch instead of the session's, so it shares
  no buffer with the code under test; everything else is verbatim. The oracle-first rule of plan §8 was kept: in
  T2, T4 and T5 the oracle commit came first and was shown equal to the unchanged public functions.
- **One existing test calls the private `parse_plaintext`** (`tunnel_decode_rejects_short_and_empty_audio`); it
  is kept unchanged through a `#[cfg(test)]` wrapper over the new dispatch. All 39 + 10 existing tests of
  `voice.rs` and `voice_crypto.rs` run unchanged.
- **`DecodedVoice`/`RawVoiceEventRef` also derive `Eq`** (all their fields are `Eq`).
- **Corpus gap:** an *empty* authenticated plaintext is not in the corpus: the public `encrypt` refuses an empty
  plaintext, so the integration test cannot build it (the tunnel rejects length ≤ 1 before parsing; 0 before
  and after).
- **Temporary `#[allow(dead_code)]`** on `udp::borrowed` and the two `udp` helpers in T3/T4 (every commit is
  clippy-clean), removed in T5.
- **Small additions:** test-only `voice_crypto::tests::encrypt_oversize` (encrypts above the protocol maximum,
  for `plain_grows_by_replacement`), tests `reference_*_equal_the_public_functions` (4),
  `baseline_counts_of_the_legacy_decoders`, `varint_boundaries_agree_with_prost`,
  `packed_positional_data_of_every_length`.
- **T9** was not run and `examples/l04_check.rs` / its `[[example]]` entry were not written (no Docker daemon;
  the brief said not to try starting one). `Cargo.toml` is therefore untouched.

## Verification
All at `65e0e11` (library code; T10 adds docs only), `CARGO_BUILD_JOBS=3`, rustc 1.97; MSRV 1.85 enforced by
clippy's `incompatible_msrv` (workspace `rust-version`). No new crate, no `Cargo.toml` change.

| Command | Result |
| --- | --- |
| `cargo test --workspace` | **318 passed**, 1 ignored (baseline 281): `mumble-client` lib 291 (266 + 25), integration `alloc_free_voice` 11, `mumble-crypto` 11 (untouched), `mumble-proto` 3, doc-tests 2 (the new `no_run` hot-path loop, compiled) |
| `cargo test -p mumble-client --no-default-features --features legacy-udp` | lib 267 passed (1 ignored), alloc test 11, doc 2 |
| `cargo test -p mumble-client --no-default-features` | lib 247 passed (1 ignored), alloc test 9 (no legacy tests), doc 2 |
| `cargo clippy --workspace --all-targets -- -D warnings`; `-p mumble-client` with `--no-default-features` and with `--features legacy-udp` | clean |
| `cargo fmt --check` | clean |
| `RUSTDOCFLAGS='-D warnings' cargo doc -p mumble-client --no-deps` (default and `--no-default-features`) | clean |

New tests: 25 lib tests run (+1 ignored long run): `voice` 13, `voice_crypto` 5, `udp::borrowed` 6 (+1 ignored),
`udp::legacy` 1; integration test 11 (`legacy-udp` 2 of them). The fail-before evidence is the T1 baseline (2-5
allocations per packet on the base code).

## Consumer checks (T8)
Scratch worktrees in the session scratchpad with an uncommitted `.cargo/config.toml`
(`[patch."https://github.com/Mello-Bot/librumble"] mumble-client = { path = ".../wt-librumble-l04/crates/mumble-client" }`),
nothing committed or pushed in either consumer; worktrees and their `target/` removed afterwards.

### librumble-bot (`origin/main` = `dbd1b79`, pins librumble `d0e8e59`)
The bot builds `mumble-client` with `default-features = false, features = ["rustls"]`, so these checks exercise
the shape of `DecodedVoice`/`RawVoiceEventRef` without the `legacy-udp` variant.

| Step | Result |
| --- | --- |
| (a) patched to WP-L04 (`65e0e11`), `cargo update -p mumble-client` (the pin move's own lock effect, as in WP-L03: `protox` 0.9 → 0.10, `rustc_version`/`semver` removed), bot code unchanged: `cargo check --workspace --all-targets`, `cargo clippy --workspace --all-targets`, `cargo test -p mumble-bot` | passed: compiles and lints clean; **605 passed, 39 ignored**, 0 failed |
| (b) prototype alignment of plan §7.2, then clippy and `cargo test -p mumble-bot` | passed: clippy clean; **605 passed, 39 ignored**, 0 failed. `git diff --stat`: `voice/receive.rs` and `voice/task.rs`, **2 files, +58 −13** |

The prototype: a `datagram_out: BytesMut` (capacity `MAX_UDP_PACKET_SIZE`) in `VoiceTask`, cleared before each
`encode_audio_frame_into` / `encode_ping_into` and sent with `try_send(&datagram_out)`; `datagram` uses
`decode_packet_raw_ref` (the borrow of the session ends before `publish_crypt`, as the review predicted);
`tunnel` uses `decode_tunnel_packet_raw_ref`; `RawSink::deliver_ref` checks the sender before
`Bytes::copy_from_slice(opus_data)`, sharing a `deliver_audio` helper with `deliver`, which only the bot's tests
still call (made `#[cfg(test)]`). The tunnel lane keeps its split-off pattern. No library API change was needed.

### rumble (`origin/main` = `32e10d7`, pins librumble `188f1da`)
`cargo check -p rumble --all-targets` against WP-L04 (`65e0e11`) after `cargo update -p mumble-client`,
`CARGO_TARGET_DIR=/home/user/target-shared`, `CARGO_BUILD_JOBS=3`: **passed, no warnings** (1 min 53 s on the
shared target). rumble was not aligned. Free disk before the check: 44 GB.

## Real-Murmur check (T9)
**Not run** (no Docker daemon). To run it where Docker works, add `examples/l04_check.rs` as plan T9 describes
(client A sends 500 frames with `encode_audio_frame_into` over UDP, client B receives with `decode_packet_into`
and `decode_packet_raw_ref`; every frame number arrives, PCM length per frame as sent, `good` counts them,
`late`/`lost` 0 on loopback; the same through the tunnel) with an `[[example]]` entry
(`required-features = ["rustls"]`), start the image of WP-L02 T6 (`mumblevoip/mumble-server:v1.5.939-0` by
digest) bound to `127.0.0.1` with `MUMBLE_CONFIG_AUTOBAN_ATTEMPTS=0`, then:

```sh
MUMBLE_TEST_HOST=127.0.0.1 cargo run -p mumble-client --example l04_check -- udp
MUMBLE_TEST_HOST=127.0.0.1 cargo run -p mumble-client --example l04_check -- tunnel
```

and remove the container and the image afterwards. Until then the interop evidence is indirect: the encoder
output is byte-identical to the base implementation (live-checked in WP-L02 T6) and the parser is proven equal
to prost.

## Residuals (ADR-0051)
- **R-1** The TCP read path copies each tunnelled frame (`tcp.rs`): one allocation per tunnelled packet before
  `decode_tunnel_packet_*`. Candidate for a later WP.
- **R-2** A new sender may cost one Rust allocation (decoder map growth) and always a C allocation (its decoder).
- **R-3** The bot's delivered raw packet allocates its owned `Bytes` (bot public API).

## Follow-ups
- **T9**: write `examples/l04_check.rs` and run it where a Docker daemon is available; record it here.
- **rumble (its next pin move, plan §7.1)**: `encode_frame` → `encode_audio_frame_into` into a reused
  `BytesMut`; `send_udp_ping` → `encode_ping_into`; `handle_incoming` → `decode_packet_into` /
  `decode_tunnel_packet_into` into pooled `Vec<i16>`s of capacity `MAX_FRAME_SAMPLES_PER_CHANNEL × channels`,
  returned to the pool by the jitter buffer; `IncomingOutcome::Audio { samples }` from `DecodedVoice::Audio
  { pcm_len }`. rumble's own remaining allocations (the jitter buffer's `BTreeMap` nodes) are rumble's to
  measure with a copy of the counting harness before it claims zero. Without any change rumble already drops
  to one allocation per packet at the pin move.
- **librumble-bot (only when the owner says so, plan §7.2)**: the scratch alignment above (2 files, +58 −13)
  passes the bot's suite; its public API stays unchanged. It closes ADR-0014 D13's residual and WP-B01 m-10
  (except R-3). Note: `RawSink::deliver` becomes test-only.
- **Later librumble WP**: R-1 (borrowing TCP frame reader), now that WP-L03 has landed.
