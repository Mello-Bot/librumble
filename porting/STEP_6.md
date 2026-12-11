# STEP_6: `CryptOCB2`

## Status
DONE

## Goal
Port §7 in full, per the master roadmap's step 6 (`libmumble/porting/PORTING.md` §12): the pure
OCB2-AES128 primitive (§7.1-7.4) in `mumble-crypto`, plus the outer nonce-management/resync/history/
wire-framing layer (§7.5) in `mumble-client`, wired conceptually above STEP_5's UDP dispatch. §7 opens
by calling this "the single highest-risk porting target in the whole codebase" — no mainstream Rust
crate implements Mumble's specific pre-RFC-7253 OCB2 variant, so both layers were read directly from
`libmumble`'s actual C++ source (not just PORTING.md's summary) and reproduced byte-for-byte.

## Master spec
See STEP_1.md's "Master spec" note — `libmumble/porting/PORTING.md` stays read-only; this repo owns
only its own execution logs. Relevant sections: §7 (in full — primitives/sizes, key setup, per-message
processing, counter-cryptanalysis, nonce/IV management and wire framing, what to isolate where), §12
step 6, §13's dependency-mapping note on the OpenSSL CSPRNG.

## Prerequisites
STEP_1 (workspace scaffolding). §12 step 6 lists STEP_5 as a dependency ("wires into it") for the outer
layer's *conceptual* integration point (UDP receive/send), but nothing built in this step actually calls
`udp::decode`/`udp::legacy::*` yet — see "Excluded" below. The pure primitive has no dependency on any
other step, as §12 itself notes.

## Scope

### Included
- **`mumble-crypto` (the pure primitive, §7.1-7.4):**
  - `CryptOcb2`: AES-128 single-block encrypt/decrypt via the `aes` crate (no OCB-specific subkey
    precomputation, matching `setKey`'s fixed-key-only setup, §7.2).
  - `s2`/`s3`: GF(2¹²⁸) doubling on a plain `[u8; 16]` (not the fork's `u64`/`u32` sub-block split,
    which PORTING.md §7.1 itself flags as a pure vectorization detail with no semantic content).
  - `encrypt`/`decrypt`: the full per-message algorithm (§7.3) — delta derivation, full-block loop,
    final-partial-block length-dependent pad, tag computation.
  - **Both counter-cryptanalysis mitigations (§7.4), verbatim**, not optional hardening: the
    decrypt-side final-block-collision-with-`delta` reject, and the encrypt-side "flip a bit" for an
    all-zero-except-last-byte second-to-last block ("digital silence" case). Both change the actual
    bytes produced on the wire and must not be dropped or "fixed."
  - `gen_key`/`gen_nonce`: OS CSPRNG via `getrandom` (§7.2, §13 — no algorithmic dependency on
    OpenSSL's specific RNG for this use).
  - Constant-time comparisons (`subtle::ConstantTimeEq`) for **both** the tag check and the
    counter-cryptanalysis final-block check — PORTING.md §7.6 explicitly asks for constant-time only
    on the tag; DEV-21 below records the deliberate extension to the second comparison and why.
- **`mumble-client::voice_crypto` (the outer layer, §7.5):**
  - `VoiceCryptState`: per-direction `CryptOcb2` + running 16-byte nonce, plus (decrypt side only) the
    256-entry replay-detection history and `good`/`late`/`lost` counters — scoped to just the
    fork `User` class's crypto-relevant fields, not its broader session state.
  - `encrypt`: unconditional ripple-increment of the full 16-byte nonce, then produces the complete
    on-wire packet (nonce byte + 3-byte truncated tag + ciphertext).
  - `decrypt`: the full reorder/loss/resync classification read directly from
    `libmumble/examples/ExampleServer/User.cpp:76-174` — in-order / late-no-wrap / late-with-wrap /
    lost-no-wrap / lost-with-wrap / reject, plus the pre-decrypt duplicate-suppression history check
    and the temporary-vs-permanent nonce-state distinction for late packets.
  - `MAX_PLAINTEXT_LEN` (1020) / `MAX_PACKET_LEN` (1024) enforcement (§7.5, confirmed against upstream's
    `Mumble::Protocol::MAX_UDP_PACKET_SIZE`).
- Unit tests: 11 in `mumble-crypto` (round trips across every block-count boundary 0-1020 bytes,
  ciphertext non-equality/length-preservation, distinct-nonce non-collision, tampered-ciphertext/
  tampered-tag/wrong-nonce rejection, truncated-tag acceptance, CSPRNG sanity, hand-computed `s2`/`s3`
  examples, and a dedicated test asserting the flip-a-bit mitigation's *expected* 1-bit corruption for
  a digital-silence-shaped block); 9 in `mumble-client::voice_crypto` (in-order bookkeeping, a lost
  packet, an out-of-order-but-recent "late" packet not permanently moving state, an exact duplicate
  reject, a replayed-late-packet reject via the history check, a tampered packet rejected without
  corrupting subsequent state, too-short-packet reject, oversized/empty-plaintext reject, and a
  256-packet run confirming nonce-byte wraparound ripples into the epoch correctly).

### Excluded (deferred)
- **Actually wiring `VoiceCryptState` into STEP_5's `udp::decode`/`udp::legacy` dispatch, or into a
  real `tokio::net::UdpSocket` receive/send loop.** §12 step 6's wording ("wired into step 5's UDP
  receive/send path") describes the eventual integration point, not a requirement that this step build
  the actual socket-driving code — no such code exists yet for *any* transport in this port (STEP_5
  built dispatch primitives, not a running receive loop either, per its own "Excluded" section). Building
  that loop is naturally STEP 8's job (§10, final client API assembly, event stream design) or an
  explicit UDP-socket-wiring step if one gets carved out first; building it prematurely here, ahead of
  knowing STEP 8's event-delivery shape, risks the same kind of throwaway-partial-API PORTING.md §10
  already warned STEP_3's `HandshakeOutcome` accumulation about (DEV-10).
- **`CryptSetup` message consumption** (extracting the actual key/nonces from the handshake's
  `CryptSetup` message to construct a `VoiceCryptState`). STEP_3's `HandshakeOutcome.crypt_setup` already
  stores the raw `CryptSetup` message; this step adds the consumer (`VoiceCryptState::new`) but not the
  glue code extracting `key`/`client_nonce`/`server_nonce` fields from `CryptSetup` and calling it —
  that's session-assembly work, again more naturally STEP 8's.
  §6.1 point 4's three-`CryptSetup`-shapes distinction (initial key exchange vs. decrypt-IV resync vs.
  client-initiated resync request), carried forward as an open question since STEP_3, is *still* not
  resolved here — this step only needed to know the primitive accepts a key + two nonces, not which
  `CryptSetup` variant produced them.
- **A `resync` counter.** §4.3/§6.1 point 6 name `good`/`late`/`lost`/`resync` as the four `Ping`/
  `UserStats` fields, but `libmumble/examples/ExampleServer/User.cpp`'s `User` class — confirmed
  byte-for-byte equivalent to real upstream (§7.5) — has no `m_resync` field or increment site at all.
  `resync` evidently belongs to the separate client-initiated `CryptSetup`-resync-request flow (the
  three-shapes note above), not this per-packet nonce bookkeeping; `VoiceCryptState` only exposes
  `good`/`late`/`lost`, matching what the reference implementation actually tracks at this layer.
- **Wiring `good`/`late`/`lost` into an actual outgoing `Ping` message.** `ping::PingStats` (STEP_3)
  already has the right field shapes; connecting `VoiceCryptState`'s counters to a real ping-message
  builder is straightforward but left to whichever step actually drives the ping loop (STEP 5's
  `[DEV-11]`/STEP 8), consistent with that step's own scoping decision not to build a driver ahead of
  UDP+API-assembly landing.
- Zeroizing key/intermediate crypto state on drop. Neither the fork nor upstream do this for
  `CryptOCB2`/`CryptStateOCB2`, and PORTING.md doesn't ask for it; adding it would mean a new dependency
  (`aes`'s `zeroize` feature) for a hardening measure the reference implementation itself doesn't have.

## Original-source references
- `libmumble/include/mumble/CryptOCB2.hpp`, `libmumble/src/CryptOCB2.{hpp,cpp}` (full files read
  directly) — the pure primitive: constants, `setKey`/`genKey`/`setNonce`/`genNonce`, `encrypt`/
  `decrypt`, `P::process`/`xorBlock`/`s2`/`s3`/`toBlockView`.
- `libmumble/examples/ExampleServer/User.{hpp,cpp}` (full files read directly) — the outer layer:
  `User::decrypt`/`User::encrypt`, the `m_good`/`m_late`/`m_lost`/`m_decryptHistory` fields and their
  update sites. Confirmed by PORTING.md §7.5 (and re-confirmed here by direct reading) to be
  byte-for-byte equivalent to `mumble/src/crypto/CryptStateOCB2.cpp::{encrypt,decrypt}` despite living
  in "examples."
- `mumble/src/mumble/ServerHandler.cpp:229` (`Mumble::Protocol::MAX_UDP_PACKET_SIZE`, cross-checked
  against `User.cpp:179`'s 1020-byte plaintext cap + 4-byte header = 1024).
- The [2019 "How to Abuse and Fix Authenticated Encryption Without Key Commitment"](https://eprint.iacr.org/2019/311)
  paper §9, cited directly in `CryptOCB2.cpp`'s own comments for both counter-cryptanalysis mitigations.

## C++ → Rust mapping
| C++ element | Rust counterpart | Crate/module |
|---|---|---|
| `EVP_aes_128_ecb()` single-block calls (`CryptOCB2.cpp:310-365`) | `aes::Aes128::{encrypt_block,decrypt_block}` | `mumble-crypto` |
| `P::s2`/`P::s3` (sub-block-split doubling, `:373-391`) | `s2`/`s3` on `[u8; 16]` | `mumble-crypto` |
| `CryptOCB2::encrypt`/`decrypt` (`:122-308`) | `CryptOcb2::encrypt`/`decrypt` | `mumble-crypto` |
| §7.4's two counter-cryptanalysis mitigations | inline in `CryptOcb2::encrypt`/`decrypt` | `mumble-crypto` |
| `EVP_CIPHER_CTX_rand_key`/`RAND_priv_bytes` (`:70-79,99-108`) | `getrandom::fill` via `gen_key`/`gen_nonce` | `mumble-crypto` |
| `std::equal` tag/final-block comparisons (`:181,200`, **not** constant-time) | `subtle::ConstantTimeEq` (DEV-21: both comparisons) | `mumble-crypto` |
| `User::m_encrypt`/`m_decrypt`, `m_encryptNonce`/`m_decryptNonce` | `VoiceCryptState`'s `encrypt`/`decrypt` `CryptOcb2` instances + nonce fields | `mumble-client::voice_crypto` |
| `User::decrypt`'s reorder/loss/resync branching (`User.cpp:76-174`) | `VoiceCryptState::decrypt` | `mumble-client::voice_crypto` |
| `User::encrypt`'s ripple-increment + framing (`:176-208`) | `VoiceCryptState::encrypt` | `mumble-client::voice_crypto` |
| `m_decryptHistory` (256-entry array) | `VoiceCryptState::decrypt_history` | `mumble-client::voice_crypto` |
| `m_good`/`m_late`/`m_lost` | `VoiceCryptState::{good,late,lost}` | `mumble-client::voice_crypto` |

## Tasks
- [x] Get explicit sign-off on the 3-crate dependency set for `mumble-crypto` (`aes = "0.9.1"`,
      `subtle = "2.6.1"`, `getrandom = "0.4.3"` — all already named by PORTING.md §7.2/§7.6 as the
      intended choice, sign-off still obtained per the standing rule).
- [x] `mumble-crypto`: `CryptOcb2` (`new`, `encrypt`, `decrypt`), `gen_key`/`gen_nonce`,
      `AuthenticationFailed`, internal `s2`/`s3`/`double_block`/`xor_block`.
- [x] Add `mumble-crypto` as a path dependency of `mumble-client` (workspace-internal, no external
      sign-off needed — same precedent as `mumble-proto`).
- [x] `mumble-client::voice_crypto`: `VoiceCryptState`, `EncryptError`, `DecryptError`, `ripple_increment`/
      `ripple_decrement`, `MAX_PLAINTEXT_LEN`/`MAX_PACKET_LEN`/`WIRE_HEADER_LEN`.
- [x] Wire `pub mod voice_crypto;` into `mumble-client`'s `src/lib.rs`.
- [x] Unit tests (see "Included" above) — 11 passing in `mumble-crypto`, 9 in
      `mumble-client::voice_crypto` (48 total in `mumble-client`, up from 39 after STEP_5; 59 across
      the workspace).
- [x] `cargo build --workspace`, `cargo test --workspace`, `cargo clippy --workspace --all-targets`
      clean; also re-verified `mumble-client`'s existing feature-combination matrix
      (`--no-default-features --lib --tests` and `--no-default-features --features legacy-udp --lib`)
      stays clean — the `live_compat` example itself still requires the `rustls` feature, a
      pre-existing STEP_4 constraint unrelated to this step, not a new one.

## Deviations from the spec
- **[DEV-21] Constant-time comparison extended to the counter-cryptanalysis final-block check, not
  just the tag.** PORTING.md §7.6 explicitly calls out only the tag comparison for
  `subtle::ConstantTimeEq` treatment. This step also applies it to `decrypt`'s
  `final_block == delta` check (§7.4 point 1): both operands are derived from secret-key material
  (`delta` from `AES_encrypt(key, nonce)`; the reconstructed final block from attacker-controlled
  ciphertext XOR the same secret-derived `pad`) compared against attacker-influenced input in the same
  decrypt path the tag-timing concern is about — the same "real, if narrow, risk for a packet-forgery
  oracle" rationale PORTING.md gives for the tag applies here essentially unchanged. This is this
  step's own reasoned extension of the doc's stated intent, not a literal requirement — flagged
  explicitly, not silently smuggled in, since it's a security-relevant judgment call in the single
  highest-risk section of the whole port.
- **[DEV-22] `CryptOcb2::encrypt`/`decrypt` panic on `out.len() != plaintext.len()` (or
  `ciphertext.len()`) instead of replicating the fork's `if (!out.size()) return in.size();` early-out.**
  That C++ branch is a "caller passed no output buffer, so just report how many bytes *would* be
  written without doing any work" query mode — a pattern that serves no purpose in Rust, where the
  caller already knows `plaintext.len()`/`ciphertext.len()` statically before calling. Dropping it has
  zero effect on wire bytes or cryptographic correctness (it's a pure introspection convenience, never
  itself part of the protocol); a length mismatch between `out` and the input is treated as the
  programmer error it actually is, consistent with normal Rust slice-API conventions, rather than a
  runtime/wire condition.
- **[DEV-23] `CryptOcb2::new`/`encrypt` have no fallible/`!*this` path.** The fork's `P::P()` and every
  method behind the `CHECK` macro can fail due to OpenSSL context setup/`EVP_*` call failure — none of
  which has a Rust equivalent, since `aes::Aes128::new`/`encrypt_block`/`decrypt_block` are infallible
  by construction for a well-formed 16-byte key (enforced by the `[u8; 16]` type itself, not a runtime
  check). `CryptOcb2::new` therefore returns `Self` directly (no `Result`), and `encrypt` returns `()`
  rather than a byte count that would always equal `plaintext.len()` anyway (OCB2 never changes
  length) and carries no information a caller doesn't already have.
- **[DEV-24] The C++ "flip a bit"/"unreachable else" dead branch in the in-order nonce case is not
  replicated.** `User::decrypt`'s in-order branch has a defensive `else { return {}; }` for
  `nonceByte == nonce[0]`, which is mathematically unreachable given the enclosing
  `(nonce[0]+1)&0xFF == nonceByte` condition (`x+1 != x mod 256`, always). `VoiceCryptState::decrypt`
  uses a plain two-way `if nonce_byte > self.decrypt_nonce[0] { .. } else { .. }` instead — behaviorally
  identical for every reachable input, just without the dead defensive arm.
- Not renumbered as a fresh deviation (continuing STEP_5's established pattern): the outer layer's
  simplified, direction-agnostic derivation of the final-block checksum contribution
  (`[plaintext(0..len), pad(len..16)]`, computed identically regardless of whether the raw material at
  hand is plaintext or ciphertext) versus the fork's differently-ordered byte-copy choreography per
  direction — proven equivalent in `mumble-crypto/src/lib.rs`'s doc comments; not a behavior change,
  just a cleaner derivation of the same bytes.

## Acceptance criteria
- [x] `CryptOcb2::encrypt`/`decrypt` round-trip correctly across every block-count boundary from 0 to
      1020 bytes (§14's practical cross-check bar, given §12 step 6's own note that **no fixed
      known-answer test vectors exist anywhere** for this OCB2 variant — confirmed directly, not just
      asserted).
- [x] Both counter-cryptanalysis mitigations are exercised and produce their documented, *intentional*
      effects: the flip-a-bit mitigation measurably (and only) corrupts 1 bit for a digital-silence-
      shaped block (dedicated test), and a genuinely tampered ciphertext/tag/nonce is rejected via
      `AuthenticationFailed` rather than a panic or silent wrong output.
- [x] The 3-byte truncated wire tag (§7.5) verifies correctly through `CryptOcb2::decrypt`'s
      caller-length-bounded comparison.
- [x] `VoiceCryptState` correctly classifies and counts in-order, lost, and late (out-of-order-but-
      recent, non-permanent) packets exactly as `User::decrypt`'s branching dictates, including that a
      *replayed* late packet is subsequently rejected by the duplicate-suppression history, and that a
      rejected (tampered) packet does not corrupt state for the next legitimate one.
- [x] `cargo build --workspace`, `cargo test --workspace`, `cargo clippy --workspace --all-targets` all
      clean.

## Notes / open questions carried forward
- **A real, non-obvious property of the actual algorithm, not a bug in this port:** with a
  zero-initialized `decrypt_history` array, a nonce epoch byte (`nonce[1]`) that is *also* still 0 (true
  for the first ~256 packets of any fresh session, before the first low-byte wraparound) is
  indistinguishable from "this position was never visited" — so the very first out-of-order (late or
  lost) packet to land on a given nonce low-byte during that window will spuriously collide with the
  history array's zero default and be rejected as a duplicate. Confirmed present in
  `libmumble/examples/ExampleServer/User.cpp` exactly as ported; per §7.5's byte-for-byte-equivalent-
  to-upstream claim, this is evidently how real Mumble sessions actually behave, not something to "fix."
  `voice_crypto`'s own tests sidestep it deliberately (starting the epoch byte at 1) specifically so
  they isolate the properties they're each actually testing — see the `pair()` helper's doc comment.
  Worth flagging to whoever eventually builds STEP 8's real session driver, since it means genuine
  packet loss very early in a session's first lap can be invisibly dropped rather than recovered.
- §6.1 point 4's three-`CryptSetup`-shapes distinction remains unresolved (STEP_3 → STEP_5 → here);
  whoever writes the glue code connecting a decoded `CryptSetup` message to `VoiceCryptState::new`
  (likely STEP 8) will need to resolve it, since the three shapes presumably supply key/nonce material
  differently.
- STEP_7 (Opus) is next per §12's roadmap, wrapping `audiopus` around STEP_5's `Audio` message payloads
  — independent of this step's crypto work except that decrypted `Audio.opus_data` bytes (once
  `VoiceCryptState::decrypt` + `udp::decode` are eventually wired together, STEP 8) are what STEP_7's
  decoder will actually consume.

## Amendment, 2026-12-11: the decrypt tag has a checked, fixed length (DEV-33)

- **[DEV-33] `CryptOcb2::decrypt` takes `tag: &[u8; N]` with `N` in `MIN_TAG_SIZE..=TAG_SIZE` (3 to 16),
  checked at compile time, instead of the fork's `BufViewConst tag`.** The fork (`CryptOCB2.cpp:181-200`)
  returns the plaintext without computing the tag when `tag` is empty, and its `std::equal` over
  `tag.begin()..tag.end()` reads past the 16-byte computed tag when `tag` is longer (undefined behaviour;
  a slice-index panic in the first port). The port copied both: an empty tag decrypted without
  authenticating. The official client has neither path: `CryptStateOCB2::ocb_decrypt` always writes the
  computed tag and its caller always compares 3 bytes. A fixed-size array makes both misuses fail to
  build (two `compile_fail` doc tests; the check runs at monomorphization, so `cargo check` does not report
  it); 3 is the shortest tag accepted, the wire format's length (§7.5). On an error `decrypt` also fills `out`
  with zeros, since OCB2 writes the full blocks before it checks the tag; the fork leaves them in place.
  No wire byte changes. `voice_crypto` splits the 4-byte header with `split_first_chunk`, so the wire tag
  reaches OCB2 as `&[u8; 3]`. Found by the 2026-12-11 Rust review; fix approved by the owner the same day.
  A breaking change of `mumble-crypto`'s public API; no consumer outside this workspace calls it.
