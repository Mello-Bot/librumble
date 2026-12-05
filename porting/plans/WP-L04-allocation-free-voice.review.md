# WP-L04 — adversarial review (revision 1 of the plan)

**Reviewer:** adversary, fresh context. **Plan reviewed:** `porting/plans/WP-L04-allocation-free-voice.md`, draft rev. 1
(untracked, on top of `9408eff`).
**Sources checked:** librumble `9408eff`: `crates/mumble-client/{Cargo.toml,src/{voice,voice_crypto,udp,codec,lenient,tcp,connection}.rs,src/udp/legacy.rs}`,
`crates/mumble-crypto/src/lib.rs`, `proto/MumbleUDP.proto`, the generated `mumble_udp.rs` (in
`/home/user/target-shared/debug/build/mumble-proto-*/out/`), workspace `Cargo.toml`/`Cargo.lock`; `git diff` of
`d0e8e59..9408eff` and `188f1da..9408eff` for the voice files and `crates/`; WP-L03's worktree
(`/home/user/wt-librumble-l03`, `c38e4b4`) diff against `9408eff`; crates.io sources at the locked versions: prost
0.14.6 (`src/{lib,error,message,encoding}.rs`, `src/encoding/{varint,wire_type}.rs`), prost-derive 0.14.6
(`src/lib.rs`, `src/field/oneof.rs`), bytes 1.12.2 (`src/{bytes,bytes_mut}.rs`, `src/buf/buf_impl.rs`), zeroize 1.9.2,
opus 0.4.0 (`src/lib.rs`), opusic-sys 0.7.9 (`build.rs`, `Cargo.toml`, `opus/CMakeLists.txt`); rumble `5509386`
(`git show`; the checkout is at `1f4b862` on `claude/festive-fermat-82mikw`, same `mumble-client` pin):
`crates/rumble/src/net/{voice,bridge}.rs`, `src/audio/jitter.rs`, `planning/STEP_9.4_security_and_robustness.md`;
librumble-bot `56d1992` (cloned at `/home/user/librumble-bot`, clean): `Cargo.toml`,
`crates/mumble-bot/src/voice/{task,receive,datagram}.rs`, the voice tests, `docs/plans/WP-B01-librumble-bot.md:1772`.
**Experiments:** none compiled or run (WP-L03 is building concurrently). Everything below is source reading with line
evidence. Citations use the plan's prefixes (`src/…`, `crypto/…`, `prost/…`, `bytes/…`, `opus/…` = opus 0.4.0,
`bot/src/…` = `crates/mumble-bot/src/…`).

Severity counts: **0 blocking, 3 major, 8 minor, 2 nits.**

Most of the evidence in §2 is right: S1-S3, R1-R5, the `copy_to_bytes` default for slices, the exact-capacity
`Bytes::from(Vec)` rule, the 39 + 10 existing tests, the crypto check order and the consumer call sites all match the
code (see "Checks that hold" at the end). The problems are one wrong "the legacy parser borrows" claim that breaks a
promised zero, an inconsistent plaintext-hygiene story behind D-7, an underspecified boundary of the hand-written
parser, and several test details that would fail or measure the wrong thing.

---

## Major

### R4-01 — The legacy Opus parser allocates; §3.5's "`parse_legacy_format` returns the borrowed payload" is impossible without touching `udp/legacy.rs`

**Claim (§2.2, §2.5, §3.1, §3.5, §5.2):** "Legacy format … predicted **3** for a decoded Opus packet: R1,
`payload.to_vec()` (`src/voice.rs:766`), R5. The legacy parsers themselves borrow (`src/udp/legacy.rs` allocates only
in its writers)." After the WP: legacy decode 1 (old function) and 0 (new); "`parse_legacy_format` returns the borrowed
payload (`:766` loses its `to_vec`)". `udp/legacy.rs` is not in the file list.

**Evidence:**
- `src/udp/legacy.rs:501-507`: `pub fn parse_opus_frame<'a>(reader) -> Result<(Bytes, bool), UnexpectedEof>` ends with
  `Ok((Bytes::copy_from_slice(payload), is_last_frame))`. That is one allocation per legacy Opus packet, before the
  `payload.to_vec()` of `src/voice.rs:766` (which then copies the `Bytes` once more).
- So today a decoded legacy Opus packet costs **4** (R1, `copy_from_slice`, `to_vec`, R5) and a raw one 3, not 3 and 2.
- `parse_opus_frame` is public API (`pub mod legacy`, `src/udp.rs:13-14`); its return type cannot change under the
  plan's compatibility bar. `parse_legacy_format` cannot return a borrowed payload while it calls this function.
- The building blocks for a borrowing variant are already public and borrow: `VarintReader::read_u64` and
  `read_raw_bytes` (`src/udp/legacy.rs:108-115` returns `&'a [u8]`).

**Failure scenario:** T1's baseline measures 4 where §2.5 says 3 (caught, but the design then has no planned fix);
`legacy_receive_allocates_nothing` cannot pass at T5 without an unplanned edit of a file outside §3.1, or the
implementer copies the 13-bit/`0x2000` header logic into `voice.rs` and the two copies can drift.

**Fix to the plan:**
- §3.1: add `crates/mumble-client/src/udp/legacy.rs`: `+ pub(crate) fn parse_opus_frame_ref<'a>(reader: &mut
  VarintReader<'a>) -> Result<(&'a [u8], bool), UnexpectedEof>`; the public `parse_opus_frame` becomes
  `parse_opus_frame_ref` + `Bytes::copy_from_slice` (output identical). Not a WP-L03 file, so no conflict.
- §2.2/§2.5: legacy decoded Opus today **4** (R1, `legacy.rs:506`, `voice.rs:766`, R5); legacy raw today **3**. Fix the
  sentence "the legacy parsers themselves borrow".
- §5.1: add a unit test that `parse_opus_frame` and `parse_opus_frame_ref` agree (payload bytes and flag) on the
  existing legacy test vectors plus truncated inputs.

### R4-02 — D-7 (A) zeroizes one of four long-lived plaintext buffers, and its "never reallocates" premise does not hold for the consumers' receive sizes

**Claim (§3.5, §3.6, D-7 A):** `plain: Zeroizing<Vec<u8>>`, "reserved to `MAX_UDP_PACKET_SIZE` at construction so it
never reallocates for a packet the server can send; wiped on drop", "reserved once at construction so it does not
reallocate and leave copies behind (the caveat in zeroize's own doc)". The risk table adds "An attacker grows the
session scratch with a large datagram … once per session".

**Evidence:**
- The session already holds three other long-lived buffers with the same or more sensitive content, none zeroized:
  `opus_encode_scratch` (the outgoing Opus payload, byte-identical to what `plain` carries), `tunnel_payload` (a copy
  of that payload; §3.5 makes it "the shared `opus_data` carrier of both encoders"), and `opus_decode_scratch` (the
  last decoded **PCM** of any speaker, i.e. the most directly usable user content) (`src/voice.rs:395-400, 421-423`).
  Wiping `plain` alone gives a false sense of "the session's voice plaintext is wiped".
- `VoiceCryptState::decrypt` has no upper bound on the packet (`src/voice_crypto.rs:213-216`; only `TooShort`).
  Both consumers read datagrams of up to 2048 bytes: rumble `udp_recv_buf = [0u8; 2048]`
  (`rumble/net/bridge.rs:913`), the bot `DATAGRAM_BUFFER = 2 * MAX_UDP_PACKET_SIZE` (`bot/src/voice/task.rs:66`). Any
  datagram of 1029-2048 bytes (spoofed, before authentication, since the core must size `plain` before decrypting)
  makes `plain` reallocate. `Vec` growth copies and frees the old block unzeroed: exactly zeroize's caveat
  (`zeroize/src/lib.rs:501-503`, "Cannot ensure that previous reallocations did not leave values on the heap").
- CLAUDE.md's rule names keys, nonces "or other cryptographic secret material"; voice plaintext is not that (the plan
  says so itself in D-7 B). So the question is consistency and honesty of the claim, not a rule violation.

**Fix to the plan:** re-frame D-7 and change its recommendation to one of:
- **(A')** (my recommendation; cost is four wipes per session lifetime): all four session voice buffers
  (`plain`, `opus_encode_scratch`, `tunnel_payload`, `opus_decode_scratch`) are wiped on drop (`Zeroizing<Vec<_>>`,
  `i16: Zeroize`), and every growth is done **by replacement**: `if buf.capacity() < n { *buf =
  Zeroizing::new(Vec::with_capacity(n)) }` (the old one is wiped as it drops) instead of `resize`/`reserve`. Optionally
  reserve `plain` at 2 × `MAX_UDP_PACKET_SIZE` to match both consumers' receive buffers. Keep the "unauthenticated
  plaintext zeroed on decrypt failure" part unchanged.
- **(B)** as written, with the rustdoc saying plainly that the session keeps the last plaintext and PCM in memory.

Whatever the owner picks, §3.6's sentence "reserved once … so it does not reallocate" must go or be made true by the
replacement rule; add a unit test that a 2000-byte datagram followed by a normal one leaves no reallocation path
(the replacement rule is visible as `capacity()` jumping, not as `realloc`).

### R4-03 — The parser's group-depth boundary is not prost's, and the plan points the implementer at code that is deliberately stricter

**Claim (§3.4):** unknown fields are "skipped as `skip_field` does … groups included, with prost's recursion limit of
100 … and the end-group number check"; "the small overlap with its group scan (`src/lenient.rs:259-298`) is accepted";
§5.1 mutates "nested and unbalanced groups up to depth 101". `decode_audio_ref` "accepts exactly the inputs prost's
generated `Audio::decode` accepts".

**Evidence (prost 0.14.6):**
- `Message::merge` starts with `DecodeContext::default()` = `RECURSION_LIMIT` 100 (`prost/src/message.rs:130`,
  `encoding.rs:48-55`). Every `skip_field` call checks `ctx.limit_reached()` **first**, for every wire type, and a
  field inside a group is skipped with `ctx.enter_recursion()` (`encoding.rs:166-199`, `:85-91`, `:66-70`).
- So a top-level unknown field is checked at count 100, a field directly inside group level *k* at count 100 − *k*.
  Result: **100 nested groups whose innermost group is empty are accepted**; the same with any field (varint,
  fixed, length-delimited or a 101st group) inside level 100 is rejected. The limit is "no field at nesting depth 100",
  not "no group at depth 100".
- `lenient.rs`'s `scan_group` rejects level 100 whatever it contains (`src/lenient.rs:260-263`: "prost rejects the
  group that would be the 100th level", `depth >= RECURSION_LIMIT` with `depth` 1 for the outermost). That is fine for
  `lenient` (rejecting means "not repaired", the prost decode still runs), but it is **not** prost's acceptance set.
  An implementer who mirrors `lenient` (the plan names it as the overlap) rejects an input prost accepts.
- With D-5 (A) the old decoders run on the new parser too, so the divergence changes the existing API's behaviour,
  however exotic the input.
- A "fixed-seed mutation" generator is unlikely to hit "exactly 100 nested groups, innermost empty" by chance; "up to
  depth 101" does not say which contents are generated at each depth.

**Fix to the plan:**
- §3.4: state the rule exactly ("every unknown field, top level included, is skipped with a depth budget; budget 100 at
  top level, minus one per enclosing group; skipping any field with budget 0 is an error; an end-group tag is consumed
  without a budget check"), and say explicitly that `lenient::scan_group` is stricter by design and must not be copied.
- §5.1 `audio_ref_agrees_with_prost_on_mutated_input`: add fixed cases besides the random ones: 99 / 100 nested empty
  groups (Ok), 100 nested with a varint / a fixed32 / an empty length-delimited field / a 101st group in the innermost
  (Err), mismatched end-group at each level, a stray end-group at top level (Err), an unterminated group (Err), and the
  same for `Ping`. Also state that `no-recursion-limit` is not enabled anywhere in the graph (it is not today;
  `grep` of the workspace and both consumers' manifests).

---

## Minor

### R4-04 — A prost `DecodeError` is one **or two** allocations, and the baseline's malformed inputs are not specified

**Claim (§2.2, §2.5):** "R1 plus **one `prost::DecodeError`**, which boxes its payload"; table: "2 (R1 + boxed
error; 3 if the first byte is the ping type …)".
**Evidence:** `DecodeError { inner: Box<Inner> }` with `stack: Vec<(&str, &str)>` (`prost/src/error.rs:19-31, 94-101`).
Every error raised inside a **known** field's merge is passed through `error.push(STRUCT_NAME, field)`
(`prost-derive/src/lib.rs:118-121`, `error.rs:70-72`), which allocates the `Vec` (Box + Vec = 2). Errors from
`decode_key`/`skip_field` are not pushed (1). Fields parsed before the error also allocate (an `opus_data` before a bad
trailing key costs R2 + R3 + 1). Conversely an empty plaintext (`vec![0u8; 0]` does not allocate) or an unknown type
byte (`src/udp.rs:84-86`, no prost call) costs 0 + 0.
**Fix:** §2.2/§2.5: give the count as "1 per key-level error, 2 per field-level error, plus whatever the fields before
it allocated"; in T1's `baseline_counts_of_the_allocating_api` name each malformed input (bytes literal) with its own
expected count (e.g. bad key → R1 + 1; `opus_data` with wire type 0 → R1 + 2; ping-type byte with bad key → R1 + 2,
tried twice).

### R4-05 — `VoiceSession` is `Send` but not `Sync`; the planned assertion does not compile

**Claim (§3.5):** "`VoiceSession` stays `Send` and `Sync` (compile-time assertion added …)"; §5.1
`voice_session_is_send_and_sync`.
**Evidence:** `opus::Encoder`/`Decoder` hold a raw `*mut` and have only `unsafe impl Send` (`opus/src/lib.rs:371,
692`); no `Sync` impl in opus or mumble-client (`grep "impl Sync"`). `VoiceSession` owns an `Encoder` and a
`HashMap<u32, Decoder>` (`src/voice.rs:383-401`), so it is `!Sync` today. The bot only needs `Send` (it moves the
session into a task).
**Fix:** "stays `Send`" and `voice_session_is_send` (assert `Send` only); add that `Zeroizing<Vec<u8>>` keeps it `Send`.

### R4-06 — `first_packet_of_a_sender_is_the_only_exception` asserts an artefact of hashbrown's growth policy

**Claim (§5.2):** "> 0 on its first packet only, 0 afterwards".
**Evidence:** `opus::Decoder::new` allocates only in C (`opus_decoder_create`, `opus/src/lib.rs:696-704`), which the
Rust allocator never sees (§2.3 says so itself). The only Rust allocation on a new sender is the `HashMap` growth in
`entry().insert` (`src/voice.rs:713-717`), which happens for the 1st, 4th, 8th … sender (capacity 3 → 7 → 14) and not
for the 5th-7th. With three senders already present the 4th happens to grow the map; a test with a 5th sender would
measure 0 and fail.
**Fix:** assert "≤ 1 on the first packet of a new sender, 0 afterwards", and document that decoder creation itself is a
C allocation outside the count (R-2). Do not use this test to "document the boundary" with a `> 0`.

### R4-07 — The differential tests must compare floats by bits and pin prost's packed-float rule

**Claim (§5.1):** "on `Ok` every field is equal"; §3.4 "`positional_data`: accepted packed (… consumed 4 bytes at a
time) and unpacked".
**Evidence:** `volume_adjustment` and `positional_data` are `f32` (`proto/MumbleUDP.proto`, fields 6, 7); random
mutations produce NaN bit patterns, and `NaN != NaN`, so `assert_eq!` fails although both parsers agree. Prost's
packed path (`prost/src/encoding.rs:139-164, 224-231` with `float::merge`, `:391-403`) reads 4 bytes from the
**whole** remaining buffer, then checks `remaining != limit`: a packed length not a multiple of 4 is always an error
(`BufferUnderflow` at the end of input, `DelimitedLengthExceeded` otherwise); length 0 is accepted with no values.
**Fix:** compare `volume_adjustment.to_bits()`; since `AudioRef` keeps only `positional_values: usize`, compare it to
`prost.positional_data.len()` (or keep a bit-wise checksum in the test build). Write the packed rule into §3.4 ("length
must be a multiple of 4, else `Malformed`").

### R4-08 — The benchmark's "old vs new" after T5 measures the wrapper, not today's code

**Claim (§5.3, D-9 A):** `examples/l04_bench.rs` reports "encode old/new, decode old/new, raw decode old/new".
**Evidence:** after T4/T5 the "old" functions are reimplemented on the new paths (§3.5); the verbatim base bodies exist
only as crate-private `#[cfg(test)]` copies (§5.1), which an example cannot call. So "old" after T7 is "allocating
wrapper (1 allocation)", not the base implementation (2-5 allocations), and the figure does not answer "what did this
WP gain".
**Fix:** T1 also runs the benchmark's "old" half on the base commit (or the example is added in T1 with only the old
API, run once, numbers logged); T7 runs it again for wrapper and `_into`. State in §5.3 which three columns the work log
gets.

### R4-09 — "A `BytesMut` of exactly the final length" cannot be allocated before the length is known; say how the wrappers stay at one allocation

**Claim (§3.2, §3.5):** "the wrapper allocates one `BytesMut` of exactly the final length, so `freeze()` reuses the
allocation"; `decode_packet` = `decode_packet_into` "into a `Vec` created with the exact length".
**Evidence:** the datagram length is known only after the Opus encode inside `encode_audio_frame_into`, the PCM length
only after the Opus decode. What works: start from `BytesMut::new()` / `Vec::new()` and have the core do exactly **one**
`reserve(n)`/`extend_from_slice` (a `Vec` with capacity 0 grows to exactly `n` for `n ≥ 8` bytes / `n ≥ 4` `i16`s;
`bytes_mut.rs:681-687` → `Vec::reserve`); then `freeze()` sees `len == cap` (`bytes_mut.rs:259-266` →
`bytes.rs:952-956`). Any second `reserve`, or a `put_bytes` that grows, breaks the "1" and adds a `Shared` box
(`bytes.rs:958-960`).
**Fix:** §3.2: "the wrapper passes an empty buffer; the core reserves the exact final size once, before writing" and
make it a rule of the cores (one `reserve` per call). The counting test already pins the result.

### R4-10 — The integration test cannot reach the crate-private mutation generator

**Claim (§5.2):** `rejected_and_malformed_packets_allocate_nothing` covers "malformed tunnel payloads (every mutation
class of §5.1)".
**Evidence:** an integration test sees only the public API (§5.2's own premise); the generator of §5.1 lives in
`udp::borrowed`'s `#[cfg(test)]` module. A `#[global_allocator]` cannot be scoped to one unit test either (it would
count for the whole lib test binary).
**Fix:** a fixed corpus of byte literals in `tests/alloc_free_voice.rs`, one per mutation class (with the R4-03 group
cases and the R4-04 error kinds), plus the authenticated-but-malformed variants built through the public
`VoiceCryptState::encrypt` on a peer state. Say so in §5.2.

### R4-11 — T8 (b)'s "bot's own voice tests run with the counting allocator" measures the bot's test harness

**Claim (§6 T8 b):** "the bot's own voice tests run with the counting allocator copied into one scratch test to confirm
0 per UDP send and per non-delivered receive".
**Evidence:** the bot's voice tests use an in-memory `DatagramPath::Memory` (`bot/src/voice/datagram.rs:55-56, 66,
162-164`), tokio tasks and channels; sending through them allocates in the harness, not in librumble. A thread-local
counter around a whole test also misses work done on other runtime threads, and counts tokio's own allocations on the
current one.
**Fix:** in the scratch prototype, wrap only the library calls the alignment introduces (`encode_audio_frame_into`,
`encode_ping_into`, `decode_packet_raw_ref` + the sender check) in `allocations(|| …)`, or drop the measurement from T8
(b) and keep "diff size + `cargo test -p mumble-bot` green" (the library's counting test is the proof). Note that the
bot builds with `default-features = false, features = ["rustls"]` (`bot/Cargo.toml:14`), so T8 (a)/(b) exercise the
no-`legacy-udp` shape of `DecodedVoice`/`RawVoiceEventRef`, which is good and worth recording.

### R4-12 — D-6 (B) and §3.2 overstate two consumer facts

- **D-6 (B)** says the bot "could replace its own `peek_sender_session`". That function is first-wins, returns `None`
  for a value above `u32::MAX`, stops at the first `sender_session` without validating the rest, and treats wire types
  3/4 as "no sender" (`bot/src/voice/receive.rs:191-217`); `AudioRef` would be last-wins, truncating and fully
  validating. A replacement changes which tunnel packets the bot counts towards its queue (`would_count`,
  `:125-127`). Not a reason to choose B, but the option text should say it is a behaviour change for the bot.
- **§3.2** "The caller clears it before reuse (or splits the packet off, as the bot does)": the split-off pattern is
  not allocation-free; `reserve` on the remaining `BytesMut` allocates whenever the writer still holds an earlier
  packet (`bot/src/voice/task.rs:689-698`, its own comment says so). The zero-allocation claim holds for the
  `clear()` pattern only; say so in the rustdoc of the `_into` functions.

**Fix:** reword both sentences as above.

---

## Nits

### R4-13 — rumble's branch name

`wip/core-fixes` does not exist in `/home/user/rumble`; `5509386` is on `claude/festive-fermat-82mikw` and
`origin/main` (checkout at `1f4b862`, same pin `188f1da`). Cite the commit only, or the branch that holds it.

### R4-14 — Use the shared target directory for T8 (c)

`/home/user/target-shared` already holds a build of this workspace's dependency graph. T8 (c)'s rumble check with
`CARGO_TARGET_DIR` pointed at a shared rumble target (CLAUDE.md: "consider one shared `CARGO_TARGET_DIR`") avoids a
second 10-20 GB `target/` next to WP-L03's T7 (c).

---

## Decisions

| Decision | Verdict |
| --- | --- |
| D-1 Scope | (A) sound. R-1 is correctly attributed to `src/tcp.rs:355-358` (copy-out of frames ≤ `COPY_OUT_MAX`) and to WP-L03's files. |
| D-2 Buffers | (A) sound; add R4-12's `clear()` caveat. (B)'s "new error variant is breaking" is right: `VoiceSessionError` is exhaustive (`src/voice.rs:212-231`). |
| D-3 Parsing | (A) sound and correctly framed: (B) keeps R2 (`copy_to_bytes` default, `bytes/src/buf/buf_impl.rs:2364-2376`) and the boxed error; (C) is breaking (the bot's tests build `Audio` with `Vec`, `bot/src/voice/receive_tests.rs:137` etc.). Conditional on R4-03 and R4-07. |
| D-4 Result shape | (A) sound. The `&mut self` borrow of `decode_packet_raw_ref` fits the bot's `datagram` (disjoint fields `self.udp`, `self.raw`; `publish_crypt` runs after the event is dropped, `bot/src/voice/task.rs:476-499`). |
| D-5 Old functions | (A) sound, but only once R4-01 and R4-03 are fixed: with (A) every parser divergence becomes a behaviour change of the existing API. |
| D-6 Visibility | (A) sound; fix (B)'s text (R4-12). |
| **D-7 Hygiene** | **Change the recommendation:** (A) as written wipes one of four buffers and its "never reallocates" premise is false for both consumers' 2048-byte receive buffers (R4-02). Recommend **(A')**: wipe all four session voice buffers on drop and grow by replacement; or (B) with honest docs. |
| D-8 Proof | (A) sound: per-binary `#[global_allocator]`, `const` `thread_local!` of `Cell`s without `Drop` (no lazy registration, no recursion), counter per test thread, closures that do not print. Fix R4-05, R4-06, R4-10. The "debug zero ⇒ release zero" argument is acceptable. |
| D-9 Benchmark | (A) acceptable once R4-08 defines what "old" means. |
| D-10 Exhaustiveness | (A) sound and consistent. (Pre-existing hazard, unchanged by this WP: the `legacy-udp`-gated variant makes exhaustiveness depend on feature unification; the bot builds without it.) |
| D-11 Live check | (A) sound; it needs an `[[example]]` (required feature `rustls`) and therefore waits for WP-L03's `Cargo.toml`, as planned. |
| D-12 Order | (A) sound: WP-L03's actual diff (`9408eff..c38e4b4`) touches `Cargo.toml`, `connect.rs`, `connect/dial.rs`, `connection.rs`, `handshake.rs`, `lib.rs`, `ping.rs`, `tls.rs`, `README.md`; none of WP-L04's source files (also after R4-01 adds `udp/legacy.rs`). Only `README.md` overlaps, edited last. |

---

## Checks that hold

- S1-S3 and the send counts: `src/voice.rs:511, 515-517`, `src/udp.rs:122-127`, `src/voice_crypto.rs:200`;
  `Bytes::from(Vec)` with `len == cap` takes the boxed-slice path, no allocation (`bytes/src/bytes.rs:952-956`).
- R1-R5 and the receive counts for protobuf audio, ping and tunnel: `src/voice_crypto.rs:280`; prost
  `bytes::merge` → `copy_to_bytes` (`prost/src/encoding.rs:697-723`), forwarded through `&mut T`
  (`bytes/src/buf/buf_impl.rs:2881-2888`) to the default `BytesMut::with_capacity` + `freeze`
  (`:2364-2376`); `Vec<u8>::replace_with` (`prost/src/encoding.rs:675-679`); `src/voice.rs:722`. `Ping` has only varint
  fields and decodes without allocating on success.
- Tunnel encode is already 0 with a cleared buffer (`src/voice.rs:534-567`, `src/udp.rs:112-117`).
- The decrypt check order and the state restore on every error path (`src/voice_crypto.rs:213-297`); the encrypt size
  checks before the nonce increment (`:188-196`); `CryptOcb2::decrypt` writes `out` before the tag comparison
  (`crypto/lib.rs:243, 266, 275`), so zeroing on failure is needed and correct.
- prost rules quoted in §3.4: varint (10 bytes, 10th `< 0x02`, both fast and slow paths, `prost/src/encoding/varint.rs:
  40-55, 138-147, 157-174`), key (`encoding.rs:115-128`, wire types 6/7 via `wire_type.rs:17-31`), `check_wire_type`
  for known fields, oneof last-wins (`prost-derive/src/lib.rs`, oneof `merge`: same variant merges, other variant
  replaces), `uint32` truncation, last-wins `opus_data`, `#[doc(hidden)] pub mod encoding` (`prost/src/lib.rs:17-18`).
- libopus: opusic-sys builds the vendored copy by default (`bundled` in `default`, `opusic-sys/Cargo.toml:30-33`),
  `OPUS_VAR_ARRAYS` default on (`opus/CMakeLists.txt:122-128`); opus 0.4.0's `encode`/`decode` pass slices and
  allocate nothing in Rust (`opus/src/lib.rs:393, 713`).
- `zeroize` is a direct dependency with default features (`alloc`), so `Zeroizing<Vec<u8>>` needs no manifest change
  (`crates/mumble-client/Cargo.toml:20`); zeroize 1.9.2 wipes spare capacity too.
- MSRV 1.85 (workspace `rust-version`): `put_bytes`, `spare_capacity_mut` (1.60), `const` `thread_local!` (1.59),
  `#[global_allocator]` are all older; bytes 1.12.2 and prost 0.14.6 declare MSRV ≤ 1.85.
- Voice files unchanged since `d0e8e59` and `crates/` identical between `188f1da` and `9408eff` (`git diff --stat`).
- Existing test counts: `voice.rs` 32 `#[test]` + 7 `#[tokio::test]` = 39; `voice_crypto.rs` 10.
- Additivity: no glob import of `mumble_client::voice`/`voice_crypto`/`udp` and no extension trait on `VoiceSession`
  or `VoiceCryptState` in either consumer, so the new names and methods cannot collide; examples are auto-discovered
  (edition 2021) despite the existing `[[example]]` entries.
- Consumer call sites quoted in §2.4 and §7 match `rumble@5509386` (`net/voice.rs:936-985`, `net/bridge.rs:913,
  1080-1088, 1160-1164`, `audio/jitter.rs:82, 224`) and `bot@56d1992` (`voice/task.rs:416-434, 450-526, 673-701`,
  `voice/receive.rs:125-170`); the residual is recorded at `docs/plans/WP-B01-librumble-bot.md:1772` (m-10).

---

## Response (plan rev. 2)

All 13 findings accepted; none rejected. Details in the plan's §10.

| Finding | Response | Where in the plan (rev. 2) |
| --- | --- | --- |
| R4-01 | Accepted: legacy counts 4 / 3; `udp/legacy.rs` gains a crate-private `parse_opus_frame_ref`, the public `parse_opus_frame` on top (unchanged signature and output); agreement test | §2.2, §2.5, §3.1, §3.5, §4, §5.1, T3 |
| R4-02 | Accepted: D-7 re-framed as (A') all four session buffers `Zeroizing`, growth by replacement, `plain` at 2 × 1024 (recommended) or (B) no wiping with explicit docs; "never reallocates" removed | §3.5, §3.6, §5.1, §8, D-7 |
| R4-03 | Accepted: exact depth-budget rule, `lenient::scan_group` named as stricter and not to be copied, fixed boundary tests, `no-recursion-limit` check | §3.4, §5.1, §8, T3 |
| R4-04 | Accepted: 1 / 2 allocations per error kind, plus earlier fields; named corpus with per-literal counts | §2.2, §2.5, §5.2 |
| R4-05 | Accepted: `Send` only | §3.5, §5.1 |
| R4-06 | Accepted: ≤ 1 per new sender, then 0; decoder creation is C-only | §2.2, §5.2, §8 R-2 |
| R4-07 | Accepted: floats by bits, positional count, packed length multiple of 4 | §3.4, §5.1 |
| R4-08 | Accepted: benchmark added in T1 on the base code; three columns | §5.3, T1, T7, D-9 |
| R4-09 | Accepted: empty buffer in the wrapper, one `reserve` of the final size in the core | §3.2, §3.3 |
| R4-10 | Accepted: fixed corpus of byte literals in the integration test | §5.2 |
| R4-11 | Accepted: no counting inside the bot's tests; diff size + green suite; no-`legacy-udp` shape recorded | T8 |
| R4-12 | Accepted: D-6 (B) names the behaviour change; zero claim limited to the `clear()` pattern | §3.2, §7.2, D-2, D-6 |
| R4-13 | Accepted: rumble cited by commit | header, citations |
| R4-14 | Accepted as an option | §5.4, T8 |
