# WP-L07 — adversarial review of rev. 1

**Plan:** `porting/plans/WP-L07-review-fixes-wave-2.md` at `af4d23d` (branch `claude/vibrant-planck-m2scxi-wp-l07`).
**Reviewer role:** adversary (2026-12-12). Nothing here edits the plan.
**Revisions checked:** librumble `8784018` (plan base) and `origin/main` `073fd70` (PR #13 merged); librumble-bot `main`
`9591402` and the WP-B06 plan (`origin/claude/vibrant-planck-m2scxi-wp-b06`, `docs/plans/WP-B06-review-fixes-wave-2.md`);
rumble `origin/main` `c882f78` (the local checkout is on another branch with another pin, so every rumble citation below
is `origin/main`); near `fac0b0c`; crate sources in `~/.cargo/registry` (prost 0.14.6, bytes 1.12.2, tokio 1.54.1,
zeroize 1.9.2); upstream `mumble-voip/mumble@ca092bfa` (`ServerHandler.cpp`, `Server.cpp`, `Meta.cpp`, fetched).
Nothing was compiled.

Verdict: the scope and most decisions are right, but rev. 1 is not ready for the owner. Nine major findings: the plan
leaves no way to encode a `SecretCryptSetup`, so the bot fake breaks; the handshake memory bound is wrong by about ten
times; it says D-7 breaks no fake, and that is false; the wiping tests do not catch the mutants they name; the
frame-reader wiping does less than the plan says; counting `ChannelState` messages rejects conforming servers with linked channels (R7-17); the base and the "same
tree" argument are stale since PR #13; the
`set_preset` fix is incomplete; and the rule of D-2 contradicts itself.

## Findings

### R7-01 (major) — `SecretCryptSetup` cannot be encoded: the bot fake and round-trip tests break, "fakes unchanged" is false

**Claim (§3.3, §8.1 row "Fakes"):** the fakes write prost `CryptSetup` with `write_message` and are unchanged (D-11 (A)).
**Evidence:** the bot fake encodes **`Message`** values, not prost values: `mumble-bot-fake/src/wire.rs:48-71`
(`encode_message(&Message)`, arm `Message::CryptSetup(m) => typed!(CryptSetup, m)`, which calls
`message::write_message(.., m)` with `M: prost::Message`). It builds `Message::CryptSetup(proto::CryptSetup { .. })` at
`mumble-bot-fake/src/handshake.rs:415` and `transcript.rs:422`. The planned `SecretCryptSetup` has a private field, no
`prost::Message` impl, no `OutgoingMessage` impl and only `&[u8]` accessors (§3.3 code block). near's tests use this fake
(`near/crates/near-mumble`, `mumble_bot_fake::FakeServer`).
**Failure:** WP-B06 T9 cannot keep the fake encoding the handshake `CryptSetup` unless it rebuilds a prost value from the
accessors. That is an unwiped copy in test code, and the plan does not offer it. librumble's own message tests that
round-trip a `CryptSetup` (`assert_eq!(read, Message::CryptSetup(sent))`) need `From` and a way to write it as well.
**Resolution:** give `SecretCryptSetup` a send path. One of: `pub fn as_proto(&self) -> &mumble_proto::tcp::CryptSetup`
(a borrow; the accessors already expose the bytes, so this leaks nothing new); or `impl OutgoingMessage` (the trait
`send_raw` takes); or a `message::encode`/`write_message` overload for it. Name the bot fake's sites in §8.1, and state in
§3.3 that a server-side writer (the fake, a future `mumble-server`) sends this type.

### R7-02 (major) — `HandshakeLimits`: the stated memory bound is wrong by about 10×, and the default is too large for a multi-bot process

**Claim (§3.4):** memory before `ServerSync` is bounded by `max_state_bytes` plus `max_*_states × size_of::<..>()`.
**Evidence:** the bound counts wire payload bytes, but decoding amplifies them. `UserState` has
`repeated string temporary_access_tokens = 20`, `repeated uint32 listening_channel_add/remove`, and
`repeated VolumeAdjustment listening_volume_adjustment` (`proto/MumbleTCP.proto`, message `UserState`). `ChannelState`
has `repeated uint32 links/links_add/links_remove`. An empty token is 3 wire bytes (two-byte tag and a zero length) and
decodes to a 24-byte `String` header in a `Vec` that grows by doubling: up to ~16× in the worst case. A packed `uint32`
is 1 wire byte and decodes to 4 bytes, up to ~8× with growth. With the 32 MiB default, one malicious server can make one
connection hold ~0.25-0.5 GiB inside the 25 s handshake bound. near runs many bots in one process (`near/CLAUDE.md`,
goal 1), so a handful of hostile or misconfigured servers can exhaust it. Real servers send far less: Murmur's defaults
are `users` 1000 and `channelcountlimit` 1000 (`upstream:src/murmur/Meta.cpp:101, 143`), and a comment, texture or
description of 128 bytes or more goes as a hash. So legitimate pre-sync state is in the hundreds of kB, and even 65 536
users with small inline fields come to about 10-15 MiB.
**Failure:** the rustdoc and the ADR would promise a bound that does not hold. The DoS that review 6 names (GBs before
`ServerSync`) shrinks but does not go away, and the bot's `max_state_bytes = inbound_bytes` (WP-B06 §3.7) adds to it.
**Resolution:** count a decoded-size estimate rather than the payload length: payload plus `size_of` of the message plus
`24 ×` repeated strings plus `4 ×` repeated `u32` plus `16 ×` volume adjustments, for example, or simply
`encoded_len`-independent `capacity` sums after decode. Alternatively, cap the repeated fields per message. State the
real worst case in the rustdoc. Consider a lower default for bytes (8-16 MiB is still about 1000× a default Murmur). Add
a test with an amplifying payload (many empty `temporary_access_tokens`) that asserts the limit trips on the estimate,
not on the wire bytes. D-4 should show this trade-off.

### R7-03 (major) — D-7 (A) breaks or silently changes existing tests; the plan says it breaks none

**Claim (§8.2 row "Handshake limits, session check"):** "rumble's fakes always send `session` (`net/bridge.rs:2215`), so
D-7 (A) breaks none of them". §3.7 implies the same for the bot.
**Evidence:** `ServerSync::default()` (no session) is sent by rumble `crates/rumble/src/net/bridge.rs:2664` (test
`drive_connection_reports_disconnect_with_a_reason_on_stream_error`, which then calls `Connection::from_stream(..).unwrap()`),
by librumble `src/connection.rs:1010, 1051, 1216, 1242`, and by the bot `src/connect.rs:1065` (test
`closing_before_the_server_config_is_a_handshake_error`).
**Failure:** the rumble test panics. The bot test keeps passing, but for the wrong reason: it expects
`ConnectError::Handshake(_)` because the connection closes before `ServerConfig`, and with D-7 (A) the handshake fails
earlier on `MissingSession`. The test still passes but no longer tests what its name says. That is a silent loss of
coverage, which LESSONS L6's whole-suite rule does not catch.
**Resolution:** list all six sites in §8 and in `MIGRATION-L07.md`. Require WP-B06 to send `session: Some(..)` in that
bot test, so it still reaches the close before `ServerConfig`. Rewrite librumble's four tests in the task that adds the
check (T10). Also decide whether `Some(0)` is a missing session: upstream disconnects when no user matches
(`Messages.cpp`, `msgServerSync`), and the plan only checks `None`.

### R7-04 (major) — The wiping tests cannot fail on the mutants they name

**Claim (§6, L4-2):** `needs_drop::<SecretCryptSetup>()` plus an in-place `zeroize()` kills the mutant "no `Drop` impl".
L3-2 relies on `needs_drop::<Credentials>()` in the same way.
**Evidence:** `needs_drop` is `true` for any type with a `Vec`/`String` field, whatever its `Drop` impl is. An in-place
`zeroize()` test exercises `Zeroize`, not `Drop`. The plan's marker `impl ZeroizeOnDrop for SecretCryptSetup {}` stays when
the mutant removes `Drop`. L4-3's drop counter counts drops, not wipes.
**Failure:** removing `impl Drop for SecretCryptSetup` keeps every listed test green. The release would then ship the key
in unwiped buffers while the log records the property as tested.
**Resolution:** make the property structural. Write `pub struct SecretCryptSetup(Zeroizing<mumble_proto::tcp::CryptSetup>)`:
zeroize 1.9.2 gives `Zeroizing<Z>` `Default` (derived), `Clone` (`lib.rs:604`), `Zeroize` and `Drop`, and the prost type is
already `Zeroize` (`mumble-proto/build.rs:24`). There is then no hand-written `Drop` to delete. The decode path wraps the
`Zeroizing<CryptSetup>` it merged into directly, with no `mem::take`. The test asserts the field type through a
`fn assert_zeroize_on_drop<T: ZeroizeOnDrop>(_: &T)` helper, which does not compile against the mutant. For
`Credentials`, keep the field-type helper (it does work: `Option<Z>` and `Vec<Z>` are `ZeroizeOnDrop` when `Z` is,
`zeroize/src/lib.rs:409, 521`) and drop the vacuous `needs_drop` assertion. Better still, add one integration test (own
binary, like `tests/alloc_free_voice.rs`, whose allocator already carries a `SAFETY` justification): a global allocator
that scans every freed block for a marker key. Run a full handshake over a duplex, a later `CryptSetup` and a
connection drop, and assert that no freed block contained the key. That one test also covers R7-05.

### R7-05 (major) — F-R1-4b: the frame-reader wiping is not "unconditional"; the claim and test L4-4 miss several copies

**Claim (§3.3):** zeroing the consumed region before `advance` and handing out an owner-backed `Zeroizing` buffer "makes
the wiping unconditional". `read_frame` "does the same for type 15".
**Evidence and failure scenarios:**
1. `FrameReader::read_frame` calls `self.buf.reserve(HEADER_LEN + size - self.buf.len())` once a header is buffered
   (`src/tcp.rs:394-395`). When a `CryptSetup` frame arrives split across two reads (a TLS record boundary, or a trickle),
   `BytesMut::reserve` either reallocates (the old block, holding the partial key, is freed unwiped) or reclaims by
   copying the data to the front of the allocation (the source bytes stay in spare capacity). Neither path is wiped by a
   zeroing that runs only once the frame is complete.
2. `tcp::read_frame` uses `read_to_end` on a `take(size)`. With a partial read, tokio reads the next bytes into a 32-byte
   stack buffer (`tokio-1.54.1/src/io/util/read_to_end.rs:77-96`), a stack copy of key bytes. For a payload under
   32 bytes it reallocates before reading. "The same for type 15" needs `read_exact` into a pre-sized
   `Zeroizing<Vec<u8>>`, not `read_to_end`.
3. prost decodes a `bytes` field into `Vec<u8>` with `clear(); reserve(len); put(..)` (`prost-0.14.6/src/encoding.rs:675-678`).
   When the payload repeats a field with a longer second value, the first allocation is freed unwiped. That needs an
   abnormal server, but it is a read-path copy the plan does not list.
4. L4-4 feeds whole frames, so it cannot see cases 1 and 2. Its `FrameReader::backing_bytes_for_test` reads memory
   before `BytesMut`'s current pointer, which needs `unsafe` that depends on `bytes` internals (KIND_VEC offset versus
   KIND_ARC after `split_to`). That is fragile, and it goes against the no-`unsafe` rule the review's finding 8 wants
   enforced.
**Resolution:** either fix cases 1-2 (for a buffered header of type 15, copy the partial frame into a fresh
`Zeroizing<Vec<u8>>` assembly buffer instead of growing `buf`; `read_frame` with `read_exact`), or list all three as
documented residuals next to rustls's buffers and stop calling the wipe unconditional. Replace L4-4 with the scanning
allocator test of R7-04, fed by a `Trickle` reader (the type already exists in `tcp.rs` tests) so frames arrive split.

### R7-06 (major) — Stale base: PR #13 conflicts with T2/T11, and "the merge commit has the same tree as the tested head" is already false

**Claim (header, §3.1, §8):** "This plan does not touch `tls.rs`"; whichever of WP-L07 and pin-docs merges second rebases;
"a merge commit has the same tree as the tested head".
**Evidence:** pin-docs merged as `073fd70` (`tls.rs` +96 lines, two fixtures, a FOLLOW-UPS row). `tls.rs` calls
`handshake::perform_handshake` and builds `Credentials { .. }` literals in tests (`8784018`: `tls.rs:703`; `073fd70`: about
`:733-736` and `:1449`). `Credentials` literals also live in `src/connect.rs`, `src/connection.rs` and `src/lib.rs`, and
`perform_handshake` is called in `src/handshake.rs` tests `:495, 531, 662`. T2's file list (`handshake.rs`, `lib.rs`,
`examples`) and T11's file list omit `tls.rs`, `connect.rs` and `connection.rs`. Because `main` moved, a GitHub merge of
the WP branch produces a tree that is not the head's tree.
**Failure:** T2 and T11 touch `tls.rs` anyway, which contradicts the plan's coordination statement. T12 verifies the
consumers against a head whose tree differs from the merge commit that the bot (WP-B06 T12) and rumble then pin. The
difference is docs and tests here, but the argument "same tree, no re-verification" is wrong as written and will be
wrong again for anything else that lands on `main` during the WP.
**Resolution:** rebase onto `073fd70` before T1. Add `tls.rs`, `connect.rs` and `connection.rs` to T2's files. Say in
T11 that the in-crate tests of `perform_handshake` (handshake and tls) move to `Connection::from_stream`, keeping what
they test (the `ExactSource` path disappears, so say which tests are deleted and why). Require the branch to be
rebased on `main` right before T12, and again if `main` moves before the merge, or the gate to rerun on the merge
commit. Fix WP-B06's same-tree argument the same way.

### R7-07 (major) — L15f is incomplete: `set_preset` also drops the sample rate and an `Auto`/`Max` bitrate

**Claim (§3.7):** the only defect of `set_preset` is that VBR and phase inversion are lost.
**Evidence:** `src/codec.rs:237-247` rebuilds with the constant `SAMPLE_RATE` (48 000), not the rate the encoder was built
with (`Encoder::new(channels, sample_rate, preset)`), and re-applies `get_bitrate()`. libopus's `OPUS_GET_BITRATE` returns
the effective bitrate, so `Bitrate::Auto` or `Bitrate::Max` become a fixed `Bits(n)` after a preset change (the plan's own
§3.7 note on `bitrate()` says the same).
**Failure:** an encoder built at 16 kHz silently becomes 48 kHz, and the next encode fails or misbehaves. An `Auto`
encoder stops adapting after a preset change. The plan would log `set_preset` as fixed.
**Resolution:** cache the configured `sample_rate` and the configured `Bitrate` (not the queried value), and reapply
both on rebuild. Extend L15-2 with a 16 kHz encoder and an `Auto` encoder (fail-before on the old code).

### R7-08 (major) — D-2's written rule contradicts the catalog it keeps: `Message::Authenticate` carries secrets and stays prost

**Claim (§3.3, D-2 (A)):** the library owns the type "where a value carries a secret".
**Evidence:** `Message::Authenticate(mumble_proto::tcp::Authenticate)` (`src/message.rs:40`) is decoded by
`read_message`/`decode_frame` with the password and tokens in plain `String`s. D-11 (A) keeps these functions "for a
peer, a server, or a test fake", which are exactly the readers of `Authenticate`. Its frame (type 2) also gets none of
the reader wiping of R7-05.
**Failure:** the ADR would record a rule that the same release breaks. A future `mumble-server` (kept as a reserved crate,
D-12) would inherit unwiped client passwords by design.
**Resolution:** either wrap it as well (the private `SecretAuthenticate` already exists, `src/handshake.rs:131-150`) or
write the exception into the rule: "received `Authenticate` exists only on the server side, which this client library does
not serve; to be revisited with `mumble-server`". Add a register row either way.

### R7-17 (major) — Counting messages rejects linked-channel servers: Murmur sends two `ChannelState`s per linked channel

(Raised by the WP-B06 adversary as MJ-2; verified here.)
**Claim (§3.4):** "Counting messages, not distinct ids: [...] Murmur sends one per entity (§2.2), so the count equals the
entity count against a conforming server."
**Evidence:** upstream `Server::msgAuthenticate` sends the channel tree with one `ChannelState` per channel, then a
**second** `ChannelState { channel_id, links }` for every channel that has links ("Transmit links",
`upstream:src/murmur/Messages.cpp:416-462`). The bot fake models the same second pass
(`mumble-bot-fake/src/handshake.rs:462-470`). §2.2's row "one `ChannelState` per channel" is therefore wrong as well.
**Failure:** a server with 90 channels, 15 of them linked, sends 105 `ChannelState` messages before `ServerSync`. The bot
passes `max_channel_states = max_channels` (WP-B06 §3.7, `ResourceLimits::max_channels`). With a cap of 100, the
handshake fails with `LimitExceeded(ChannelStates)` against a conforming server that has fewer channels than the cap. The
error is permanent (every reconnect fails the same way) and looks like a server fault.
**Options:**
- (a) librumble counts **distinct ids** (`channel_id` for `ChannelState`, `session` for `UserState`) with a `HashSet<u32>`
  per kind, at most 65 536 entries, so well under 1 MiB at the cap. Repeated messages for the same id stay bounded by
  the byte budget (with the decoded-size estimate of R7-02, they cost memory).
- (b) librumble documents the limit as a message limit, and the consumers pass twice their entity cap.
**Position: (a).** The consumers think in entities (the bot's `max_users`/`max_channels`, a server's `users` and
`channelcountlimit`), and the limit exists to bound memory, which the byte budget already does per message. Option (b)
pushes a Murmur wire detail into every consumer. "Twice" is also a guess: upstream sends one links message per linked
channel today, but nothing in the protocol caps the number of updates per id, and the own `UserState` can arrive more
than once. Under (b), a consumer that forgets to double fails in the field, not in tests. A message without an id
(`channel_id`/`session` absent) cannot be matched to an entity. Count each such message as a new entity (conservative,
it still trips the cap under a flood), or refuse it as a protocol error. The rustdoc states which. The fields of
`HandshakeLimits` become `max_channels`/`max_users` ("distinct ids"), and `HandshakeLimit::{Channels, Users}`.
**Tests required (T5):**
1. `linked_channels_do_not_count_twice`: a duplex fake sends N channel states, then K links messages for K of those
   ids (the upstream order). With `max_channels = N` the handshake succeeds, and with `N - 1` it fails with
   `LimitExceeded(Channels { limit: N - 1 })`. Fail-before: in the scratch copy, the plan's message counter refuses the
   first case. That is the evidence that the design changed.
2. `repeated_states_for_one_id_are_bounded_by_bytes`: many `ChannelState`s for the same id pass the id cap and are
   stopped by the byte budget (mutant: byte check removed).
3. The same as 1 for users: the own `UserState` sent twice still counts as one.
4. Messages without an id: the documented behaviour (counted as new, or a protocol error).
5. The bot's Murmur conformance (T12) should include a linked pair of channels with `max_channels` set to the exact
   channel count. `conformance_setup` would need to create the link; if that is out of reach, the reviewer states it
   and test 1 stands in.

### R7-09 (minor) — The `compile_fail` doc test cannot detect one missing `#[non_exhaustive]`

L7-1 describes one doc test `error_enums_are_non_exhaustive` with an exhaustive `match` "on each listed error". A
`compile_fail` test passes if anything fails to compile, so with eleven or more matches in one block, removing the
attribute from one enum still leaves ten errors and the test passes. The stated mutant survives. A typo also makes it
pass. `LegacyVoiceError`/`VarintError` exist only with `legacy-udp`, so under `--no-default-features` the block fails for
the wrong reason. **Resolution:** one `compile_fail,E0004` block per enum, with the legacy ones under
`#[cfg_attr(feature = "legacy-udp", doc = ..)]` or a feature-gated doc module.

### R7-10 (minor) — Consumer migration tables miss sites

Bot: `codec::packet_channels` returns `Channels` after T9, but `src/voice/task.rs:799, 1621, 1635` and
`tests/scenarios/voice.rs:14, 151, 241` compare it with integers. The fake's `CryptSetup` sites are covered by R7-01.
rumble: `encoder.preset().unwrap()` at `net/voice.rs:1787, 1932` (`preset()` stops returning `Result`). The "Credentials"
row of §8.1 should also say that `mumble-bot-fake/src/selftest*.rs` are bot-repo sites (they are listed, good). These
are caught by the compiler, but §8 is the stated "evidence that the migration is complete", and `MIGRATION-L07.md`
copies it.

### R7-11 (minor) — Version arithmetic and tag target

With the skill's rules (major +1 resets minor and patch; then minor +1 if there is at least one non-breaking `feat`),
WP-L07 contains the plain `feat(voice): classify decode results for the resync rule` (T8, second commit). After a wave-1
tag its release is therefore **`2.1.<patches>`**, not `2.0.x` (§9, D-10). Verified with `next_version.py`: `8784018` and
`27e057e` both compute `1.1.79`, as stated, but `main` (`073fd70`) computes `1.1.83`. Tagging `v1.1.79` on `8784018`
leaves PR #13 outside wave 1, although it is part of it in substance. **Resolution:** tag `main` at the time of tagging
with the version computed there (now `v1.1.83` on `073fd70`), and write `2.1.x`, or recompute at merge time.

### R7-12 (minor) — Cross-plan dependency points at the wrong WP-B06 task

T12 depends on "WP-B06 T7", but WP-B06's T7 is the F8 conformance normaliser. The adaptation to WP-L07 is WP-B06 T9-T11
(`docs/plans/WP-B06-review-fixes-wave-2.md`, task table). Point T12 at WP-B06 T11 (its verification).

### R7-13 (minor) — A hand-written constant-time `PartialEq`

§3.3's "length-then-xor-fold" is a hand-made constant-time compare. The compiler gives no guarantee for it, and the
workspace already has the established implementation in `mumble-crypto` (`subtle = "2.6.1"`). `PartialEq` exists only so
that `Message: PartialEq` keeps compiling for tests, and nothing compares keys on a timing-sensitive path. Either use
`subtle::ConstantTimeEq` (a new direct dependency of `mumble-client` for an approved crate, so ask the owner), or derive
an ordinary comparison and say in the rustdoc that it is not constant-time (as `CertificatePin::matches` does,
`src/tls.rs:325-329`). Do not invent one.

### R7-14 (minor) — `ResyncRule::observe` is easy to misuse with tunnelled results; two constants say "max packet"

`observe<T>(&Result<T, VoiceSessionError>)` accepts a tunnel result as readily as a datagram result, and the plan relies
on a doc sentence ("Tunnelled packets are never passed here"). rumble distinguishes the two (`net/voice.rs:1093-1096`).
Name it for its input (`observe_datagram`) or take the transport. In addition, `voice_crypto::MAX_PACKET_LEN` (1024)
is documented as "the protocol's max UDP voice packet size, header included" (`src/voice_crypto.rs:36-37`), and the new
`MAX_DATAGRAM_LEN` (1028) is "the largest datagram Murmur sends". Reconcile the two rustdocs, or the reader will not
know which bound applies where. §3.1's "L1c tunnel and datagram limits" for `voice.rs` should also say what changes for
the tunnel (nothing, per WP-L06).

### R7-15 (minor) — `RejectKind::is_configuration` is retry policy

`is_configuration` decides whether to retry, which is application policy (the review's "Divisione delle responsabilità",
point a). rumble does not use it, and the bot keeps its own `RejectKind` (§3.8). Lifting it into librumble adds API that
only the bot's policy needs. Leave it in the bot, or document it as advice, not semantics.

### R7-16 (minor) — L6-2 "no extra memory" and L4-6 are under-specified

L6-2's mutant "check after push" changes memory by one message, which the test cannot observe through the reader. It
needs the outcome's length or an allocation count. L4-6 allows "reviewed by reading" for the partial-decode wipe. With
the structural `Zeroizing<CryptSetup>` of R7-04, the decode target is `Zeroizing` by type, and the scanning allocator test
covers it at run time, so the escape hatch can go.

## Checked and found sound

- **Scope versus the review and the register:** findings 3, 6, 7, 15, 16, 17 and the rows F-R1-3/-4/-4b/-4c/-6/-7/-15/-16/-17/-1b/-1c
  and the `Reject` half of F-R1-A4 are all covered. The non-goals are additive.
- **`Drop` on the payload, not on the containers:** moves out of `Message`/`Event`/`HandshakeOutcome` keep compiling. The prost
  `CryptSetup` stays `Zeroize`-only (struct-update sites `src/voice.rs:342`, bot `io/writer.rs:408`, `voice/task.rs:1439`
  unaffected). F-R1-4c closes by construction. `Zeroizing<Option<SecretCryptSetup>>` in rumble (`net/bridge.rs:1192`)
  keeps compiling, since `Option<Z: Zeroize>: Zeroize`.
- **`Bytes::from_owner`** exists in bytes 1.12.2 (`src/bytes.rs:254`, `T: AsRef<[u8]> + Send + 'static`).
  `Zeroizing<Vec<u8>>: AsRef<[u8]>` holds (`zeroize/src/lib.rs:649`). Owner-backed `is_unique` is `false`
  (`bytes.rs:1145`), so L4-5's observable works. `Zeroizing<String>: From<String>` holds (`lib.rs:617`).
- **`Credentials`:** the builder with `impl Into<Zeroizing<String>>` accepts both `String` and `Zeroizing<String>` without a
  copy. `Clone`/`Default` derive. The redacted hand-written `Debug` stays. D-3 (A) is reasonable.
- **D-6:** upstream's client discards any datagram above 1024 before the sender check and before decryption
  (`ServerHandler.cpp:236-247`). Murmur sends `len + 4` (`Server.cpp:1096-1133`). Treating `TooLong` as neither good nor
  failure matches the register row F-R1-1c. Both consumers read into 2048-byte buffers (bot `DATAGRAM_BUFFER`,
  `voice/task.rs:73`), so 1025-2048-byte datagrams reach the check. rumble's existing match counts `Decrypt(_)` as neither
  (`net/voice.rs:1094, 1116`). The bot's wildcard at `voice/task.rs:574` would count `TooLong` as good, as the plan says,
  and WP-B06 adopts `observe` in the same commit.
- **`#[non_exhaustive]` list:** it matches every public enum in `mumble-client` (`grep` of `pub enum`). The exhaustive side
  is consistent with the stated rule. `mumble-crypto` has no error enum (`AuthenticationFailed` is a unit struct).
  `HandshakeOutcome` as `#[non_exhaustive]` with `Default` and public fields allows `default()` followed by
  assignments across crates. There are 13 consumer literal sites (9 bot, 4 rumble), and no exhaustive destructuring.
- **L16 removals:** no consumer uses `perform_handshake`, the free `ping::send_ping`, `UdpFallbackPolicy`,
  `classify_crypt_setup`, `DecodeChannels` (only a rumble comment), or the `openssl`/`server` features. The bot uses
  `default-features = false, features = ["rustls"]` and rumble uses the defaults.
- **near:** `crates/near-mumble` uses only `mumble_bot`/`mumble_bot_fake` (`FakeServer`, `PermissionPolicy`), with no
  `mumble_client` path, so it is affected only through the bot. R7-01 still reaches near's tests through the fake's internals.
- **Versioning:** no tag exists, and every `!` commit after the first adds nothing while there is no tag (skill rules 1
  and 4). The `0.1.0` manifest versions are left alone, which is correct because the consumers name them.
- **Concurrency/cancellation:** no new task, lock or channel. The limit counter lives in the `collect_outcome` future, and
  `try_decode` stays synchronous. `SecretCryptSetup`/`Credentials` are `Send + Sync`.
- **Crypto-agility:** no primitive changes. OCB2 stays fixed by the protocol and is named in one place. No new dependency
  (except optionally `subtle`, R7-13).
- **Ordering:** one implementer in order (D-13 (A)) respects the two-compile-slot rule while WP-B06 builds. L15f comes
  before the breaking codec commit. The commit types follow LESSONS L5. The whole crate suite runs before each signature
  change (L6).
- **Conformance:** required at T12 through the bot reviewer, which is correct for a package that touches the handshake
  and voice.

## Position on the owner decisions

| D | Position |
| --- | --- |
| D-1 | (A), once R7-01..08 and R7-17 are resolved in rev. 2. |
| D-2 | (A), with the rule amended for `Authenticate` (R7-08) and a send path for `SecretCryptSetup` (R7-01). |
| D-3 | (A). |
| D-4 | Counts of **distinct ids**, not messages (R7-17); 65 536 is fine. Bytes: not (A) as stated. Count a decoded-size estimate and lower the default to 8-16 MiB, with the real worst case in the rustdoc (R7-02). |
| D-5 | (A), with per-enum `compile_fail,E0004` tests (R7-09). |
| D-6 | (B) 1028, verified upstream. Reconcile with `MAX_PACKET_LEN` (R7-14). |
| D-7 | (A), with the corrected consumer list and the bot test kept meaningful (R7-03). Decide on `Some(0)`. |
| D-8 | (A). |
| D-9 | (A). |
| D-10 | (A) in spirit. Tag the `main` head with its computed version (now `1.1.83`), and expect `2.1.x` for WP-L07 (R7-11). |
| D-11 | (A). |
| D-12 | (A). (B) costs little but loses nothing either. Neutral. |
| D-13 | (A). |
| D-14 | (A). |
| D-15 | (A). |
