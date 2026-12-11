# WP-L06 — adversarial review (plan rev. 1)

**Reviewer:** adversary, fresh context. **Plan reviewed:** `porting/plans/WP-L06-review-fixes-wave-1.md`, draft rev. 1
(worktree `/home/user/librumble-wp-l06`, branch `claude/vibrant-planck-m2scxi-wp-l06`, base `ac75709`).

**Owner constraints applied (2026-12-11):** wave 1 is additive only; findings 3, 6, 7, 15-17 are wave 2; A1 is out;
finding 2 is PR #9 (`origin/claude/vibrant-planck-m2scxi-ocb2-tag`, not merged).

**Sources checked:**
- librumble `ac75709`: `crates/mumble-client/src/{udp/legacy,voice,voice_crypto,tls,connect,connect/dial,ping,lib}.rs`,
  `tests/alloc_free_voice.rs:632-660`, `crates/mumble-client/Cargo.toml`, `crates/mumble-proto/{build.rs,Cargo.toml}`,
  `Cargo.lock` (rustls 0.23.48, aws-lc-rs 1.19.0, hashbrown 0.15.5/0.17.2).
- PR9: `git diff origin/main...origin/claude/vibrant-planck-m2scxi-ocb2-tag` (5 commits, `b7f1a32` is
  `fix(mumble-crypto)!`, `CryptOcb2::decrypt<const N: usize>(.., tag: &[u8; N])`).
- The review (`porting/reviews/2026-12-11-rust-review.md` on `claude/vibrant-planck-m2scxi`), findings 1-17.
- librumble-bot `271e712`: `src/budget.rs:1-260`, `src/connect.rs:190-340`, `src/voice/task.rs:500-560`, the list of
  `tests/` (`voice.rs`, `voice_udp.rs`, `connect_loopback.rs`, `identity_tls.rs`, `lifecycle.rs`, …), `Cargo.toml`.
- rumble `5893ccd`: `net/voice.rs:1035-1070`, `net/bridge.rs:946, 1219`, `net/trust_store.rs:1-45`, `Cargo.toml`.
- Upstream files fetched by the planner (`…/planner-WP-L06/up/`, read as data): `PacketDataStream.h:20-90, 195-262`,
  `MumbleProtocol.cpp:85-420`, `Server.cpp:1096-1140, 1775-1800`, `ServerHandler.cpp:225-260`,
  `CryptStateOCB2.cpp:195-225`. uMurmur `src/client.c` (master, fetched): `Client_read_udp`, `Client_voiceMsg`,
  `Client_send_udp`.
- Crate sources in `~/.cargo/registry`: rustls 0.23.46 and 0.23.48 `msgs/persist.rs:273-293` (resumption across
  verifiers), `client/hs.rs:1182-1196`; tokio-rustls 0.26.6 `common/mod.rs:99-116`; hashbrown 0.15.5
  `raw/mod.rs:3095-3130` (`erase`) and `reserve_rehash` (`:2644-2651`).
- `near/docs/process/WORKFLOW.md` (standing rules, crypto-agility), `LESSONS.md` L5, L6, L14, L15, L22.

**Experiments:** none compiled (planning review). Everything below is source reading.

Severity counts: **0 blocking, 4 major, 9 minor.**

The plan is careful and mostly right. The additivity analysis holds for every item I could test against the code:
`CryptSetupUpdate` has only `Copy` fields and no lifetime parameter, so `Drop` neither blocks a pattern nor extends a
borrow. Both consumers only match `UnexpectedShape`. `ConnectStage` is `#[non_exhaustive]`. The new items are inherent
methods or trait impls. The iterative varint matches upstream marker for marker. The pinning verifier keeps the
handshake-signature check. The majors are about **behaviour** that the plan calls unchanged but that is not (R6-01),
about a **verification step** that does not meet the compatibility bar it claims (R6-02), about a **decision framed
without the upstream model** (R6-03), and about a **hot-path claim** that hashbrown does not guarantee (R6-04).

---

## Findings

### R6-01 (major): D-8 (A) feeds an undecrypted datagram to the consumers' resync rule as a decrypted one

**Claim (§3.2, §4):** an oversize datagram is refused "before decryption with the same variant
[`UnrecognizedPacket`] … a consumer that counts only `Decrypt(Rejected)` for its resync rule (`voice::ResyncRule`) is
unaffected."

**Evidence.**
- The library documents the opposite contract. `src/voice.rs:270-275` (rustdoc of `ResyncRule`) says
  "`Ok(_)` **or any other error** (the datagram decrypted, then did not decode) → [`ResyncRule::on_decrypted`]". It
  also says that a too-short datagram, dropped before decryption, is "neither a failure nor good".
  `VoiceSessionError::UnrecognizedPacket` is documented as "a framing-level failure *after* successful OCB2
  authentication" (`src/voice.rs:327-330`), and its `Display` says "after decryption" (`:349-350`).
- Both consumers follow that contract. The bot calls `Err(_) => udp.resync.on_decrypted(now)`
  (`bot/src/voice/task.rs:551`). rumble calls `(_, Transport::Udp) => self.resync.on_decrypted(now)` for every
  non-`Decrypt` error (`rumble/net/voice.rs:1047-1050`). Both read into 2048-byte buffers (`bot/src/voice/task.rs:72`,
  `rumble/net/bridge.rs:946`), so datagrams of 1025-2048 bytes do reach the library.
- Murmur sends UDP datagrams of up to `len + 4` bytes for a plaintext of up to 1024 bytes
  (`Server.cpp:1102-1133`), so datagrams of 1025-1028 bytes are legitimate server output. The official client drops
  them (`ServerHandler.cpp:241-247`). uMurmur behaves the same way (`Client_send_udp` encrypts `len + 4`, with no check
  against `UDP_PACKET_SIZE`).

**Failure scenario.** The decrypt nonce has drifted, so every real datagram returns `Decrypt(Rejected)`. Meanwhile,
spoofed datagrams of 1025 bytes or more arrive with the server's source address. An off-path sender only needs the
client's UDP port. A non-conforming server can trigger the same thing. Under D-8 (A) each oversize datagram yields
`UnrecognizedPacket`. Each consumer then calls `on_decrypted`, which refreshes `last_good`, so `on_decrypt_failure`
never becomes due. As a result the client never sends the resync request (`ServerHandler.cpp:275-283`), and UDP voice
stays dead until the transport policy gives up on UDP. Before the change, the same datagrams returned
`Decrypt(Rejected)` and counted as failures, which is the correct behaviour.

**Resolution.** Recommend **D-8 (B)** for wave 1. The benefit of (A) is small: both consumers already bound the datagram
at 2048 bytes, and `PLAIN_CAPACITY` is 2048, so the plaintext buffer never grows by replacement in practice. Add a
register row for wave 2: a distinct pre-decryption refusal (`DecryptError::TooLong`, possible once finding 7 makes
`DecryptError` `#[non_exhaustive]`; today it is exhaustive, `src/voice_crypto.rs:59-69`), documented in `ResyncRule` as
"neither a failure nor good", like `TooShort`. If the owner wants (A) anyway, the only additive option that keeps the
contract is `Decrypt(DecryptError::TooShort)`, which gives the wrong name. Either way, correct §3.2: the sentence about
consumers that are "unaffected" is false. Note also that Murmur can legitimately send 1025-1028-byte datagrams, which
librumble decodes today.

### R6-02 (major): T11 does not run the consumer suites that exercise the changed paths, and it does not reach the bar the plan sets

**Claim (header, lines 11-12):** "`rumble` and `librumble-bot` compile and pass their unit tests unchanged after a pin
move". T11 runs `cargo test -p mumble-bot --lib` for the bot and only `cargo check -p rumble --all-targets` for
rumble, and the rumble check runs only if there are at least 15 GB free.

**Evidence.**
- librumble-bot's behaviour over librumble is tested in integration binaries, not in `--lib`: `tests/voice.rs`,
  `tests/voice_udp.rs` (decoders, counters, `PingStats`, UDP decode), `tests/connect_loopback.rs`,
  `tests/identity_tls.rs` (TLS config), `tests/lifecycle.rs`, `tests/transcripts.rs`. Its README snippets are compiled
  as doc tests (`librumble-bot/CLAUDE.md`).
- LESSONS L14 says to run "the whole test suite of every crate the change touches … not a filter". L15 says "a change
  to the behaviour of a crate other crates build on runs the whole test suites of its direct dependents too". This WP
  changes the behaviour of the tunnel decoders (L1b), the counters (L11) and possibly the datagram decoders (D-8).
- rumble is pinned at `c156822`, four commits before `ac75709`. A failure after the patch cannot be attributed to
  WP-L06 rather than WP-L05 unless a baseline runs first.

**Failure scenario.** L11 changes `lost` and `good` arithmetic, and `bot/src/voice/stats.rs` asserts on them through the
fake server. Or the tunnel size check rejects a fixture in `tests/voice.rs` whose payload is larger than 1024 bytes. Or a
`tests/*` file in the bot matches a counter value that the floor changes. In each case T11 is green (`--lib` only) and
the conformance run at the end is the first to notice. That run happens once, by the reviewer, after T12 is written.

**Resolution.** T11 (a): `cargo test -p mumble-bot` (all binaries and doc tests, `--test-threads` as the bot's
`CLAUDE.md` prescribes, conformance excluded), each under `timeout`. T11 (b): first `cargo check` rumble at its own pin,
or at `ac75709`, as a baseline, then at the WP head. Either run rumble's `net` unit tests too, or change the bar in the
header to "compile" for rumble and say why (disk). State in T11 that the head includes PR9 (see R6-08).

### R6-03 (major): D-1 omits the upstream trust model ("PKIX valid, or pinned"), and the plan describes upstream inaccurately

**Claim (§3.5, §10 D-1):** the plan follows "the model … of the official Mumble client" and calls (c) "how the official
client and rumble already split it". PKIX is deferred to a register row as "a root store dependency, owner".

**Evidence.** Upstream accepts a certificate silently when Qt's PKIX validation succeeds. The stored digest and the
prompt apply only when validation fails (`ServerHandler.cpp:560-607`, the plan's own row in §2.1). The plan's design is
pin-only: every PKIX-valid certificate (for example Let's Encrypt on a public Murmur) is a mismatch at every renewal,
and certbot generates a new key by default, so SPKI pins (D-2 (B)) do not help either. A **library-side "PKIX or pin"
needs no new dependency**: `rustls::client::WebPkiServerVerifier::builder_with_provider(roots, provider)` is in rustls
(webpki is already in the graph), and the application supplies the `RootCertStore` (webpki-roots or native certs: its
own dependency, its own decision).

**Failure scenario.** near runs unattended bots (§8.3). A Mumble server with a Let's Encrypt certificate renews every
60-90 days. With a configured pin, every bot on that server stops on `pin_mismatch` at the next reconnect until an
administrator re-pins it. The official client would connect without a prompt. With TOFU in near's database, the result
is the same. The plan never puts this operational cost to the owner. The only related risk row
("a renewed certificate fails", §9) assumes the same key, and its mitigation (several pins) needs the next certificate
in advance.

**Resolution.** Add a D-1 option (d), "upstream's model". Since `pin_server_certificate` does not change, this can be a
second additive function (`pin_or_pkix(config, pins, roots: Arc<RootCertStore>)`) that accepts when the pin matches
**or** the chain validates for the server name. State the cost: no library dependency, roots supplied by the
application. Fix the wording in §3.5 and D-1 (c): upstream is PKIX-first, and the plan is a pin-only subset. Record that
the plan has chosen this deviation. Leaving PKIX as a register row is acceptable only if the owner decides it with this
cost in view.

### R6-04 (major): "Removing then inserting at the same length does not grow the table" is not guaranteed by hashbrown, and the new test cannot see the case

**Claim (§3.3):** after eviction "the hot path stays allocation-free and the new-sender path keeps its 'at most one
Rust allocation' bound".

**Evidence.** `HashMap::remove` marks the slot `DELETED` (a tombstone) without returning growth budget whenever the 16-byte
probe window around it has no empty byte (hashbrown 0.15.5 `raw/mod.rs:3095-3130`). An insert into an `EMPTY` slot
spends budget. Under sustained churn at a fixed `len`, `growth_left` therefore drifts to 0. The next insert then calls
`reserve_rehash`, which rehashes in place only if `items + 1 <= full_capacity / 2` (`:2644-2651`). At 256 entries the
table has 512 buckets and a capacity of 448: 257 is more than 224, so it **resizes (allocates) to 1024 buckets**. The
std `HashMap` uses the same algorithm. The seed is random per process, so the timing is not deterministic. The planned
test `a_new_sender_beyond_the_cap_costs_at_most_one` uses a cap of 3 (4 buckets, fewer than `Group::WIDTH`, where erase
always marks `EMPTY`), so it can never show the effect.

**Failure scenario.** A server, or a busy server with session churn, runs a client at the cap for a long time. Once,
on a new sender's first packet, the map reallocates: two Rust allocations on that packet, plus an O(n) rehash. This
breaks the stated bound and ADR-0051's rule on the voice path. It does not happen in the test, so the claim is
"verified" by a case that is not representative.

**Resolution.** Reserve enough capacity when the cap is set (in `new` and in `set_max_decoders`, off the hot path):
`decoders.reserve(2 * max + 2 - decoders.len())`, or another bound that keeps `max + 1 <= full_capacity / 2`. Every later
`reserve_rehash` is then in place and never allocates. Alternatively, replace the map with a fixed `Vec` slab of
`max` entries searched linearly (n ≤ 256, one `u32` comparison per entry). Add a test with a cap of 256 (or 64) that
churns about 100 000 new senders and asserts 0 Rust allocations after warm-up. Also state in D-6 the memory the default
bounds: about 256 libopus decoder states of tens of kB each, so megabytes per session. It is a bound, but the owner
should see the figure.

### R6-05 (minor): the timing rules of L9 and the eviction ordering of L5 have no mutation step (L22)

The L9 rules depend on time and order: no acquire after the deadline, the budget wait outside the connect window, the
hook run at TCP completion or dropped on timeout. LESSONS L22 asks for paused-clock tests against doubles, which the
plan has (§6.3), **plus a mutant on every timer and ordering**, with the survivors reported. Add to T5's gate, for
example: removing the deadline check before `acquire`, putting the budget wait inside `stage_end`, or running the hook
before the TCP result. For T3, add a mutant that replaces `min(last_heard)` with `max`.

### R6-06 (minor): the bounds of `connect_host_with` are tighter than needed, and the implementation sketch hides the lending-closure trap

`Acquire: FnMut(..) + Send` and `Reserved: .. + Send` are not needed for correctness. The future is `Send` exactly when
the captured values are (auto traits). A caller on a current-thread runtime with `Rc` state (rumble's network thread)
cannot use the function at all. Keep `Hook: Send` (`connect_address` requires it) and drop the other two `Send` bounds.
§3.4 also says that "the attempt closure … first awaits `acquire(address)`". Written as `|a| async { acquire(a).await …
}`, this does not compile, because an `FnMut` closure cannot return a future that borrows its own `&mut acquire`. The
call to `acquire(address)` has to be made synchronously in the closure, and the owned `Reserved` moved into the
`async move` block. Spell this out so the implementer does not "solve" it with a `Mutex` or a `Box<dyn>`. §8.2 should
also say that the bot changes behaviour if it adopts `connect_host_with`: it then stops after a TLS error, while its own
loop moves on to the next address (`bot/src/connect.rs:300-334`).

### R6-07 (minor): wiping the prost `CryptSetup` depends on every consumer calling `zeroize()`

D-9 (A) is the right additive scope. The deviation from F-R1-4 (`Drop` only on `CryptSetupUpdate`) is correct and well
argued: E0509 at `src/voice.rs:311` and `bot/src/io/writer.rs:402-405`, and moves out of `HandshakeOutcome` at
`rumble/net/bridge.rs:995` and `bot/src/actor/mod.rs:399`. However, it protects nothing until each consumer remembers
to call it. An additive way that is better by default would be constructors that take the copy and wipe it:
`VoiceSession::from_crypt_setup(&mut CryptSetup, ..)` and `apply_crypt_setup_update_wiping(&mut CryptSetup)`. They read
the fields and then `zeroize()` the source, and consumers adopt them in their WPs. The plan could also mention
`Zeroizing<CryptSetup>` (possible once `Zeroize` exists) as the documented way to hold a copy. Either way, list the
consumer call sites to change in §8 (`rumble/net/voice.rs:593`, `bot/src/actor/mod.rs:373`) so the alignment WPs do not
forget them.

### R6-08 (minor): PR9 is breaking (`!`), and the plan does not say what that means for the "additive" wave

`b7f1a32` is `fix(mumble-crypto)!: always authenticate the tag in CryptOcb2::decrypt` (the signature becomes
`decrypt<const N: usize>(.., tag: &[u8; N])`). Under D-12 (A), T8-T10 rebase onto it, so the WP head that T11 checks,
and that the consumers move their pins to, contains a breaking commit. The version computed from commits then gets a
major bump. Neither consumer calls `mumble_crypto` directly (grep: only comments in rumble), so it compiles. Still, §1
and D-12 should state that the additive bar applies to WP-L06's own commits and that the wave-1 release carries PR9's
major bump. Otherwise the owner will read "additive" as "minor release".

### R6-09 (minor): D-11 (A) departs from upstream's code on the basis of its comment

The floor gives a different result from `CryptStateOCB2.cpp:212-221` exactly when the counter equals 1 and a late
packet arrives. That case is common: `lost` goes from 1 to 0 in the plan's own test `lost_decreases_for_a_late_packet_it_counted`,
whose expected values hold only under (A). These counters are sent to the server in `Ping` and compared with upstream's
clients. The established implementation is the code, not the comment (WORKFLOW, "established implementation"). Either
recommend (B), or keep (A) and say plainly that it deviates on purpose, with the two test expectations written for the
chosen option.

### R6-10 (minor): `FromStr` errors for a pasted rumble or upstream digest

D-4 (A) accepts upper-case hex with `:` separators **after** the `sha256:` prefix. A bare digest as rumble stores it
and as the official client shows it (`AB:CD:…`) splits at the first `:` and is reported as `UnknownAlgorithm("AB")`
instead of `MissingAlgorithm`. This misleads the administrator the D-4 rationale has in mind. Split the prefix only
when it is followed by a known name or by an alphabetic token longer than two characters, or check for a bare
hex/colon digest first and return `MissingAlgorithm`. Add both cases to `pin_parse_errors`.

### R6-11 (minor): resumption with a pinned config is safe, but no test pins that fact

rustls refuses to resume a session across different `ServerCertVerifier` instances (`Weak::ptr_eq`,
`rustls-0.23.46/src/msgs/persist.rs:278`). A cloned config shares the session store but not the new verifier, so a
ticket from an earlier accept-any connection cannot skip the pin check. This is a property of rustls, not of librumble.
Add a regression test: an unpinned connection that stores a ticket, then a pinned connection with a wrong pin on a
clone of the same config, must fail. Also document in `pin_server_certificate` that it **replaces** whatever verifier
the config had (a caller-installed PKIX verifier included) and that a second call replaces the first.

### R6-12 (minor): `FOLLOW-UPS.md` would be created on two branches

§11 / T12: "adds it with these rows" if `claude/vibrant-planck-m2scxi` has not merged. That branch adds the same file
(`87ec13e`), so this creates an add/add conflict. Make T12 depend on that branch merging (rebase), or write the rows
into `porting/WP-L06.md` and move them into the register after the merge.

### R6-13 (minor): `the_reported_tunnel_does_not_abort` and the 1024-byte tunnel row need a decodable payload

"1024-byte valid payload decodes … for the four tunnel decoders" includes the `_into` decoders, which run Opus on the
payload. A 1015-byte garbage `opus_data` returns `Opus(..)`, not `Ok`. Say that the test uses the `_raw`/`_raw_ref`
decoders for the size boundary and a real encoder frame padded with an ignored protobuf field (or positional data)
for `_into`. Otherwise the implementer will relax the assertion to `!UnrecognizedPacket`.

---

## Answers to the brief's questions

- **Additive?** Yes for every item, except that D-8 (A) changes the meaning of an existing variant (R6-01). No new
  method on a public trait, no new variant on an exhaustive enum (`ConnectStage` is `#[non_exhaustive]`, `DecryptError`
  and `VoiceSessionError` are left alone). The `Drop` on `CryptSetupUpdate` is safe (all fields `Copy`, no lifetimes,
  consumers match only `UnexpectedShape`). No new bound on an existing function. The `aws-lc-rs` edge sits under the
  existing `rustls` feature, so the bot (`default-features = false, features = ["rustls"]`) gets it with no change.
  Inherent methods could shadow a consumer's extension trait; a grep found none.
- **L1:** the iterative decode matches `PacketDataStream.h:242-256` exactly: 8 markers accepted, the ninth refused,
  parity negation, the `0xFC` short case unchanged. The 1024-byte limit on **tunnels** refuses no legitimate traffic
  from Murmur (`Server.cpp:1788`, the encoder at `MumbleProtocol.cpp:95-102`) or from uMurmur (relay buffer
  `UDP_PACKET_SIZE`, `Client_voiceMsg`). Grumble was not checked; the plan's register row is the right place. The
  1024-byte limit on **datagrams** does refuse 1025-1028-byte datagrams that Murmur and uMurmur may send (R6-01).
- **L5:** least-recently-heard eviction is sound and only costs concealment state. The hot-path claim needs the
  capacity reservation (R6-04). A server that churns sender IDs makes every packet create a libopus state (a C
  `malloc`, outside the Rust count). This is bounded and acceptable, but should be stated.
- **L9:** a hook that owns the `Slot` gives the bot's dating rule exactly (dated at TCP completion, or at drop). It is
  cancel-safe because `reserve_address` is. It keeps the ban budget intact: one reservation per address, no acquire
  after the deadline, a stop after a TLS error (pin mismatch included).
- **L10:** what is compared (the whole leaf DER), when (in `verify_server_cert`, before any Mumble frame and, in
  TLS 1.3/1.2, before the client certificate is sent), and the signature check (shared helper over the same provider)
  are all correct. The chain is deliberately ignored. Self-signed Murmur certificates work. Crypto-agility is met:
  `PinAlgorithm` is closed, the prefix travels in the stored text, an unknown prefix is an error, SHA-1 is excluded,
  and the implementation is named in one function. D-3 (A) and D-10 are put to the owner as dependency decisions, with
  alternatives. The missing piece is the upstream PKIX path (R6-03).
- **L4:** the deviation is correct. A better additive default is R6-07.
- **Tests:** deterministic (paused clock, in-process TLS, fixed inputs), except that R6-04's case is absent. The
  budget is respected (`CARGO_BUILD_JOBS=2`, one compile at a time, rumble gated on disk). Coverage of consumer
  regressions is the gap (R6-02).

## Checked and found sound

- §2.1 upstream rows: `PacketDataStream.h:202, 242-256` (level ≥ 8 → `ok = false`), `Server.cpp:1786-1791`,
  `ServerHandler.cpp:236-247`, `CryptStateOCB2.cpp:209-221`. All match the files.
- `VarintReader::read_u64` recursion at `src/udp/legacy.rs:142`; the plan's loop counts markers correctly (a ninth
  marker hits `markers == 8`).
- `tunnel_event` checks only `<= 1` (`src/voice.rs:1100-1112`). `udp::borrowed` already bounds group nesting (depth
  budget 100, `borrowed.rs:19-27`), so no other recursion is reachable from a voice payload.
- `connect_address`'s hook contract (`connect/dial.rs:25-51`), `try_addresses` stop rules (`:131-161`), and
  `ConnectStage`/`ConnectError` `#[non_exhaustive]` (`connect.rs:160-202`).
- The bot's budget (`budget.rs:100-240`): `reserve_address` is cancel-safe, `Slot` dates at drop by its mark, and its
  loop holds one slot per address (`connect.rs:300-334`). The proposed hook reproduces it.
- tokio-rustls wraps the rustls error as `io::Error::new(InvalidData, err)` (`common/mod.rs:108-115`), so
  `pin_mismatch`'s downcast path exists. `ConnectError::Tls(io::Error)` carries it.
- `AcceptAnyServerCert` verifies TLS 1.2/1.3 signatures with the provider (`tls.rs:47-67`); sharing that helper keeps
  the pinned verifier just as strict.
- rumble's store is SHA-256 over the whole leaf DER (`trust_store.rs:35-38`), so D-2 (A) is compatible. rumble's
  constant-time compare is not needed for public digests.
- `CryptSetupUpdate` (`voice.rs:182-206`): an enum of `[u8; 16]` fields with no lifetime. `Drop` is additive.
  `mumble-proto` uses `Option<Vec<u8>>` (no `bytes` config in `build.rs`), so `#[derive(Zeroize)]` through
  `type_attribute` compiles, and `zeroize` is already in the lock. Both consumers already depend on `zeroize`
  directly, so they can call the trait.
- `PingStats` is four `u32` with a false doc sentence (`ping.rs:187-196`); `voice_crypto` is compiled without
  features, so the `From` impl needs no `cfg`.
- PR9 touches only `voice_crypto.rs`, `mumble-crypto/src/lib.rs` and `STEP_6.md`; T1-T7 do not touch them; D-12 (A)
  is the right order.
- Commit types follow LESSONS L5 (new public API → `feat`).

## Decisions for the owner: what should change

- **D-8:** recommend (B) for wave 1; (A) only with a distinct error in wave 2 (R6-01).
- **D-1:** add option (d), "PKIX or pin" as upstream does, roots from the application, no library dependency. Ask the
  owner explicitly how unattended bots should handle certificate renewals (R6-03).
- **D-6:** keep (A) at 256. Add the memory figure and the capacity reservation (R6-04).
- **D-9:** keep (A); consider the wiping constructors as an additive extra (R6-07).
- **D-11:** state that (A) deviates from upstream's code, or recommend (B) (R6-09).
- **D-12:** add the sentence on PR9's major bump (R6-08).
- **New, T11 scope:** the whole bot suite, and a baseline for rumble (R6-02); this is a gate, not an owner option,
  unless the owner waives it for disk.

## Verdict

**Not ready for the owner as written; ready after a revision that addresses R6-01 to R6-04.** None of them needs a
breaking change. R6-01 changes a recommendation, R6-02 a task, R6-03 adds a decision option, and R6-04 adds a
reservation and a test. The minors can be fixed in the same revision.
