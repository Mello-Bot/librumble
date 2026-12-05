> Moved from the `near` repository (`docs/plans/WP-L01-librumble-bot-readiness.code-review.md` at `b6a213c`) on 2026-12-05: plans and decisions live in the repository they are about. Paths inside the text are the original ones in `near`; ADR numbers are kept as stable names.

# WP-L01 code review (librumble bot readiness)

**Scope:** `librumble` branch `claude/tender-turing-yan0p4`, commits `d3769ce..1f0845f` (14 commits: L0, LS, L3, L4,
L2, L8, L10, L1+L5, L6, L7, L2b, L9, L13 test fix, L12 docs).
**Against:** plan rev. 3, its adversary review, ADR-0012, near `CLAUDE.md`, `docs/process/LESSONS.md`, rumble's
code-style rules (`rumble/CLAUDE.md`), the implementation log `librumble/porting/WP-L01.md`.
Paths below are relative to the librumble repository; `src/` is `crates/mumble-client/src/`.

## Verdict

**Approve with follow-ups.** No blocking or major defect. The gate is green on all three feature sets, every
planned test exists (one renamed with a reason) and passes, no new dependency beyond the approved opus 0.4, no
`unsafe`, and every `expect` in library code is commented as infallible. The points the brief asked to prove
hold:

- **Cancel safety.** `FrameReader::read_frame` (`src/tcp.rs:385-406`) has one `.await`, `read_buf`, which is
  cancel-safe; `try_decode` is synchronous and consumes whole frames only, and `next_event_from`
  (`src/connection.rs:211-226`) has no `.await` after the frame is taken. A dropped `next_event` therefore loses
  nothing. On the write side every `.await` (`write_all_buf`, `flush`, `shutdown`) runs after the synchronous
  encode, and `write_all_buf` advances `out` by what was written, so a dropped send leaves a prefix-consistent
  tail. The handshake future is not cancel-safe, but dropping it drops the stream, so nothing is lost that
  could still be used. No counterexample found; the deterministic one-byte-per-poll tests
  (`frame_reader_keeps_bytes_across_a_dropped_future`, `a_send_cancelled_at_any_byte_boundary_never_tears_the_stream`)
  cover every drop point.
- **D2.** Limits start at `CLIENT_DEFAULT`, `apply_server_config` overwrites only present fields, a pre-`ServerSync`
  `ServerConfig` is applied in the buffered handshake (`src/handshake.rs:287`), the tracker is one
  `Arc<Mutex<_>>` cloned into both halves, a rejection happens before `out` is touched (also with a pending
  tail, tested), `Failed` is the only fatal variant, poisoning is recovered with `PoisonError::into_inner`, and
  no guard lives across an `.await`. A scratch compile check confirmed that `Connection::from_stream`,
  `perform_handshake`, `ConnectionWriter::send_text_message` and `ConnectionReader::next_event` futures are `Send`
  for a generic `S: Send` (the private async-fn-in-trait `MessageSource` does not break it).
- **Text-limit semantics** match `Server::isTextAllowed` and `HTMLFilter::filter` line by line (UTF-16 count,
  HTML path order, plain-text `simplified()` only without `<`, texture in bytes). `char::is_whitespace` and Qt's
  `QChar::isSpace` cover the same code points (TAB-CR, space, U+0085, U+00A0, U+1680, U+2000-200A, U+2028/2029,
  U+202F, U+205F, U+3000), so the documented residual difference is in practice empty.
- **`version_v1`.** `to_legacy_version`/`from_legacy_version`/`negotiated_version` match `Version.h` and
  `ProtoUtils.cpp` (`getVersion`, `setVersion`), clamping included.
- **Voice.** `decode_i16` returns samples per channel; the scratch is sized `MAX_OPUS_FRAME_SAMPLES * channels` and
  sliced `[..samples * channels]`; decoders are dropped when the layout changes, so all decoders share it.
  `decode_packet_raw` moves `opus_data` out of the prost message and advances the crypt counters exactly like
  `decode_packet` (tested).
- **README CMake claim is correct.** `opus` 0.4.0 depends on `opusic-sys` with default features; `bundled` is the
  default and makes `build.rs` call `cmake::Config::build()` and link `static=opus` unconditionally
  (`opusic-sys-0.7.7/build.rs:178-240,258-259`); `pkg-config`/system libopus are only consulted without `bundled`;
  `opus/CMakeLists.txt` requires CMake 3.16.
- **TLS key handling.** The key is moved into rustls, which parses it with aws-lc-rs and checks it against the
  leaf (`CertifiedKey::from_der` → `keys_match`, rustls 0.23.46); a mismatching key is tested. `PrivateKeyDer`'s
  `Debug` elides the key. One residual noted in F5.
- **Breaking changes.** The two breaking commits (`5db5051`, `d180ad9`) carry `!` and a `BREAKING CHANGE:` footer
  and are listed in the log; two removed trait impls are not named (F6).

Severity scale: Blocking > Major > Minor > Low > Nit > Info.

| # | Severity | Where | Summary |
| --- | --- | --- | --- |
| F1 | Minor | `src/connection.rs:254` | the write buffer is not released after a large frame, only after the next send; the test passes for the wrong reason (reproduced) |
| F2 | Minor | commits `d180ad9`, `30e18b4` | two TLS tests fail at these commits and are fixed only by `f0c2acf`: the per-commit gate was not met and bisection breaks |
| F3 | Low | `src/connection.rs:204-206` | the limit check (O(n) UTF-16 count, or a caller's `check_limits`) runs while the shared `std::sync::Mutex` is held |
| F4 | Low | `src/handshake.rs:261-266` | the `Authenticate` prost value keeps a non-zeroized copy of the password and tokens |
| F5 | Low | `src/tls.rs:99-104` | the client key DER is dropped inside rustls without being zeroized |
| F6 | Low | commit `5db5051`, `porting/WP-L01.md` | removed `impl From<opus::Error> for OpusError` and `OpusError::source`, `write_frame`'s refusal above `0x7fffff` and a renamed test are not listed |
| F7 | Info | `src/tcp.rs:393-396` | the buffered reader reserves the whole announced frame on the header (by design, plan §3.3) |
| F8 | Info | `src/voice.rs:583-589` | per-sender decoders are keyed by an untrusted `sender_session` without a cap (pre-existing) |
| F9 | Nit | `src/connection.rs:446`, `src/limits.rs:83` | stale doc (`M: prost::Message` bound) and a "new" in a code comment |
| F10 | Nit | `src/connection.rs:1158-1163` | two assertions of `the_handshake_sends_the_password_in_authenticate` cannot fail |
| F11 | Nit | `src/limits.rs:29`, `src/connection.rs:130` | `LimitExceeded` / `SendError` are exhaustive although further limits are plausible |

Counts: Blocking 0, Major 0, Minor 2, Low 4, Info 2, Nit 3.

---

## Findings

### F1 (Minor): the write buffer is released one send late, and its test cannot see it

`src/connection.rs:250-258` (`WriteBuffer::drain`), test `the_write_buffer_is_released_after_a_large_frame`
(`src/connection.rs:1241-1252`).

**Defect.** `drain` releases `out` when `self.out.capacity() > 64 KiB` after `write_all_buf`. But
`BytesMut::advance` (called by `write_all_buf`) moves the start of the view and lowers `capacity()` by the
advanced count (`bytes-1.12.1/src/bytes_mut.rs:1016-1050`), so after a large frame is fully written
`capacity()` is about 0 while the allocation is still owned by `out`. The condition is false and the large
allocation stays. The next `send_*` reclaims it (`reserve_inner` copies back to offset 0, `cap += off`), and
only that send's `drain` sees a capacity above 64 KiB and releases it.

**Reproduction.** Scratch probe with `bytes 1.12.1`: encode a 200 KiB frame into a `BytesMut::with_capacity(8 KiB)`,
advance it fully, then put a small frame:

```
after encode: len 204806 cap 204806
after drain:  len 0      cap 0
after put_u16: len 2     cap 204806
```

Instrumented copy of the test: `after big drain: cap 0`, `after ping: cap 8192`. The test's first assertion
(`capacity() <= WRITE_BUFFER_INITIAL` after the large send) holds because `capacity()` reads 0, not because the
buffer was released; the second holds because the ping released it.

**Failure scenario.** A bot uploads an avatar (`UserState.texture`, up to `image_message_length`, or a
`PluginDataTransmission`) of several MiB and then sends nothing for a while: the writer keeps that allocation
until the next keepalive. Bounded (one frame, until the next send), so not a leak, but plan §3.4 ("after a write
drains `out`, a capacity above 64 KiB is released") is not met, and the test claims it is.

**Fix.** Decide before the write, from the allocation actually held: e.g. `let release = self.out.capacity() >
WRITE_BUFFER_RELEASE_ABOVE;` taken before `write_all_buf` (capacity before advancing includes the frame), then
`if release && self.out.is_empty() { self.out = BytesMut::with_capacity(WRITE_BUFFER_INITIAL) }`. In the test,
assert `connection.write.out.capacity() == WRITE_BUFFER_INITIAL` (equality, a fresh buffer) right after the large
send: the present code yields 0 there and fails, the fixed code yields 8192.

### F2 (Minor): commits `d180ad9` and `30e18b4` do not pass their own crate's tests

`d180ad9` (`feat(connection)!: reject over-limit sends ...`) makes every send check the text limits. At that
commit `tls::tests::split_halves_work_concurrently_over_tls` sends a 50 000-unit `TextMessage` and `unwrap()`s
the result (rejected: `TextTooLong`, limit 5000), and `shutdown_writes_the_pending_tail_then_close_notify` sends
300 000 units and asserts the first poll is `Pending` (it is `Ready(Err(MessageTooLong))`). Both fail at
`d180ad9` and at `30e18b4` (which does not touch `tls.rs`); `f0c2acf` fixes them, as its own message states.
Checked by reading the tests at `d180ad9` (`git show d180ad9:crates/mumble-client/src/tls.rs`, lines 447, 487-489)
against `check_text`; not re-run, to stay within the shared compile budget.

**Failure scenario.** `git bisect` over librumble (or a consumer pinning `d180ad9`) sees a red test suite that is
not related to the change being bisected. The near quality gate ("targeted tests before any commit") was met
only for the filtered modules, not for the tests the change broke.

**Fix.** If the branch may still be rewritten (it is already on `origin`, so this is the owner's call), fold
`f0c2acf` into `d180ad9` (`git rebase` with a fixup) so every commit is green. Otherwise record it in
`porting/WP-L01.md` under deviations. For later WPs: when a change alters behaviour crate-wide, run the whole
crate's tests once before committing it (allowed by the budget: one crate, not the workspace).

### F3 (Low): the check runs under the shared lock

`src/connection.rs:204-206`: `message.check_limits(&self.lock())` holds the `std::sync::Mutex` for the whole
check, i.e. a UTF-16 count over up to `0x7fffff` bytes of text, or arbitrary code in a caller's own
`OutgoingMessage` impl (the trait is not sealed). The reader half's `observe` blocks on the same mutex on a
runtime worker thread meanwhile. The plan says the lock is held "for one check", so this conforms, but it is
unnecessary: `ServerTextLimits` is `Copy`.

**Failure scenario.** A writer task checks a multi-MiB comment while the reader task decodes a `ServerConfig`:
the reader's worker thread is blocked for the count (milliseconds), stalling other tasks on that worker; a
panicking or slow user `check_limits` holds the lock throughout.

**Fix.** `let limits = self.snapshot(); message.check_limits(&limits)`. Same semantics (the plan already accepts
judging by limits "announced a moment earlier"), no user code under the lock, and poisoning becomes impossible.

### F4 (Low): the password survives un-zeroized in the prost `Authenticate`

`src/handshake.rs:261-266`. The encoded frame is in a `Zeroizing<Vec<u8>>` with an exact capacity (good, and the
exact-capacity property is tested in `message::tests`), but `build_authenticate_message` clones the password and
every token into a `mumble_proto::tcp::Authenticate` that is dropped normally at the end of
`send_handshake_messages`. rumble's rule asks that buffers holding secret material be zeroized; this copy is the
same secret the `Zeroizing` frame protects.

**Failure scenario.** A heap disclosure or core dump after the handshake still contains the plaintext password
in freed memory, despite the zeroized frame.

**Fix.** After encoding: `authenticate.password.zeroize(); authenticate.tokens.zeroize();` (`zeroize` implements
`Zeroize` for `Option<String>` and `Vec<String>`; it is a direct dependency), or wrap the value in a small guard
that does this on drop. Mention the remaining copies (the caller's `Credentials`, rustls' plaintext buffer) in
the doc comment, as §3.7 does for `CryptSetup`.

### F5 (Low): the TLS client key DER is freed without zeroizing

`src/tls.rs:99-104`. `client_config_with_client_auth` moves `PrivateKeyDer<'static>` into
`with_client_auth_cert` → `CertifiedKey::from_der` → `KeyProvider::load_private_key(key)`, which drops the DER
after parsing. `rustls-pki-types` 1.15.1 implements `Zeroize` for `PrivateKeyDer<'static>` but has no drop
zeroization, so the DER bytes are freed as is. The parsed aws-lc key is cleansed by aws-lc on free; only the DER
copy is affected. librumble cannot zeroize what it no longer owns.

**Failure scenario.** As F4, for Mello's per-bot RSA keys: the PKCS#1 DER of each identity remains in freed heap
memory after the config is built.

**Fix (optional).** Keep ownership: `let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)?;
let certified = CertifiedKey::new(cert_chain, signer); certified.keys_match()?;` then `key.zeroize()` and
`config_builder().with_client_cert_resolver(Arc::new(SingleCertAndKey::from(certified)))`. Or document the
residual in the function's docs and leave it to the caller's key handling.

### F6 (Low): some API and behaviour changes are not listed

- `5db5051` removes `impl From<opus::Error> for OpusError` and the `source()` of `OpusError` (both public).
  The `BREAKING CHANGE:` footer and `porting/WP-L01.md` name only the variant swap. rumble does not use either,
  so nothing breaks there.
- `b019746` makes `tcp::write_frame` refuse payloads above `0x7fffff` (it used to truncate the length silently).
  Correct per plan §3.2, but absent from the log's "Behaviour changes for consumers".
- The planned test `encode_into_a_too_small_buffer_reports_buffer_too_small` became
  `decode_into_a_too_small_buffer_reports_buffer_too_small` (libopus shrinks an encoded packet instead of failing;
  the reason is in the test comment) plus `encode_into_an_empty_buffer_reports_bad_arg`. Sound, but not in the
  log's deviations.

**Fix.** Add the three items to `porting/WP-L01.md` (and to the F2 fixup commit message if history is rewritten).

### F7 (Info): a frame header reserves the whole announced frame

`src/tcp.rs:393-396`. Once a header passes the limit, `FrameReader` reserves the rest of the frame at once, so a
hostile server's 6-byte header announcing `0x7fffff` makes each connection allocate about 8 MiB before any
payload arrives. This is the plan's deliberate choice (§3.3, review m1: exact reserve to avoid doubling), and the
allocation is not touched until bytes arrive (musl and glibc serve it with `mmap`, so pages are committed
lazily); the free `read_frame` grows incrementally instead. Recorded so WP-B01 knows that lowering
`FrameLimit` is the lever for many connections to untrusted servers.

### F8 (Info): the per-sender decoder map has no cap (pre-existing)

`src/voice.rs:583-589`. A decoder is created for every distinct `sender_session` in a decrypted audio packet. A
server (the authenticated peer) sending audio for many distinct sessions grows the map without bound; rumble's
untrusted-input rule asks for a cap. Not introduced here, and `forget_sender`/`forget_all_senders` (L10a) give
WP-B01 the tool to drop decoders on `UserRemove`. Suggest WP-B01 does that and considers a cap (or ignoring
sessions it has no `UserState` for).

### F9 (Nit): stale doc and wording

- `src/connection.rs:446`: "this bypasses `send_raw`'s `M: prost::Message` bound" — the bound is
  `M: OutgoingMessage` since `d180ad9`.
- `src/limits.rs:83`: "so that new limits can be added" — "further limits" (timeless-comment rule).
- `src/limits.rs:139-141`: the stated difference between `char::is_whitespace` and `QChar::isSpace` is, as far as
  the two definitions go, empty; the sentence can say they cover the same code points.

### F10 (Nit): assertions that cannot fail

`src/connection.rs:1161-1163`: "The reused buffer never held the secret frame" is asserted with
`pending_len() == 0` (true of any drained buffer) and `Debug` not containing `"secret"` (`Debug` prints lengths
only, so it can never contain it). The structural guarantee (the handshake never receives `out`) is real but the
test does not prove it. Drop the two assertions (the structure of `send_handshake_messages`, which never receives
`out`, is the guarantee), or replace them with `connection.write.out.capacity() == WRITE_BUFFER_INITIAL` plus a
comment that the buffer has never grown, which at least fails if the handshake ever writes through `out`.

### F11 (Nit): exhaustive error enums

`LimitExceeded` (`src/limits.rs:29`) and `SendError` (`src/connection.rs:130`) are exhaustive. A later limit
(e.g. the plugin-data length the server enforces) would be another breaking change. They are already part of a
breaking commit, so `#[non_exhaustive]` on `LimitExceeded` costs nothing now. The plan specified them without it;
owner's call.

---

## What is good

- Every planned test is present and meaningful: the frame-reader tests drop the future at every byte boundary,
  the memory-bound test would fail under doubling growth, the TLS tests exercise records larger than 16 KiB, an
  abrupt close without `close_notify` and a clean `close_notify` after a cancelled send.
- The secret redaction covers every type the plan listed and tests the absence of the actual bytes.
- `OutgoingMessage` covers all 27 top-level `mumble_proto::tcp` messages; only the three with user text override it.
- The opus error is converted at the module boundary with an exhaustive mapping, so a binding swap stays private.
- rumble at `1d4619b` keeps compiling: its command loop unifies `send_*` results and `Ok(())` and only formats the
  error (`bridge.rs:1092-1200`), so R1's behaviour fix is the only change it needs.

## Commands run

All in the librumble checkout at `1f0845f`, `CARGO_BUILD_JOBS=2`, no toolchain change.

| Command | Result |
| --- | --- |
| `cargo fmt --check` | clean |
| `cargo clippy -p mumble-client --all-targets -- -D warnings` | clean |
| `cargo clippy -p mumble-client --no-default-features --features legacy-udp --all-targets -- -D warnings` | clean |
| `cargo clippy -p mumble-client --no-default-features --all-targets -- -D warnings` | clean |
| `cargo test -p mumble-client` | 192 passed, 0 failed (doc-tests: 0) |
| `cargo test -p mumble-client --no-default-features --features legacy-udp` | 181 passed, 0 failed |
| `cargo test -p mumble-crypto` | 11 passed |
| `RUSTDOCFLAGS='-D warnings' cargo doc -p mumble-client --no-deps` | no warnings |
| `cargo deny check advisories` (cargo-deny 0.20.2, no `deny.toml` in librumble, default config) | `advisories ok` |
| `git diff -w --stat 023dc7f^ 023dc7f` | formatting-only commit; import reorders and line wraps, no logic |
| scratch probe, `bytes` 1.12.1 (F1) | `capacity()` 0 after draining a 200 KiB frame, 204806 after the next small put |
| scratch copy of librumble, instrumented `the_write_buffer_is_released_after_a_large_frame` (F1) | `after big drain: cap 0`, `after ping: cap 8192` |
| scratch copy, `Send` assertions for generic `S: Send` (`from_stream`, `perform_handshake`, split-half send and `next_event` futures) | compiles |
| fixture inspection (`openssl x509`/`openssl rsa`) | `CN=example.org`, RSA 2048, no personal data |

---

## Re-review of fixes (`1f0845f..f09569a`)

**Scope:** `9379036` (F1), `5235c24` (F3), `1fae802` (F4), `a10513e` (F5), `f09569a` (F6), `a35ea6f` (F9),
`760cc1f` (F10), `2059c46` (F11). F2, F7 and F8 were left as they are on purpose (F2 is with the owner; F7 and F8
are recorded as residual/follow-up in `porting/WP-L01.md`).

**Verdict: all eight findings resolved, no regression.** Two nits and one info remain (R1-R3 below), none of them
blocking.

| Finding | Commit | Result |
| --- | --- | --- |
| F1 | `9379036 fix(connection)` | Resolved. `drain` reads `capacity() > 64 KiB` before `write_all_buf` and replaces the buffer when it is empty afterwards. The test asserts `capacity() == WRITE_BUFFER_INITIAL` right after the large send. **Fails without the fix** (scratch revert: `a large buffer must not be kept`, left 0, right 8192). Residual R3. |
| F3 | `5235c24 fix(connection)` | Resolved. `check` runs `check_limits` on `snapshot()`; the guard is a temporary of `snapshot` only. The test uses an `OutgoingMessage` whose `check_limits` calls `try_lock` on the shared mutex (std `try_lock` reports `WouldBlock` on the same thread, no deadlock). **Fails without the fix** (scratch revert to `&self.lock()`: `the check must run outside the lock`). |
| F4 | `1fae802 fix(handshake)` | Resolved, sound. `SecretAuthenticate` wraps the prost message and its `Drop` zeroes `password` (`Option<String>`: whole capacity zeroed, then `None`) and `tokens` (`Vec<String>`: each string zeroed, then the vector cleared and its spare capacity zeroed). It is not `Clone`, is moved nowhere, and lives across the `write_all` await, so it is wiped on success, on every `?` path and when the handshake future is dropped. The clones are exact-size, and prost encodes straight into the exact-capacity `Zeroizing<Vec<u8>>` (no regrowth, already tested), so librumble keeps no unzeroed copy of the secrets. The caller's `Credentials` and rustls' plaintext records are documented as out of reach. `SecretAuthenticate` has no `Debug`, and the `Debug` of `Credentials`, `Message` and `HandshakeOutcome` is unchanged (redaction tests still pass). Test gap R2. |
| F5 | `a10513e docs(tls)` | Accepted: the residual is documented on `client_config_with_client_auth` ("Key material") and in the log, which was one of the two options. The description of what rustls does is accurate (rustls 0.23.46, `rustls-pki-types` 1.15.1). |
| F6 | `f09569a docs(porting)` | Resolved: removed `From<opus::Error>` and `source()`, `write_frame`'s refusal, the renamed opus test, the F2 commits, residuals and the WP-B01 decoder-map follow-up are all in `porting/WP-L01.md`. Nit R1. |
| F9 | `a35ea6f docs(mumble-client)` | Resolved (bound named `M: OutgoingMessage`, "further limits", whitespace note lists the shared code points). |
| F10 | `760cc1f test(connection)` | Resolved. The two assertions that could not fail are replaced with `out.capacity() == WRITE_BUFFER_INITIAL`, which holds only if nothing was ever drained through `out`, since draining advances it and lowers `capacity()`. **Fails without the guarantee** (scratch: `from_stream_with_options` modified to put a frame into `out` and advance over it, as a drain would: the assertion fails at `connection.rs:1173`). It would not catch a write that is cleared rather than advanced. The commit message states exactly that limitation, so this is acceptable. |
| F11 | `2059c46 refactor(limits)!` | Resolved. `#[non_exhaustive]` on `LimitExceeded`, with a `BREAKING CHANGE:` footer, documented in the log; `SendError` stays exhaustive, and the log gives the reason. **Type:** `refactor` is right under LESSONS L5: the commit adds no capability (`feat`) and fixes no defect (`fix`); it changes the API's shape only. The `!` and the footer carry the major bump, which the branch already has from `5db5051`/`d180ad9`, so the type does not change the computed version. rumble matches on neither enum (R1 uses `is_fatal()`). |

### Remaining points

- **R1 (Nit) `porting/WP-L01.md`, "Verification (L13)".** The default-feature count was updated (194), but two
  counts are stale: `--no-default-features --features legacy-udp` is 183 tests after the fixes (log: 181), and the
  musl lib run is 194 (log: 192).
- **R2 (Nit) `src/handshake.rs`, `the_authenticate_message_is_wiped_of_its_secrets`.** The test calls `wipe()`
  directly. It would still pass if the `Drop` impl were deleted, so the drop path is guaranteed only by the
  three-line `Drop` impl and by review. Freed memory cannot be observed without `unsafe`, so this is acceptable;
  a one-line comment on the `Drop` impl saying it is the guarantee would make that explicit.
- **R3 (Info) `src/connection.rs` `drain`.** In one case the F1 fix still releases late: a send of a large frame is
  cancelled after writing most of it. `out` then holds a short tail, and the advanced view reports
  `capacity()` ≤ 64 KiB although the large allocation is still held. That drain does not release it. The next
  send's encode moves the data back to the start of the buffer and restores the capacity, and that send's drain
  releases it. The retention is bounded (one frame, until one more send) and only follows a cancelled large send.
  No action needed.

### Commands run (re-review)

At `f09569a`, `CARGO_BUILD_JOBS=2`, no toolchain change.

| Command | Result |
| --- | --- |
| `cargo fmt --check` | clean |
| `cargo clippy -p mumble-client --all-targets -- -D warnings` (and with `--no-default-features --features legacy-udp`, and `--no-default-features`) | clean, all three |
| `cargo test -p mumble-client` | 194 passed |
| `cargo test -p mumble-client --no-default-features --features legacy-udp` | 183 passed |
| `cargo test -p mumble-client --lib --target x86_64-unknown-linux-musl` | 194 passed |
| scratch copy of `f09569a` (`git archive`) with the F1 fix reverted, the F3 fix reverted and a simulated write through `out` (F10); `cargo test -p mumble-client --no-default-features connection::` | exactly the three target tests fail, each at its own assertion (`:1259` F1, `:1294` F3, `:1173` F10); the other 41 connection tests pass |
