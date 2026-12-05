> Moved from the `near` repository (`docs/plans/WP-L02-librumble-tunnel-and-decoding.code-review.md` at `b6a213c`) on 2026-12-05: plans and decisions live in the repository they are about. Paths inside the text are the original ones in `near`; ADR numbers are kept as stable names.

# WP-L02 code review

**Status:** complete. **Verdict:** approve. There are no blocking findings, and the minor items can be fixed in a
follow-up commit on the same branch.
**Range:** `librumble` `67c1594..ff393bd` (branch `claude/tender-turing-yan0p4`), 9 commits, including T6's
`examples/l02_check.rs` (`2ca9bc7`) and its results in `porting/WP-L02.md` (`ff393bd`).
**Against:** plan rev. 2 (§0 owner decisions), its adversary review, ADR-0015, `CLAUDE.md`, `LESSONS.md`,
rumble's code-style rules. Paths below are relative to `librumble/crates/` unless stated otherwise.

The first pass of this review stopped at `fce56ea` (container restart). It was re-verified and completed at
`ff393bd`. Finding m-1 from that pass is confirmed and kept.

## Commands run (`CARGO_BUILD_JOBS=2`)

At `ff393bd`:

| Command | Result |
| --- | --- |
| `cargo fmt --all --check` | clean |
| `cargo clippy --workspace --all-targets -- -D warnings` (includes `l02_check`) | clean |
| `cargo test -p mumble-client` | 231 passed |
| `cargo test -p mumble-client --no-default-features --features legacy-udp` | 220 passed |
| `cargo test -p mumble-client --no-default-features` | 202 passed |
| `cargo test -p mumble-proto` | 3 passed |
| `RUSTDOCFLAGS='-D warnings' cargo doc -p mumble-client --no-deps` | clean |

Per commit (L6), in a scratch worktree: `fmt --check`, `clippy --workspace --all-targets -D warnings`,
`cargo test -p mumble-client -p mumble-proto` at `6379ad1`, `4559765`, `fcf5ecd`, `0a0b666`, `d026f10`, `fc83053`
and `2ca9bc7`. All are green (198 / 212 / 212 / 212+3 / 212+3 / 231+3 / 231+3). `fce56ea` is docs-only on top
of `fc83053`.

Experiments (temporary tests in the scratch worktree, never committed):

- **Golden vector.** At `67c1594`, `send_handshake_messages` was run with `client_info()` and
  `alice`/`pw`/`["t1"]`. The output is byte-identical to the `GOLDEN` literal of `regular_handshake_is_byte_identical`,
  so the vector really comes from the base.
- **Random malformed frames.** 200 000 payloads (fixed-seed xorshift, built from hostile tokens: bad UTF-8, group
  start/end, wrong wire types, truncated nested messages, `0xff`/`0x80`/`0x00`) were sent through
  `decode_frame_reporting` for all 27 types.
  - No panic, and no hang.
  - Every repaired payload that decodes needs no second repair (idempotent).
  - 105 repaired payloads still fail strict decoding. All 105 are malformed packed repeated numerics
    (`InvalidVarint` / `DelimitedLengthExceeded` in `ids`, `session`, `receiver_sessions`, `session_texture`), which
    the C++ runtime rejects as well, so the original error is returned, as specified.
- **Nested groups vs prost.** prost accepts 99 nested unknown groups at top level and rejects 100. `repair` accepts
  100. See n-3.
- **8 MiB hostile frames** (release build). The work is linear and bounded, but expensive; see m-4.

## Findings

No blocking or major findings. Minor findings come first, then nits.

### Minor

**m-1 `MAX_UDP_PACKET_SIZE` limits the encrypted UDP datagram, not its plaintext** (re-verified).
`mumble-client/src/voice.rs:70-73` (doc), `:516` (`debug_assert!`), `:1490` (test bound).
- The doc says 1024 applies "whether tunnelled over TCP or sent over UDP before encryption". That is wrong for UDP.
  Murmur reads a datagram into a `MAX_UDP_PACKET_SIZE` buffer *before* decryption (`recvmsg` with
  `iov_len = MAX_UDP_PACKET_SIZE`) and drops anything larger (`Server.cpp:803-808, 890-931`).
  - So over UDP the limit is 1024 bytes of ciphertext, which is 1020 bytes of plaintext (4-byte OCB2 header).
  - The plan (§2.1, §3.2) had the same imprecision.
- What this lets through:
  - `debug_assert!(plaintext.len() <= MAX_UDP_PACKET_SIZE)` accepts plaintext of up to 1024 bytes, which encrypts
    to 1028.
  - `udp_frame_respects_opus_cap` checks `packet.len() - WIRE_HEADER_LEN <= MAX_UDP_PACKET_SIZE`, so it accepts an
    encrypted packet of up to 1028 bytes, which Murmur would drop.
- Nothing fails today: the real maximum is 984 + 4 = 988 bytes. The defect is a wrong documented bound, plus an
  assert and a test that would miss a regression between 1021 and 1024 bytes of plaintext (for example, a field
  later added to `Audio`).
- Fix:
  - Document the UDP limit as 1024 bytes after encryption.
  - Use `debug_assert!(plaintext.len() + WIRE_HEADER_LEN <= MAX_UDP_PACKET_SIZE)`.
  - In the test, assert `packet.len() <= MAX_UDP_PACKET_SIZE`.

**m-2 Claim that rumble's bitrates stay "far below" the Opus cap is false; the cap changes rumble's behaviour at
its pin.** `porting/WP-L02.md:38`; plan §4 / ADR-0015.
- rumble's custom quality accepts up to 192 kb/s (`rumble/crates/rumble/src/ui/settings.rs:1564-1565`) and frames
  of 40/60 ms (`net/voice.rs:232-236`, `normalize_frame_duration_ms`). At 60 ms the 960-byte cap binds from
  128 kb/s (960 × 8 / 0.06); at 40 ms it binds from 192 kb/s.
- Failure scenario:
  - A rumble user picks Custom, 192 kb/s, 60 ms. At `67c1594` each frame is about 1440 bytes of Opus, so the UDP
    datagram is about 1470 bytes, which Murmur drops silently (see m-1). The voice never arrived.
  - With this WP, libopus shrinks the frame to 960 bytes, so the packet is delivered at about 128 kb/s.
  - The change is therefore an improvement, not a regression. But it is a behaviour change for rumble that the log
    and the ADR describe as unreachable.
- The WP-B01 amendment "clamp at 384 kb/s at 20 ms" (ADR-0014 D13) is only right for 20 ms frames.
- Fix:
  - Correct the log line: "rumble's custom bitrates of 129-192 kb/s at 40/60 ms reach the cap; the packets they
    produced before exceeded 1024 bytes and were dropped".
  - Have WP-B01 clamp to `MAX_OPUS_PAYLOAD * 8 / frame_duration`, not a fixed 384 kb/s, if the bot can use frames
    longer than 20 ms.
  - Record this for WP-R02.

**m-3 The counter docs name an unknown group as a reason for repair; it never is.**
`mumble-client/src/connection.rs:424-425` (`Connection::repaired_decodes`) and the module docs at `:55-56`.
- prost skips unknown groups itself (`skip_field`). A message whose only oddity is an unknown group therefore
  decodes strictly: it is not repaired and not counted. `lenient.rs:507-509` proves this
  (`repair(…valid + group…) == None`).
- Failure scenario: an operator reads a rising `repaired_decodes()` as "the peer sends groups", or expects groups
  to be counted. They never are.
- Fix: in both places, say the count covers invalid UTF-8 and known fields with an unexpected wire type. Unknown
  groups are tolerated by the strict decoder and kept by the repair.

**m-4 Repairing a hostile frame costs much more CPU and memory than decoding it strictly** (bounded, but worth
knowing for the bot). `mumble-client/src/lenient.rs:145-153`, `message.rs:174-189`.
- Measured in a release build, one frame of `PROTOCOL_MAX_PAYLOAD_LEN`:

  | Payload | Lenient decode | Strict decode of the valid equivalent |
  | --- | --- | --- |
  | One `TextMessage.message` of 8 MiB of `0xff` | **117 ms**; the repair alone produces a 24 MiB payload (3 bytes of U+FFFD per invalid byte) | 3 ms |
  | 800 k `BanEntry`s, each with a bad name | 285 ms | 186 ms |

- Peak transient memory for the first case is about 8 (frame) + 24 (`from_utf8_lossy` `String`) + 24..32
  (`out`, grown from an 8 MiB capacity) + 24 (decoded `String`) MiB, about 90 MiB. It is computed synchronously
  inside `next_event`, on a runtime worker.
- Reachability:
  - A non-upstream server can send this frame.
  - Through Murmur it needs `textmessagelength = 0` (unlimited). Murmur's message rate limiter then bounds it to a
    few per second, but every librumble connection in the channel pays the cost. For near, that is N bots in one
    process.
- Fix:
  - Write the lossy text straight into `out` with `<[u8]>::utf8_chunks()` instead of building an intermediate
    `String`. This removes one 24 MiB copy.
  - Size `out` only once a change is seen.
  - WP-B01 should set a `FrameLimit` well below `PROTOCOL_MAX` (for example the 128 KiB-1 MiB range Murmur's
    text/image limits imply). That is the effective bound, and it already exists.
  - The cost of U+FFFD itself is inherent to D-L3 (the C++ client pays it in `QString::fromUtf8` too).

**m-5 `l02_check` is less portable and its checks are looser than the log says.** `mumble-client/examples/l02_check.rs`
- `:148`: `UdpSocket::bind("127.0.0.1:0")` is hard-coded. With `MUMBLE_TEST_HOST` set to a non-loopback address or
  to `::1`, the `connect`/`send` fails. The `?` then aborts the whole run at step 1, which contradicts "nothing is
  hard-coded" (`:13-14`).
  - Fix: bind `0.0.0.0:0` or `[::]:0` according to the resolved address family.
- `:396-400`: the comment check accepts `"h\u{FFFD}"` as well as `"h\u{FFFD}\u{FFFD}"`, and does not assert
  `repaired == 1`. `porting/WP-L02.md` records "+1" as evidence, but the check would pass with +0, for example if
  Murmur re-encoded the comment.
  - Fix: assert the exact value and the count, or say in the log that the check does not test them.
- `:407-408`: without `MUMBLE_L02_SUPERUSER_PASSWORD`, the channel-name step is reported as **FAIL** and the
  process exits non-zero, although the docs call the variable optional (`:17, :21-22`).
  - Fix: report it as skipped, outside the pass/fail count.
- Otherwise the example is fine:
  - no credentials, hosts or personal data;
  - the channel it creates is temporary (`temporary = true`) and the connections are dropped;
  - the log records `docker rm` and `docker rmi`;
  - no new dependency (`tokio` dev features `rt, macros, net, time` already present).

### Nits

- **n-1** `mumble-proto/src/lib.rs:70`: `assert_string("MumbleProto.UserStats", &[])` asserts nothing. Remove it,
  or assert a real string field (`UserStats` has none at top level; its strings are in `version`, which the next
  lines already cover).
- **n-2** The determinism check in `mumble-proto/build.rs:24-28` compares two generations from the same pool in the
  same process.
  - It is meaningful only because each call builds a fresh `HashMap` with its own random seed. Since the map is only
    used for lookups, the check cannot fail in practice.
  - The plan asked for "a determinism test". This acceptable substitute should be described as such, or a comment
    should say why iteration order cannot leak.
- **n-3** `lenient.rs:28-30, 189-191` and the module docs (`:10-11`) say the group scan uses "the same limit" as
  prost. prost's limit is effectively one level lower: prost rejects 100 nested groups (experiment above), while
  `repair` accepts them.
  - This is harmless, because the second strict decode fails and the original error is returned.
  - However, `group_scan_depth_is_capped` (`:536-541`) asserts `repair(nested_groups(100)).is_some()`, which a
    decode can never use.
  - Fix: compare with `>=` in `scan_group`, or document the off-by-one and test 99/100 against a real decode.
- **n-4** `voice.rs:1499-1516` (`tunnel_decode_parses_plaintext_and_leaves_crypt_state_untouched`) checks the
  receiver's *encrypt* IV, `good` and `resync`; `late` and `lost` are not checked.
  - Decoding can only touch the decrypt side.
  - Fix: compare all four counters before and after, as the encode test does (`:1412-1425`).
- **n-5** `voice.rs:66-68`: the encode scratch is still 4000 bytes, but only `MAX_OPUS_PAYLOAD` (960) is ever used,
  so the doc's "generous so the encoder is never starved" no longer holds.
  - Fix: size it to `MAX_OPUS_PAYLOAD`, or reword the doc. This saves about 3 KB per session.
- **n-6** `decode_tunnel_packet[_raw]` return `Ping` events for tunnelled pings, which upstream ignores
  (`ServerHandler.cpp:680-683`). One doc sentence would help consumers.
- **n-7** `porting/WP-L02.md:4-5`: the status still says T6 "is not part of this log yet". The log also keeps
  `cargo test -p rumble net::bridge` open (it cannot link `-lxkbcommon` here). ADR-0015 lists that test under
  Verification.
  - My independent check: the test's `Ping` payload `ff ff` fails `decode_varint` in `rewrite`, so `repair` returns
    `None` and the original `DecodeError` is returned. rumble's test outcome cannot change.
  - The item can be closed on that analysis or carried to WP-R02, but the log status line should be updated.
- **n-8** Commit type of `2ca9bc7 feat(examples)`. An example binary is not public library API. Under L5,
  `test(examples)` or `chore(examples)` describes it better.
  - The plan allowed `feat(examples)`, and the range already contains `feat` commits, so the computed version is
    unaffected.
  - This is noted for future packages only.

## Checked and found correct

- **Tunnel plaintext.**
  - Encode: format check → Opus encode into `scratch[..960]` → `udp::encode_into`. No `crypt` call; the
    `tunnel_encode_leaves_crypt_state_untouched` test compares the IV and all four counters.
  - Decode: `parse_plaintext` only.
  - This matches upstream: the client copies the plain bytes (`ServerHandler.cpp:334-344`), the client decodes
    without decryption (`:674-684`), and the server drops `len < 2 || len > 1024` before decoding without decryption
    (`Server.cpp:1780-1800`).
  - `out` is unchanged on error: all fallible steps run before the first write.
  - The 984-byte maximum was recomputed: 1 + 6 + 11 + 3 + 960 + 3 (`is_terminator` is field 16, so its key is
    2 bytes). T6 observed a maximum of 968 bytes at 510 kb/s stereo.
- **D-L10.** Only the tunnel decoders reject `len ≤ 1` and empty `opus_data` (protobuf format only);
  `decode_packet[_raw]` are unchanged (`tunnel_decode_rejects_short_and_empty_audio` covers both).
- **Lenient walker** (`lenient.rs:94-227`).
  - Panics: every slice index is bounded by a preceding length check (`take`, `split_at(used)` with
    `used = total - cursor.len()`).
  - Narrowing: `number` is capped at `u32::MAX >> 3`, the same as prost's key check; `usize::try_from` is used for
    lengths; varints go through prost's own `decode_varint`, so 10-byte and overflow cases match prost.
  - Termination: each loop iteration consumes at least one byte.
  - Depth: message recursion is bounded by the proto (no recursive message type; maximum depth 2), and group
    recursion is capped at 100 small frames.
  - Rules 1-6 of plan §3.4 are implemented as specified, including a group on a known number being dropped and
    packable numerics accepting wire type 2.
  - The original error is returned whenever repair or re-decode fails (`decode_frame_reporting`).
- **Field table.** It is generated from `protox::Compiler`, with the same settings as `protox::compile`
  (`protox-0.9.1/src/lib.rs:177-186`: `include_source_info(true)`, `include_imports(true)`, `open_files`), so the
  prost code is unchanged.
  - It covers every message of `MumbleTCP.proto`, nested ones included, in descriptor order.
  - Nested, cross-message (`UserStats.version` → `Version`) and repeated fields are covered.
  - The proto has no `oneof`, group or map, and the build fails on groups and maps.
  - Enum and bool map to varint.
  - `#[doc(hidden)]` with "no stability guarantee" (D-L8).
  - No manifest change, so no new dependency (D-L5).
- **`ClientType`.**
  - `#[non_exhaustive]`, `Default = Regular`.
  - `Regular` leaves `client_type` unset, so the wire bytes are byte-identical to the base (golden vector verified at
    `67c1594`, see above).
  - `Bot` sends `client_type = 1`.
  - The bare `perform_handshake` stays `Regular`.
- **Counter.** It is updated after the only `.await` in `next_event_from` (cancel-safe), counted in the buffered
  handshake, and carried through `into_split`.
- **rumble at `96284a6`.**
  - No public signature changed: `decode_frame`, `perform_buffered_handshake` and `build_authenticate_message` are
    crate-private; `ConnectionOptions` is `#[non_exhaustive]`, and rumble does not use it; the new struct fields are
    private.
  - T5's `cargo check -p rumble --all-targets` result is consistent with that.
- **Rules.**
  - No `unsafe`.
  - The only non-test `expect` (`udp.rs:116`) is provably infallible and commented.
  - No lock, channel, task or blocking I/O was added.
  - Comments are timeless.
  - No personal data; the test identities are `alice`, `pw`, `t1`.
  - Every commit is a Conventional Commit, and fail-before evidence is in the commit bodies (L8).
- **T6 results** agree with upstream:
  - the bot is excluded from the ping user count;
  - `DiscardUnknownFields` is confirmed on the raw bytes;
  - invalid UTF-8 text and comments are forwarded verbatim;
  - invalid channel names are refused (`PermissionDenied`, `ChannelName`);
  - Murmur does not relay voice from `SuperUser`, which matches upstream's ACL rule that `SuperUser` cannot speak.

## Re-review of fixes (`ff393bd..d0e8e59`)

**Status:** complete. **Verdict:** approve. Every fixed finding is resolved with no regression. Two harmless
residuals remain, both nits: r-1 and r-2.

### Commands run (`CARGO_BUILD_JOBS=2`)

At `d0e8e59`:

| Command | Result |
| --- | --- |
| `cargo fmt --all --check` | clean |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean |
| `cargo test -p mumble-client` | 233 passed |
| `cargo test -p mumble-client --no-default-features --features legacy-udp` | 222 passed |
| `cargo test -p mumble-client --no-default-features` | 204 passed |
| `cargo test -p mumble-client --lib --target x86_64-unknown-linux-musl` | 233 passed |
| `cargo test -p mumble-proto` | 3 passed |
| `RUSTDOCFLAGS='-D warnings' cargo doc -p mumble-client --no-deps` | clean |

Per commit (L6): `fmt --check`, workspace clippy `-D warnings` and `cargo test -p mumble-client -p mumble-proto` are
green at each of `07029ab`, `6fa28df`, `2e03652`, `41e24fc`, `77140d3`, `b7fcffe`, `6a1a482`, `cadea4a` and `60e168c`
(231 → 233 tests from `2e03652`). `d0e8e59` changes only the porting log.

### Experiments

These ran as temporary tests in a scratch worktree at `d0e8e59`, in a release build, and were never committed.
The worktree has been removed.

- **The previous repair, kept as an oracle.** The `ff393bd` implementation of `rewrite`/`scan_group`/`take` was
  embedded as a reference. The same 200 000 fixed-seed malformed payloads (with two more tokens: a truncated
  multi-byte sequence and a nested `BanEntry` with a bad name) went through all 27 types.
  - No panic and no hang.
  - The old and new repairs never disagree on whether a repair applies (`Some`/`None` mismatches: 0).
  - In all 11 395 repairable cases, both repaired payloads decode strictly to an **identical `Message`**, the
    lenient path returns exactly that message with `repaired = true`, and repairing the result again gives `None`.
  - The 238 repaired payloads that still fail are malformed packed numerics, which the C++ runtime rejects as well.
- **Length boundaries.** I tried string lengths 1, 2, 42, 127, 128, 16 383, 16 384 and 0x7f_fff0. Each was tested
  all-`0xff` and as ASCII with one invalid byte, followed by a trailing field (`channel_id = 5`).
  - The decoded text equals `String::from_utf8_lossy` of the body.
  - The trailing field survives, so the patched 4-byte length is exact.
- **8 MiB hostile frames.**

  | Frame | Before (`ff393bd`) | After (`d0e8e59`) |
  | --- | --- | --- |
  | `0xff` text | 117 ms | 79 ms |
  | 800 k bad `BanEntry`s | 285 ms | 250 ms |

### Per finding

| Finding | Commit | Verdict |
| --- | --- | --- |
| m-1 | `07029ab fix(voice)` | Resolved. The doc says 1024 bytes bounds the tunnel payload *or* the encrypted datagram (plaintext + `WIRE_HEADER_LEN`). The `debug_assert!` adds the header. The test asserts `packet.len() <= MAX_UDP_PACKET_SIZE`. The `MAX_OPUS_PAYLOAD` doc gives 984/988. |
| m-2 | `d0e8e59 docs(porting)` | Resolved. The log states the cap thresholds per frame duration (384/192/128 kb/s), rumble's behaviour change (fix plus audible change), and the frame-duration-aware clamp for WP-B01; it carries the item to WP-R02. ADR-0014 D13 / WP-B01 still say "384 kb/s at 20 ms": the orchestrator should amend them when WP-B01 is next touched. |
| m-3 | `6fa28df docs(connection)` | Resolved, in both the module docs and `repaired_decodes`. |
| m-4 | `2e03652 perf(lenient)` | Resolved; see the analysis below. |
| m-5 | `41e24fc fix(examples)` | Resolved. The UDP socket binds the unspecified address of the family of the resolved server address. The comment check requires `"h\u{FFFD}\u{FFFD}"` **and** `repaired == 1`. A missing SuperUser password is `SKIP`, outside pass/fail. The example was not re-run against Murmur after this change. The tightened check matches the evidence T6 recorded, so this is acceptable, but the next real-server run (WP-B01 CR1) is its first real execution. |
| n-1 | `77140d3 test(proto)` | Resolved. |
| n-3 | `b7fcffe fix(lenient)` | Resolved at top level: `scan_group` refuses `depth >= 100`, so 99 nested groups pass and 100 are refused, matching prost. The test checks 99 against a real lenient decode and 100/101 against both `repair` and decode. See r-1. |
| n-4 | `60e168c test(voice)` | Resolved: all four counters are compared before and after the decode. |
| n-5 | `6a1a482 refactor(voice)` | Resolved. The scratch is `MAX_OPUS_PAYLOAD` bytes, the encoder gets the whole of it, and `MAX_OPUS_PACKET_BYTES` and its test uses are gone. Encoder behaviour is unchanged (same 960-byte slice as before). |
| n-6 | `cadea4a docs(voice)` | Resolved on both tunnel decoders. |
| n-7 | `d0e8e59` | Resolved. The status line is up to date, and the `net::bridge` run is carried to WP-R02 with the `ff ff` analysis. |
| n-2, n-8 | — | Not addressed (accepted nits; n-8 concerns future packages only). |

Commit types fit what each commit changes (L5):
- `fix`/`perf` change behaviour or cost;
- `refactor` (n-5) changes no behaviour;
- `test`/`docs` touch tests or docs only.

### m-4 analysis: the single pass and the padded length

- **Semantics.**
  - `Output` copies nothing until the first change. It then starts with `payload[..offset]`, where `offset` is the
    start of the first changed field. Every field before it went through `keep`, which is verbatim, so the prefix is
    exactly what the previous implementation had written.
  - Dropped fields (wrong wire type) call `change` and write nothing. Embedded messages are re-emitted with a
    canonical length, as before.
  - `write_lossy` over `utf8_chunks()` produces the same bytes as `String::from_utf8_lossy` (same std algorithm,
    maximal-subpart replacement). The unit test covers truncated, overlong and surrogate sequences, and the oracle
    fuzz confirms it.
  - The only byte difference from the previous output is the non-canonical 4-byte length varint. prost (and the C++
    runtime) read padded varints, and the repaired bytes are only decoded in-process, never re-sent. The decoded
    `Message` is identical (oracle fuzz), so the view matches the C++ runtime as before.
- **Overflow and panics.**
  - `patch_padded_length` writes exactly 4 bytes into a slot reserved before `write_lossy`, so indices are in bounds
    by construction.
  - 4 bytes carry 2^28 − 1 = 268 435 455. The largest repaired string is 3 × `PROTOCOL_MAX_PAYLOAD_LEN`
    = 25 165 821, and every frame source enforces that maximum: `FrameReader` and `tcp::read_frame`
    (`tcp.rs:252`), which is the only producer for `read_message`/`decode_frame`.
  - `reserve(4 + 3 × body.len())` cannot overflow `usize` on 64-bit with `body.len() ≤ 8 MiB`.
- **Memory.** The reserve is up-front, so a long string with a single invalid byte reserves about 3× its length. In
  that case the pages are virtual and mostly untouched. Peak memory is still below the previous implementation for
  the all-invalid case (no intermediate `String`).

### Residual nits

- **r-1 (n-3 at depth > 0).** prost shares one recursion budget between embedded messages and groups. Inside an
  embedded message (for example `BanList.bans`), prost accepts 98 nested groups, rejects 99, and `repair` accepts 99.
  - This is harmless, because the re-decode fails and the original error is returned (measured).
  - To match exactly, start `scan_group` at the current message depth (`depth + 1`) instead of 1. Otherwise, document
    that the group limit matches prost at top level only.
- **r-2 (m-4).** The 2^28 bound relies on an invariant held outside `repair` (the frame-size maximum). Only a
  `debug_assert_eq!` checks it, so a release build would write a truncated length if a future caller passed a larger
  payload.
  - The fix is cheap: return `Err(Malformed)` when `body.len() > ((1 << 28) - 1) / 3`. This fails safe and costs
    nothing.
