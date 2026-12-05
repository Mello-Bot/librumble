> Moved from the `near` repository (`docs/plans/WP-L01-librumble-bot-readiness.review.md` at `b6a213c`) on 2026-12-05: plans and decisions live in the repository they are about. Paths inside the text are the original ones in `near`; ADR numbers are kept as stable names.

# WP-L01 — adversarial review

**Plan:** `docs/plans/WP-L01-librumble-bot-readiness.md` (Draft).
**Reviewed against:** `librumble` `d3769ce`, `rumble` `1d4619b`, `mello-backend` `f8091d9`, upstream
`mumble-voip/mumble` `08ac9b7ee87ad996eb7b4238bc57f160d0b01fce` (fetched raw from GitHub for this review), crates.io
sources unpacked in the local Cargo registry (`opus-0.3.1`, `opus-0.4.0`, `opusic-sys-0.7.7`, `tokio-1.53.1`,
`tokio-rustls-0.26.4`, `rustls-0.23.42`, `rustls-pki-types-1.15.1`, `bytes-1.12.1`) and the live crates.io index.
**Experiments (scratch copies only, `CARGO_BUILD_JOBS=2`):** BytesMut growth for a maximum frame; `async fn` in a
private trait used from a generically spawned future (Send check); `cargo fmt --check` diff counts on a `git archive`
of `d3769ce`.

**Result:** 0 blocker, 3 major, 13 minor. The core design (buffered cancel-safe reader, buffered writer,
`tokio::io::split`) is sound; I could not break the cancel-safety argument. The majors are about what the plan does
not account for: L4 upgrades AWS-LC without saying so, secrets leak through `Debug`, and the TLS path is untested
even though the plan makes claims about it that are partly wrong.

---

## Findings

### M1 — major — L4 silently upgrades the native AWS-LC library; the "tiny cost" and R1 acceptance list are wrong

**Claim (plan §9 D6, §5.2 L4, R1 step 4):** raising `rustls` to `0.23.46` costs little and "moves the same crates in
rumble's lockfile". R1 accepts only `mumble-client`, `mumble-proto`, `mumble-crypto`, opus, opusic-sys, audiopus_sys
"and the L4 crates" in the `Cargo.lock` diff.

**Evidence:** crates.io index: `rustls 0.23.42` requires `aws-lc-rs ^1.14`; `rustls 0.23.46` requires
`aws-lc-rs ^1.18`. `aws-lc-rs 1.18.0` requires `aws-lc-sys ^0.44`, `1.19.0` requires `^0.47`. Both lockfiles hold
`aws-lc-rs 1.17.3` / `aws-lc-sys 0.43.0` (`rumble/Cargo.lock`, `librumble/Cargo.lock`). The musl verification in
`mumble-bot-layer.md` §2.1-2.2 (pregenerated musl bindings, `cc` builder, no CMake) was done for `aws-lc-sys 0.43.0`
only, and `dependency-audit.md` line 149 notes that "cmake binary may be invoked" for later versions.

**Failure scenario:** (a) L4 bumps AWS-LC (native C and asm, ADR-0007) by four minor versions. Nothing checks
that it still builds on musl: L4's proof is `cargo test -p mumble-client tls connection` on gnu. (b) In R1 step 4,
`git diff Cargo.lock` shows `aws-lc-rs`/`aws-lc-sys` (and maybe `rustls-pki-types` and others) changing. That is
outside the allowed list, so the implementer stops as instructed ("the plan is wrong"), which costs a round trip.
(c) `cargo update -p tokio -p rustls -p rustls-webpki` may refuse to resolve because `aws-lc-rs` stays locked.

**Resolution:** state in D6 that L4 implies `aws-lc-rs ≥ 1.18` / `aws-lc-sys ≥ 0.44` (probably 0.47.x), add
`-p aws-lc-rs` to the update command, repeat the musl build (`cargo build -p mumble-client --lib --target
x86_64-unknown-linux-musl`) as L4 proof, and extend R1's allowed lock delta to "the L4 crates and their transitive
dependencies, listed in the commit body". Let the owner weigh the AWS-LC bump explicitly. It is probably desirable
(audit F7), but it is a native-dependency change.

### M2 — major — secrets in derived `Debug`: the plan keeps an existing leak and adds a new one

**Claim:** the plan cites rumble's `CLAUDE.md` rules (scratch buffers, boundary conversion) and says for L8 that
"its `Debug` already elides the key". It does not apply the first rule of that file: "Any type holding a secret
(password, private key, token) must hand-write its `Debug` impl".

**Evidence:**
- `librumble/crates/mumble-client/src/handshake.rs:71-76`: `#[derive(Debug, Clone, Default)] pub struct Credentials
  { username, password: Option<String>, tokens: Vec<String> }`. This file is edited by L1, L5 and L9.
- Plan §4 L5-L7: `#[derive(Debug)] pub struct ConnectionWriter<W> { /* stream: W, out: BytesMut */ }`, and
  `Connection<S>` (derived `Debug`, `src/connection.rs:304`) gains the same `out: BytesMut`. A derived `Debug` of
  `BytesMut` prints the pending bytes, which are the plaintext of a partly written frame (`TextMessage`, comments,
  `send_raw` payloads). Only `FrameReader` is promised a length-only `Debug`.
- `HandshakeOutcome` (`handshake.rs:108`) derives `Debug` and contains `crypt_setup` with the OCB2 key and both
  nonces. The prost-generated `Debug` prints them.
- Mello stores a server password per bot (`mello-backend/.../mumble/client.py:85-104`). near logs through `tracing`,
  so `?credentials`, or a derived `Debug` on any bot struct that contains `Credentials`, writes it to the logs.

**Failure scenario:** librumble-bot derives `Debug` on its connect parameters (or logs `?outcome` while debugging
voice setup), and the server password or the voice key ends up in production logs. That breaks near's privacy rule.

**Resolution:** add to L1 or L5 a hand-written `Debug` for `Credentials` that redacts `password` and `tokens`
(non-breaking: rumble builds `Credentials` by struct literal, `rumble/net/bridge.rs:671,1256`, and never relies on
its `Debug` text). Specify a length-and-capacity-only `Debug` for `Connection`, `ConnectionWriter` and
`ConnectionReader`. Document (or redact) `HandshakeOutcome.crypt_setup` in `Debug`. Optionally note that the read
and write buffers are reused and hold the `CryptSetup` key and the `Authenticate` password in cleartext until they
are overwritten (the `zeroize` rule). Clearing `out` after the handshake is cheap.

### M3 — major — the TLS path of the reader, writer and split is untested, and two TLS claims are wrong

**Claims:**
- (a) `FrameReader::read_frame` returns "`Ok(None)` on EOF at a frame boundary" (§4 L5).
- (b) "dropping either half or the connection is an abrupt close" (§3.5).
- (c) `shutdown()` sends TLS `close_notify` (§3.5).

The only TLS-level tests are L8's handshake tests. L5, L6 and L7 are tested over `tokio::io::duplex` only (§5.2,
§7).

**Evidence:**
- (a) `tokio-rustls-0.26.4/src/common/mod.rs:212-230` returns `rustls`'s reader result.
  `rustls-0.23.42/src/conn.rs:188-189,302` returns `ErrorKind::UnexpectedEof` ("peer closed connection without
  sending TLS close_notify") whenever the TCP stream ends without `close_notify`. Murmur's forced disconnects use
  `QSslSocket::abort()` (`mumble@08ac9b7:src/Connection.cpp:224-225`): kick, ban, oversized packet, timeout. So on a
  real server the most common close arrives as `Err(Io(UnexpectedEof))` **at a frame boundary**, not as `Ok(None)`.
  `Connection` survives this only if `next_event` keeps today's kind-based mapping (`src/connection.rs:82-84`); the
  plan describes the mapping in terms of the `FrameReader` result shapes instead.
- (b) `tokio-1.53.1/src/io/split.rs`: both halves hold an `Arc<Inner>`. Dropping one half closes nothing; the
  stream closes only when both are dropped.
- (c) is correct for `TlsStream::poll_shutdown`, but nothing tests it, and the plan does not say that `shutdown()`
  must first write any pending `out` tail. Otherwise a cancelled send leaves half a frame followed by
  `close_notify`.

**Failure scenarios:**
- A WP-B01 implementer trusts the documented `FrameReader` contract and treats `Err(Io(UnexpectedEof))` as a
  protocol error, so every kick is logged as an error and maybe retried aggressively.
- A bot's writer task dies on a write error while the reader task keeps the connection half-alive until Murmur's
  timeout, because "dropping the half closes it" is false.

**Resolution:**
- Correct the `FrameReader` doc to say that I/O-level `UnexpectedEof` from the transport is passed through, and
  make `Connection`/`ConnectionReader::next_event` map both `Ok(None)` and `Io(UnexpectedEof)` to `Event::Closed`
  (as today).
- Correct §3.5: the stream closes when both halves are dropped, and the supervisor must abort both tasks.
- Specify that `shutdown()` flushes `out` first.
- Add `#[cfg(feature = "rustls")]` tests over a real `TlsAcceptor`/`TlsStream` pair, using the existing fixtures in
  `src/tls.rs`:
  1. split halves reading and writing concurrently, with a frame larger than one TLS record in each direction;
  2. server drops the TCP stream without `close_notify`, giving `Event::Closed`;
  3. `ConnectionWriter::shutdown` makes the server read a clean EOF, and a pending tail is delivered before it.

---

### m1 — minor — memory bound in §8 is off by 2x, and zero-copy frames keep large allocations alive

**Claim:** §8 says "a hostile server can make a client buffer up to 8 MiB per connection", mitigated by reserving in
64 KiB steps.

**Evidence (scratch experiment, `bytes 1.12.1`):** reserving `min(remaining, 64 KiB)` per 16 KiB read for a
`6 + 0x7fffff` byte frame reaches a capacity of **16 777 216 bytes (2.00x)**, because `BytesMut::reserve` on a
unique `Vec`-kind buffer grows by doubling (`bytes_mut.rs:626-`). After `split_to(..).freeze()` the remaining
`BytesMut` still shares the allocation with capacity 8 388 603, and the frozen payload pins all 16 MiB. With zero
copy, a small `Message::UdpTunnel(Bytes)` or `Message::Other(Frame)` split from that buffer also pins the whole
allocation for as long as the consumer keeps it, for example in a voice queue.

**Failure scenario:** with N bots and a misbehaving server, peak memory is 2N x 8 MiB, briefly up to about 3x during
a reallocation copy, instead of N x 8 MiB.

**Resolution:**
- Once the header is validated, reserve exactly the rest of the frame (`frame_total - len`). This is bounded by the
  limit, so the "follows announced size" concern only shifts by one frame.
- Or keep incremental growth but state the 2x bound.
- Copy out payloads above a threshold, or document the pinning.

### m2 — minor — the exact-read path allocates the announced size up front at the new 8 MiB default

**Evidence:** `src/tcp.rs:142` does `vec![0u8; size as usize]` right after the header. L1 raises the default for
the kept public functions `read_frame`, `read_message` and `perform_handshake` to `0x7fffff` (§4 L1).

**Scenario:** any user of the exact path allocates and zero-fills 8 MiB from a 6-byte header.

**Resolution:** read the payload incrementally (for example `take(size).read_to_end` into a `Vec` that grows), or
document the behaviour next to the "memory follows received bytes" claim, which is true only for `FrameReader`.

### m3 — minor — the writer's cancellation semantics allow `out` to grow without bound, and "cancelled" sends still execute

**Evidence:** §3.4: a dropped `send_*` keeps its tail in `out`, and the next send appends to it.

**Scenario:** a caller that puts sends inside `select!` against a timer (the single-task driver D2 of
`mumble-bot-layer.md` §4.2) can grow `out` on every cancellation while the peer is slow. A command the caller
believes it cancelled is still delivered and executed by the server.

**Resolution:** document both points on every `send_*`. Optionally refuse to append while `out` holds more than one
frame's tail (return an error such as `WouldBlock`), or expose `pending_len()`.

### m4 — minor — the inventory of dropped pre-sync messages is incomplete

**Claim (§2, D13):** what the handshake drops "is therefore limited to `CodecVersion` and the `PermissionQuery`".

**Evidence:** `mumble@08ac9b7:src/murmur/Messages.cpp:404-409`: when the server's `bOpus` is false and the client
announced Opus without CELT versions (librumble always does this, `handshake.rs:91-100`), the server sends a warning
`TextMessage` before `ServerSync`, and `handshake.rs:190` drops it. The message also mentions "Disconnecting ghost"
at `:364-370`, which goes to the old session, not to us, so that one is fine.

**Resolution:** correct the list. D13 stays "defer", but the recommendation should mention it.

### m5 — minor — L0 contradicts the non-goal "No change to mumble-proto, mumble-crypto, mumble-server"

**Evidence:** reproduced the plan's counts (159 diffs with the default config, 39 with
`max_width = 120` + `use_small_heuristics = "Max"`). The 39 include `mumble-crypto/src/lib.rs:11,349`,
`mumble-proto/build.rs:4` and `mumble-server/src/lib.rs:1`. The gate `cargo fmt --check` is workspace-wide.

**Resolution:** list the exception in the non-goals (formatting only), or gate with `cargo fmt -p mumble-client
--check`. Side note: `max_width = 130` gives 31 diffs, and `style_edition = "2024"` saves two more at 120.

### m6 — minor — parallel lanes have no integration step

**Claim (§5.1):** lanes A-E run in separate worktrees, and the reviewer runs `cargo test -p mumble-client` once per
lane.

**Evidence:** the file sets are indeed disjoint (verified: L10 needs no `codec.rs` change, since `Decoder::new`
already accepts 2 channels at `codec.rs:231`; `voice.rs` uses `OpusError` only as a type, at `voice.rs:47,231`). But:
- no branch names or merge order are given;
- nothing re-runs the feature-matrix clippy and the whole-crate tests after all lanes and L9 are merged;
- lanes A and C both touch `src/lib.rs` if a shared test double (the one-byte-per-poll `AsyncRead`/`AsyncWrite`) is
  put in `test_support`.

**Resolution:** one branch per lane, rebased in a fixed order onto the session branch; after the last merge, one
full gate run (§6.1 feature matrix plus `cargo test -p mumble-client`) before L12/R1. Keep test doubles local to
their module, or assign `lib.rs` to one lane.

### m7 — minor — `ConnectionOptions` derives `Copy` but is designed to grow

**Evidence:** §4 L1: `#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)] #[non_exhaustive] pub struct
ConnectionOptions`.

**Scenario:** any later non-`Copy` option (a size budget, an `Arc` hook, a presync filter list) forces removing
`Copy`, which is a breaking change under ADR-0006. Also, `FrameLimit::new(0)` is accepted (D1 range `0..=`) and
makes every handshake fail at `ServerSync`.

**Resolution:** drop `Copy` (keep `Clone`). Reject limits below a small floor (for example 1 KiB) or document 0.

### m8 — minor — public API surface grows more than the bot needs; each item becomes a no-break commitment

**Evidence:** §4 adds:
- `read_frame_limited`, `read_message_limited`, `perform_handshake_with` (exact-read paths nobody in the bot
  design uses);
- `FrameReader::try_decode` and `decode_frame`;
- possibly public `encode_frame_into` (visibility unspecified, §5.2 L6);
- `AcceptAnyServerCert::new(provider: Arc<CryptoProvider>)`.

The last one contradicts D10's own reason for rejecting option B ("a provider knob invites a second provider,
against ADR-0007"). ADR-0006 forbids breaking changes, so every one of these must stay forever. L8 also widens the
exposure of rustls 0.23 types in librumble's API; `rustls 0.24.0-dev.2` is already on the index, and a rustls major
bump would be a librumble break.

**Resolution:** keep the limit on `FrameReader`/`ConnectionOptions` only (the free functions use the protocol
maximum). Make `encode_frame_into` `pub(crate)`. Keep the verifier private, or give it a provider-less constructor
that uses aws-lc-rs.

### m9 — minor — missing tests

- **Stereo decoder fed mono packets** (D12-b). This is the common case: almost every speaker sends mono, and
  `decode_i16` returns *per-channel* samples (`codec.rs:255-258`), so the scratch slice `[..samples]`
  (`voice.rs:494-496`) must become `[..samples * channels]`. Only stereo-to-stereo is tested.
- `decode_packet_raw` updates the crypt counters (`good`/`late`/`lost`) exactly like `decode_packet`. Those counters
  feed the `Ping` stats.
- `decode_packet_raw` on the legacy path under `legacy-udp`.
- An EOF before `ServerSync` through the buffered handshake still yields
  `HandshakeError::Message(Framing(Io(UnexpectedEof)))`. rumble shows `error.to_string()` for it,
  `rumble/net/bridge.rs:701-704`.
- Lowering the frame limit with `set_frame_limit` while a partial frame is buffered.
- `shutdown` writes the pending tail first (see M3).
- Fixture generation for L8: require a non-personal subject (`CN=example.org`), per near's privacy rule.

### m10 — minor — `VoiceSession` is single-owner (`&mut self` for both encode and decode); the plan does not say how the bot shares it

**Evidence:** `voice.rs:273-288`: one struct holds `crypt` (encrypt and decrypt IVs), the encoder and the decoders.
Every method takes `&mut self`. `mumble-bot-layer.md` §4.7 sketches separate "UDP receive" and "voice pacer" tasks
per client, plus `CryptSetup` updates arriving from the reader. The send path allocates three times per frame
(`opus_data .to_vec()` at `voice.rs:390`, `udp::encode`, `crypt.encrypt(..).into()`), which goes against rumble's
"scratch buffer on the hot path" rule.

**Scenario:** WP-B01 either serialises all voice work in one task, or wraps `VoiceSession` in a lock shared by the
pacer and the receiver.

**Resolution:** none required in WP-L01. State the constraint (one voice task per client owns `VoiceSession`) so
WP-B01 does not discover it late. Optionally list a follow-up for an allocation-free `encode_audio_frame_into`.

### m11 — minor — the `PingStats` non-goal should name the existing escape hatch

**Evidence:** `mumble@08ac9b7:src/murmur/Messages.cpp:2134-2144`: every `Ping` (keepalive or barrier) overwrites the
server's `udp_ping_avg`/`var`, `tcp_ping_avg`/`var`, `udp_packets` and `tcp_packets` for this user. `PingStats`
carries only four counters (`ping.rs:237-243`), so librumble always sends zeros.

**Resolution:** state that WP-B01 sends a full `mumble_proto::tcp::Ping` through `send_raw(MessageType::Ping, ..)`,
which already works, or add an additive `build_ping_message_full`. Nothing is blocked.

### m12 — minor — opusic-sys pinning and cargo-deny

**Evidence:** ADR-0011: "Several approved crates have a single maintainer (… opusic-sys …): pin exact versions and
keep cargo-deny in the quality gate"; it also says to run cargo-deny whenever `Cargo.lock` changes. Plan §8 mitigates
with "Exact version in the lockfile". That is librumble's lockfile, which consumers (near, rumble) ignore. L3 and L4
change `Cargo.lock` and run no `cargo deny`.

**Resolution:** state that the exact pin of `opusic-sys` belongs in near's manifest or lock (WP-N01). Run
`cargo deny check advisories licenses` after L3/L4 if the tool is available; opusic-sys is BSD-3-Clause, already on
the audit's allow list.

### m13 — minor — L1 then L5 rewrite the same read path

**Evidence:** L1 implements the limit in the exact-read `read_frame`/`read_message`/handshake path, and adds
`from_stream_with_options` on top of it. L5 then replaces `Connection`'s path with `FrameReader` and refactors the
handshake behind `MessageSource`.

**Scenario:** the `Connection` part of L1 is rewritten one task later, and its tests are re-targeted.

**Resolution:** in L1, limit the work to the constants, `FrameLimit`, `write_frame` and the free functions. Move
`ConnectionOptions`/`from_stream_with_options` into L5, or merge L1 and L5 if D7-A is accepted.

---

## Checked and found sound

- **Cancel safety (L5).** The only `.await` in the proposed `FrameReader::read_frame` is `AsyncReadExt::read_buf`,
  which is cancel-safe (`tokio-1.53.1/src/io/util/async_read_ext.rs:216-220`). `try_decode` is synchronous and
  consumes only whole frames. A header that fails the limit leaves the buffer untouched, so the error is sticky.
  `next_event` decodes synchronously after its only await. `ReadHalf::poll_read` takes the split mutex for one poll
  only. `TlsStream::poll_read` consumes plaintext only into the caller's buffer
  (`tokio-rustls-0.26.4/src/client.rs:304-314`). Conclusion: a `next_event` future dropped at any point loses no
  bytes. I verified that rumble's loop drops it every 20 ms (`rumble/net/bridge.rs:834-990`), so the fix is needed.
- **Handshake buffering.** Running the handshake through the same `FrameReader` and moving it into `Connection`, then
  into `ConnectionReader` at `into_split`, keeps bytes read past `ServerSync`. `ServerConfig`/`SuggestConfig`/listener
  `UserState` really do follow `ServerSync` (`Messages.cpp:589-640`). rumble's test that relies on a bad frame right
  after `ServerSync` (`rumble/net/bridge.rs:1530-1560`) keeps its outcome. rumble never calls `into_inner`.
- **Async fn in a private trait (`MessageSource`).** Scratch crate: a generic
  `fn spawn<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>` that `tokio::spawn`s
  `Connection::from_stream(s)`, with the handshake loop generic over a private trait with `async fn`, compiles. The
  Send-bound problem does not arise here.
- **Writer cancellation (L6).** `write_all_buf` advances the buffer by what was written
  (`async_write_ext.rs:292-301`), and encoding happens synchronously on the first poll, so the stream never carries
  a torn frame. `prost::Message::encode` into a `BytesMut` cannot fail (`remaining_mut` is `usize::MAX - len`).
- **Split (L7).** `tokio-1.53.1/src/io/split.rs` uses a `std::sync::Mutex` held only for one `poll_*` call, never
  across an await, so there is no deadlock. `Send` holds for `T: Send`. tokio-rustls does no cross-direction I/O
  after the handshake, except a best-effort alert write on a read error. TCP read and write readiness have separate
  wakers.
- **opus 0.4.** `diff -r opus-0.3.1 opus-0.4.0`: `src/lib.rs` differs in exactly one line
  (`extern crate opusic_sys as ffi`). Manifest and README swap the dependency.
- **opusic-sys 0.7.7.** Default `bundled` → `cmake::Config::new("opus")`, always `cargo:rustc-link-lib=static=opus`;
  no pkg-config; Ninja used if present. Vendored `package_version` is `1.6.1`; `CMakeLists.txt:1` requires
  CMake 3.16, so the CMake-4 policy workaround of ADR-0007 is obsolete. DRED and OSCE are off unless their features
  are enabled; `rust-version` is 1.82. D4 (amend ADR-0007) is right.
- **Crate versions.** Live index: tokio 1.54.1 (MSRV 1.85, equal to librumble's), rustls 0.23.46, rustls-webpki
  0.103.16 and tokio-rustls 0.26.6 all exist. `std::task::Waker::noop` is stable since 1.85.
- **Upstream claims.**
  - `0x7fffff` in both directions, checked after buffering (`Connection.cpp:146-150,184-185`).
  - `Server::isTextAllowed` table, including image-limit-first and UTF-16 length (`Server.cpp:2497-2556`).
  - `HTMLFilter::filter` uses `simplified()` when there is no `<` (`HTMLFilter.cpp:24-26`).
  - Texture checked in bytes against the image limit (`Messages.cpp:942-945`).
  - Server defaults 5000 / 1048576 (`Meta.cpp:105-106`); per-server 0 falls back and the change goes out as a
    partial `ServerConfig` (`Server.cpp:551-565`).
  - Client defaults 5000 / 131072 (`MainWindow.cpp:3588-3590`); fields applied only if present
    (`mumble/Messages.cpp:210-215`).
  - v2-then-v1 read and v1+v2 write (`ProtoUtils.cpp:10-23`); `toLegacyVersion` clamps minor and patch to 255
    (`Version.h:94-111`), so the plan's `1.5.735 → 0x000105FF` test is right.
  - `msgPing` echoes the timestamp (`Messages.cpp:2127-2156`).
- **rumble non-breakage (compile level).**
  - `HandshakeOutcome` struct literals at `rumble/net/voice.rs:1015,1082,1630` and `PingStats` at `:901` stay valid
    because the plan adds no fields.
  - `Credentials` literals (`bridge.rs:671,1256`) stay valid.
  - `OpusError` is used only as a type in `VoiceStartError::Opus(OpusError)` with `Display`
    (`voice.rs:294,303`), so D3-B, which renames a variant but keeps the type, is safe.
  - No match on `FramingError`/`MessageError` variants.
  - rumble's own `AcceptAnyServerCert` is module-private, so there is no name clash.
  - `opus`/`audiopus_sys` enter rumble's graph only through `mumble-client` (`rumble/Cargo.lock:649,5285`).
- **L8 key formats.** rustls' aws-lc-rs signer accepts `PrivateKeyDer::Pkcs1` (`rustls-0.23.42/src/crypto/
  aws_lc_rs/sign.rs:111`). Mello writes PKCS#1 PEM plus the certificate in one file (`client.py:66-75`).
  `PrivatePkcs1KeyDer`'s `Debug` elides the key (`rustls-pki-types-1.15.1/src/lib.rs:355-361`).
- **L2 table.** All rows match `isTextAllowed`. Returning `Ok` where the server's XML round trip decides is the
  correct conservative choice. D2-L1 (no enforcement in `Connection`) is right given rumble's fatal send errors
  (`bridge.rs:1199-1200`).
- **L9.** It changes nothing on servers ≥ 1.5 (v2 is preferred). The rumble log spam on pre-1.5 servers is already
  disclosed.
- **rustfmt baseline numbers** reproduced exactly (159 / 39).
- **What librumble-bot needs is not blocked by anything left out:**
  - Ping barrier: an order-preserving cancel-safe reader, a FIFO writer half, `send_ping`/`send_raw` with an
    arbitrary timestamp, and `Message::Ping` on the reader.
  - Many clients: `connect_with_config` with one `Arc<ClientConfig>` per identity, no global state, no spawned
    tasks.
  - Audio pacing: `VoiceSession` plus `send_udp_tunnel` on the writer half (see m10 for the ownership constraint).
  - The pre-sync `PermissionQuery` can be re-requested by the bot, so deferring L11 is fine.
- **No new dependency** is introduced: `bytes`, tokio `io-util` (covers `split`, `read_buf`, `write_all_buf`),
  rustls and tokio-rustls are existing librumble dependencies, and `opus` 0.4 / `opusic-sys` are approved by
  ADR-0011.
