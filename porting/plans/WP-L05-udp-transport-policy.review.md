# WP-L05 + WP-R02 part 2 — adversarial review (revision 1 of both plans)

**Reviewer:** adversary, fresh context. **Plans reviewed:**
- `porting/plans/WP-L05-udp-transport-policy.md`, draft rev. 1 (librumble `52613a9`, branch
  `claude/festive-fermat-82mikw`);
- `rumble/planning/WP-R02-rumble-tunnel-and-udp.md` part 2, draft rev. 1 (rumble `9e9d8ca`, same branch name).

**Sources checked:**
- librumble `6132f2e`: `crates/mumble-client/src/{lib,ping,voice,voice_crypto,udp,message,connection}.rs`,
  `Cargo.toml` (MSRV 1.85, tokio `time`).
- librumble-bot `a299bd6` (= `dbd1b79` for `crates/`, `git diff --stat` empty): `src/voice/{udp,task,mod}.rs`,
  `src/actor/live.rs`, `src/config.rs`, `tests/conformance.rs:713-816`, `docs/decisions/ADR-0014-librumble-bot.md` D11.
- rumble: `origin/main` was `32e10d7` when the plans were written; **STEP 9.6 has merged since** (`409895e`, pin
  `6132f2e`). Both revisions read: `crates/rumble/src/net/{bridge,voice,trust_store}.rs`, `state/{settings,mod}.rs`,
  `ui/{connection_status,roster,server_list}.rs`, `main.rs`, `planning/STEP_9.6_librumble_alignment.md`,
  `planning/MISSING_FEATURES.md`.
- Upstream `mumble-voip/mumble` blobless clone at `ca092bfa` (`/tmp/claude-0/s/629712503306/scratchpad/mumble`), read
  with `git show`: client `src/mumble/{ServerHandler,Messages,Database,NetworkConfig}.cpp`, `Settings.h`,
  `src/crypto/{CryptState.h,CryptStateOCB2.cpp}`, `src/Timer.h`; Murmur `src/murmur/{Server,Messages,ServerUser}.cpp`;
  tags `v1.5.915`, `v1.5.939`, `v1.6.870`, `v1.4.287`; commits `87bb9bcd`, `d0f5914b`, `aeb7b719`, `3edc99e1`.

**Experiments:** none compiled or run (planning review; no build needed). Everything below is source reading with
line evidence. Prefixes as in WP-L05 (`src/…`, `bot/src/…`, `mumble@ca092bfa:…`); `rumble/…` is `409895e` unless
marked `@32e10d7`.

Severity counts: **0 blocking, 4 major, 8 minor, 3 nits.**

The evidence sections of WP-L05 are good. The upstream rules (fallback, return, ping cadence, #7302, resync, the
`udp` table, public-key digest key) and the Murmur side (`aiUdpFlag`, address learning, echo) all match the code.
The "Finding on O-1" about #7302 is correct and important. The direct question of the brief has a clear answer.
**UDP pings are good packets on both sides.** Murmur runs `checkDecrypt` before it dispatches on the message type
(`mumble@ca092bfa:src/murmur/Server.cpp:986-990`, then the `Ping` case at `:1044-1056`), so every client ping raises
the server's `good` for that user (`CryptStateOCB2.cpp:209`). The client decrypts the echo before it decodes it
(`ServerHandler.cpp:275-286`), so the echo raises the local `good`. As long as a ping goes out at every tick, silence
cannot trigger D-1 (B). The rule's real weaknesses lie elsewhere: it is purely time-based, so it misfires whenever
pings were **not** sent (R5-01); its counter arithmetic is unspecified for counters that go down (R5-02); and it
ignores how Murmur picks the downstream transport (R5-03). Its persisted memory also differs from upstream's (R5-04).

---

## Major

### R5-01 — The loss rule measures time, not unanswered pings: a stall, a suspend or a ping that was never sent becomes a persisted "UDP broken"

**Claim (WP-L05 §3.2 step 3, §3.3, D-1 B):** fall back when `now − *_rose_at > UDP_LOSS_AFTER` at a TCP pong; "the
policy needs no timer"; `udp_ping_due()` is only a question, and the policy is never told whether a ping went out.

**Evidence:**
- Upstream's 20 s is a time since `connectToHost`, during which the ticker has sent about 4 pings
  (`ServerHandler.cpp:497-502`, 5 000 ms, `Settings.h:486`). Under rule (B), the number of pings sent since the last
  rise is assumed, never checked.
- `KeepAlive` delays a late tick (`src/ping.rs:146-160`, `MissedTickBehavior::Delay`). After a runtime stall or a
  system suspend of more than 20 s, the first tick sends one UDP ping and one TCP ping, and their pong is the first
  evaluation. The server's reply often does not count that UDP ping yet: it races the TCP `Ping`, and in the bot the
  voice task sends it *after* the actor queued the TCP ping (`bot/src/actor/live.rs:349-354`). The echo can also
  arrive after the TCP pong. The rule then sees one or both counters stale for more than 20 s and falls back with a
  persisted mark, although no ping was lost. Whether `Instant` advances during a suspend depends on the platform
  (documented on `std::time::Instant`, which `tokio::time::Instant` wraps).
- There are three cases where the consumer sends no ping at all. A legacy-format server makes `encode_ping` fail
  with `LegacySendingNotSupported` (`src/voice.rs:819-834` via `write_plain`; rumble documents this,
  `rumble/net/bridge.rs:892-893`, `:1476-1488`); see R5-06. The crypt state can be invalid. The §3.5 example drops
  the result with `udp.send(&out).await.ok()`, and a socket that refuses to send must count as an attempt. In the
  first two cases `remote.good` stays 0 and the rule reports `CannotSend` and a mark, which is wrong.

**Failure scenario:** a laptop sleeps for 40 s with rumble connected and the TCP session survives. On Windows the
first pong after wake-up is more than 20 s after the last rise, so the client falls back, shows "UDP packets cannot be
sent to the server. Switching to TCP mode." (R-D6), and writes the host into `udp_broken_servers`. The next connection
then starts on the tunnel.

**Fix to the plan:**
- Add `TransportPolicy::on_udp_ping_sent(&mut self, now)`. The consumer calls it after it has *attempted* the ping
  (encoded and handed to the socket, whatever the send result), not when encoding failed.
- Keep `pings_since_remote_rise` and `pings_since_local_rise`; each resets when its counter rises. Fall back only
  when `now − rose_at > UDP_LOSS_AFTER` **and** `pings_since_*_rise >= UDP_LOSS_PINGS` (new constant, 4 =
  20 s / 5 s). At connection start this gives exactly upstream's behaviour, because 4 pings have gone out by the
  20 s tick. With no pings sent (legacy server, no crypt state) it never falls back.
- §3.5 example and both consumer sections: call `on_udp_ping_sent` in the `Tick::Ping` arm.
- Tests: `a_stall_without_pings_is_not_a_loss` (a 60 s jump between pongs with 1 ping sent → no change);
  `no_ping_sent_never_falls_back`; timeline `suspend_like_gap` (advance the paused clock 40 s without ticking, then
  one tick whose UDP ping is counted only in the next reply → no change).

### R5-02 — Counters that go down: the baseline subtraction underflows on server-controlled input, and librumble itself resets the local counter

**Claim (WP-L05 §3.2 step 3, §8 risk 3, test `a_counter_that_goes_down_is_a_new_reference_not_a_loss`):** a lower
counter is "a server that reset its counters" and is taken as the new reference with `rose_at = now`. The return
condition is `remote − baseline.remote > 3 && local − baseline.local > 3`.

**Evidence:**
- `remote_good` is a wire value (`optional uint32 good = 2`, `proto/MumbleTCP.proto:55`) chosen by the server. If it
  drops below `baseline.remote` while the client is on the tunnel, the `u32` subtraction panics in debug builds
  (rumble's and the bot's tests) and wraps in release (`> 3`, a spurious `Recovered`). The plan rebases
  `*_rose_at` on a decrease but says nothing about `baseline`. Its only decrease test runs in the `Udp` state.
- The more likely decrease is local, and the plan does not name it.
  `VoiceSession::apply_crypt_setup_update` **replaces** the crypt state on a full `CryptSetup`
  (`src/voice.rs:627-640`: `self.crypt = VoiceCryptState::new(...)`), so `good()` restarts at 0
  (`src/voice_crypto.rs:154`). Upstream's `setKey` keeps the counters (`CryptStateOCB2.cpp:59-68`). Murmur sends
  the key only once, but other servers may re-key. If the counter restarts and climbs back to exactly the old value
  between two pongs, the rise is missed.
- Murmur never lowers the counter it reports within a connection: `m_statsLocal.good` only grows
  (`CryptStateOCB2.cpp:209`), and `msgCryptSetup` never resets it (`Messages.cpp:2182-2199`).

**Fix to the plan:** specify monotonic accounting. Keep `last_remote` and `last_local`. At each pong compute
`delta = if new >= last { new - last } else { new }`, which treats a decrease as a restart from 0. Count a rise when
`delta > 0`, and add `delta` (saturating) to `since_fallback_remote` and `since_fallback_local`. The return condition
then uses these sums, and nothing is ever subtracted from a baseline. Document the local reset on `observe`. Tests:
`a_counter_that_goes_down_during_the_fallback_neither_panics_nor_returns` (remote 50 → fallback → 2 → 3 → no
`Recovered`), and `a_rekey_does_not_cause_a_loss` (`observe` with a crypt state replaced by a new `CryptSetup`).

### R5-03 — The fallback does not move a silent client's incoming voice off UDP: Murmur switches its downstream only on tunnelled packets

**Claim (WP-L05 §2.1 "Murmur's side", §8 risk 5; WP-R02 §2.4 last network bullet):** "the server's choice follows
the client's: a client on the tunnel receives on the tunnel once it has talked". The Force TCP case is mitigated by
"consumers keep reading the UDP socket".

**Evidence:**
- Murmur sends voice to a user over UDP when `aiUdpFlag == 1` and it knows the user's address
  (`Server.cpp:1099`, `sendMessage`). The flag starts at 1 (`ServerUser.cpp:34`). It drops to 0 on **any**
  `UDPTunnel` message from the user, before the payload is decoded (`Server.cpp:1785-1795`), and goes back to 1 only
  on UDP **audio** (`:1038`). UDP pings do not touch it.
- `CannotReceive` (client→server works, server→client blocked): the server knows the address from the client's
  pings. A client that does not talk (listen-only users, recording or listening bots) never sends a tunnelled
  packet, so the server keeps sending everyone's voice to the dead UDP path for the whole connection. The "fallback"
  then changes nothing that the user hears. A mid-connection break in either direction has the same effect, because
  the address is already known. With Force TCP switched on mid-connection (§8 risk 5), incoming voice stays on UDP
  until the user talks, which defeats what #7302 wanted (#4881, the commit message of `87bb9bcd`).
- Upstream has the same gap, so this is not a porting error. But the plans present the fallback as "UDP stops
  working → voice on TCP", and O-1 asks for that.
- A tunnelled ping is harmless. Murmur decodes it and handles only `Audio` (`Server.cpp:1798-1816`), so it is not
  answered and not counted. It still flips the flag. librumble can build the plaintext with
  `udp::encode_into(&UdpMessage::Ping(..))` (`src/udp.rs:106`), and the connection sends it with `send_udp_tunnel`
  (`src/connection.rs:615`).

**Fix to the plan:** give the owner a new option under D-6/D-1. While `route() == Tunnel`, the consumer also sends
the keep-alive tick's ping through the tunnel. The policy can answer this as `tunnel_ping_due()`, or `udp_ping_due()`
can return a small `PingPlan { udp: bool, tunnel: bool }`. That keeps Murmur's downstream on TCP for silent clients
during a fallback, under Force TCP and at the start of a remembered-broken connection. Upstream does not send it, so
record it as a deliberate deviation (in the spirit of #7302). It needs a timeline row (one tunnel ping per tick on
the tunnel, none on UDP) and a rumble bridge test. Without it, state in §8 and in rumble's tooltip text that a silent
client may keep receiving over UDP.

### R5-04 — The persisted mark does not mean what upstream's means: a transient break in mid-connection marks the server

**Claim (WP-L05 §3.3 `TransportChange::udp_known_broken`, O-3 "remembered per server, as upstream does"; WP-R02
§2.4 `remember`):** every `FellBack` says "remember UDP as broken", including the new mid-connection fallback.

**Evidence:** upstream writes `setUdp(digest, false)` only inside the branch that requires a counter still at **0**
(`ServerHandler.cpp:708-722`). Its mark therefore means "in this connection UDP never worked in one direction". Rule
(B) adds fallbacks after UDP *has* worked (Wi-Fi roaming, a NAT rebinding that Murmur cannot match: `qhPeerUsers` is
keyed by address and port, `Server.cpp:947-949`, and a known user is removed from `qhHostUsers` at its first match,
`:1009`). Each of these would persist a mark, so the next connection to that server starts on the tunnel and
spends 15-20 s on TCP. The mark is also lost or kept depending on whether the user stays connected until a
`Recovered`.

**Fix to the plan:** `FellBack { cause, remember: bool }`, where `remember` is `true` only when the stale direction
never rose since the start of the connection (or the last mode change), which is upstream's condition.
`udp_known_broken()` then returns `remember`, and `Recovered` still clears the mark. Add the test
`a_break_after_udp_worked_is_not_remembered`. If the owner prefers the current behaviour, write it into ADR-0052 as
a deviation from O-3's "as upstream does".

---

## Minor

### R5-05 — "Identical to upstream" and the 25 s in the timeline tests contradict each other; the boundary depends on the paused clock having zero RTT

**Claim:** §3.2 table: blocked from the start → "≈ 20 s + RTT … identical". §5.2 `udp_blocked_from_the_start`:
fallback at **25 s**. WP-R02 §2.3 says "≈ 20 s after connecting", but its test
`drive_connection_falls_back_when_the_server_counts_nothing` expects **25 s**.

**Evidence:** the pong of the 20 s tick arrives `20 s + RTT` after the `KeepAlive` start. In rumble 9.6 the policy
would be created at `VoicePath::start` (`rumble/net/bridge.rs:869`), and the roster burst is awaited before
`KeepAlive::new` (`:954`). In real time that pong is more than 20 s after `new`, so the fallback comes at about 20 s.
Only on a paused clock with zero RTT and nothing awaited in between is it exactly 20 s, and so 25 s. The rumble test
would flip between 20 and 25 s depending on whether the paused clock auto-advances during the burst.

**Fix:** the scripted server answers after a fixed delay (e.g. 50 ms), and the tests assert "at the 20 s tick's pong
(20.05 s)". Keep one unit test for the exact boundary (`exactly_twenty_seconds_is_not_a_loss`). Make the §3.2 table
and the WP-R02 test agree.

### R5-06 — Legacy-format servers (Murmur < 1.5): false `CannotSend` and a persisted mark in both consumers

**Evidence:** neither `encode_ping` nor voice encoding works on `WireFormat::Legacy` (`src/voice.rs:273-300`,
`LegacySendingNotSupported`). rumble already shows a one-time "legacy voice refused" notice
(`rumble/net/bridge.rs:1472-1495`). Under the plan the server never counts a datagram, so the client falls back with
`CannotSend` at about 20 s, prints the chat line and marks the server. R5-01's ping counting prevents the fallback.
Otherwise the plans must say that consumers create the policy with `ForceTcp` (or none at all) for a legacy session.

**Fix:** a sentence in WP-L05 §3.5 and §7, and the WP-R02 test
`legacy_server_reports_no_fallback_and_marks_nothing`.

### R5-07 — Clock claims: rumble does not use `tokio::time::Instant`, and WP-R02 converts more than it needs

**Claim (WP-L05 §3.3):** "rumble's loop calls `Instant::now()` from the same `tokio::time`". WP-R02 §2.4: "`Instant`
in the voice code becomes `tokio::time::Instant`".

**Evidence:** `rumble/net/bridge.rs:2` and `net/voice.rs:19` import `std::time::Instant`. The voice code
(`drain_capture`, the VAD gate, the jitter buffer and `Mixer::render`, `bridge.rs:998, 1003`) runs on std
instants, and `AudioController::tick` in `command_loop` (`bridge.rs:605`) does too. Converting all of it touches
audio code that has nothing to do with the policy.

**Fix:** WP-L05 corrects the sentence. WP-R02 limits the change: the policy and `ResyncRule` call sites pass
`tokio::time::Instant::now()`, and nothing else changes. D-4 (A) stands: the paused-clock tests need it, and the bot
already uses tokio instants.

### R5-08 — WP-R02: the Force TCP plumbing contradicts the bridge's command architecture

**Claim (§2.4):** `ConnectParams` gains `force_tcp` and `udp_known_broken`; `NetCommand::SetForceTcp(bool)` is
"forwarded to the running connection as `ConnectionCommand::SetForceTcp`".

**Evidence:** `command_loop` holds no sender into the per-connection channel, which is why settings use a dual send
(`NetCommand::UpdateVoiceOptions` doc, `rumble/net/bridge.rs:79-87`; `NetworkBridge::set_voice_options`, `:416`).
`ConnectParams` is built in `ui/server_list.rs:143`, in the certificate retry (`ui/connection_status.rs:232`) and in
tests. Per-connection user state is stamped by the bridge instead (`self_audio: self.self_audio.get()`,
`bridge.rs:364`, review M9), so builders do not have to track it.

**Fix:** stamp `force_tcp` the way `SelfAudioState` is stamped (a bridge-held value, updated by
`NetworkBridge::set_force_tcp`, which dual-sends `NetCommand` + `ConnectionCommand::SetForceTcp`). Pass
`udp_known_broken` in the `Connect` command beside `self_audio`, not inside the retry data `ConnectParams`, so that a
certificate retry reads the current set.

### R5-09 — WP-R02: `remember` carries no server key, so an event from a dying connection can mark the next server

**Evidence:** `NetEvent::VoiceTransportChanged { state, remember }` (§2.4) leaves it to `main.rs` to apply
`remember` to "the" current `host:port`. Events of all connections share one channel. A `FellBack` that the old
connection emits while the user switches servers is applied to the new key.

**Fix:** the event carries the key (`server: String`, the R-D3 key), or the bridge stamps a connection generation
that `main.rs` checks. Add a test to `remember_marks_and_unmarks_the_server`.

### R5-10 — `udp_confirmed()` and the `RememberedBroken` label are ill-defined after transitions

**Evidence:**
- WP-L05 §3.3 defines confirmation as "since the start, the last return or the last mode change". Right after
  `Recovered`, which needs 4 good datagrams each way, it would read `false`, and WP-R02 would show "checking the
  connection" for a path it has just proven.
- §3.2 step 5 and D-6 (A): after a fallback in this connection, then Force TCP on and off, the state is
  `Fallback { RememberedBroken }`. WP-R02's tooltip for it says "UDP did not work with this server **last time**",
  which is wrong in this case.

**Fix:** `Recovered` sets confirmed to `true`. Either keep the original cause across `set_mode`, or add a cause
(`Earlier`) with its own text. Add both to the tests.

### R5-11 — Resync rule: `Decrypt(TooShort)` would count as a failure; upstream ignores short datagrams before decrypting

**Evidence:** upstream skips `buflen < 5` and an invalid crypt state before it tries to decrypt
(`ServerHandler.cpp:261-273`). Only a failed `decrypt` reaches the resync check. librumble's
`DecryptError::TooShort` (`src/voice_crypto.rs:60-62`, below 4 bytes) is a variant of `VoiceSessionError::Decrypt`,
which §3.4 and WP-R02 §2.4 map to `on_decrypt_failure`.

**Fix:** §3.4: only `Decrypt(DecryptError::Rejected)` is a failure; `TooShort` is ignored (neither failure nor
good). Update the doc example and the bot's alignment notes.

### R5-12 — WP-R02: stale base and incomplete file list

- STEP 9.6 has merged (`409895e`, pin `6132f2e`). Prerequisite 1 is met, and "Base … today `32e10d7`, pinning
  librumble `188f1da`" is out of date. The 9.6 loop keeps the `udp_ping_timer` arm (`bridge.rs:966, 1122-1135`) and
  the arm order voice pump → UDP ping timer → `next_event` → keep-alive (STEP 9.6 §2). R2 removes the second arm.
- `NetEvent::UdpStateChanged` is also matched exhaustively in `state/mod.rs:51` and `ui/connection_status.rs:85`
  (and `main.rs:780-788`, not `773-786`). Add `state/mod.rs` to R2's files.
- The settings file is `settings.toml` (`state/settings.rs:426`), not `settings.json` (§2.5 row
  `settings_default_without_the_new_fields`).
- The icon path is `crates/rumble/assets/icons/rumble/`.

---

## Nits

### R5-13 — The §3.5 `no_run` example does not compile as written

`no_run` doctests are compiled (T5's `cargo doc`/`cargo test` gate). `Event::Message` holds a `Box<Message>`
(`src/connection.rs:98`), so `if let Message::UdpTunnel(payload) = &message` needs `&*message`. `ts`, `report`,
`stats_from`, `pcm` and `out` are undefined. `send_udp_tunnel` and `encode_*_into` need their buffers. Write it as
the `ping` module example is written (`src/ping.rs:20-50`).

### R5-14 — Upstream citation details

- PR #7302's commit on master is `87bb9bcd` (merged as `d0f5914b`, committed 2026-08-30). `aeb7b719` is the 1.5.x
  backport (#7317, in `v1.5.939`). A 1.6.x backport also exists (#7306, `3edc99e1`/`0fa06f0b`), so "in v1.6.870" is
  true for that tag only, not for the 1.6 line.
- "`setKey` does not touch it; `CryptState.h:43-46`": the evidence is `CryptStateOCB2.cpp:59-68`.
- "`csCrypt` created when TLS is up" (resync timers): `ServerHandler.cpp:957`, inside `serverConnectionConnected`.

### R5-15 — Naming and leftovers

- `UDP_RECOVERY_PACKETS = 3` means "more than 3". Prefer `UDP_RECOVERY_PACKETS = 4` with `>=`, or the name
  `UDP_RECOVERY_ABOVE`.
- `src/connection.rs:604` and `src/voice.rs:251-257` (`build_resync_request`'s doc: "5 failed decrypts within 5s", a
  wrong statement of upstream's rule) still point to the old policy and the wrong rule. Add both to T5.

---

## Decisions: should the recommendation change?

| Decision | Verdict |
| --- | --- |
| WP-L05 D-1 | **Keep (B), amended:** (B) is well-defined on cumulative counters (it samples successive readings), and silence does not misfire because both sides count pings. It needs R5-01 (gate on pings sent), R5-02 (monotonic deltas, no baseline subtraction) and R5-04 (remember only an upstream-style failure). (A) contradicts O-1, and (C) uses neither upstream's signal nor its numbers. |
| D-2 | Keep (A). With R5-11. |
| D-3 | Keep (A), but the API gains `on_udp_ping_sent` (R5-01) and possibly a tunnel-ping answer (R5-03). `Tick` stays untouched. |
| D-4 | Keep (A). Correct the rumble claim (R5-07). (C) would be wrong for the bot in any case: its actor also sends TCP pings as command fences (`bot/src/actor/live.rs:356-364`, "the command whose window the pong closed"), so pongs do not come at the keep-alive rate. |
| D-5 | Keep (A). No consumer names `UdpFallbackPolicy` (checked in both). |
| D-6 | Keep (A), **plus** a tunnelled ping on entering `Forced` (R5-03). Upstream's own path here is worse: under Force TCP `bUdp` silently drops at 20 s (`ServerHandler.cpp:708-711`), so after Force TCP is switched off it stays on TCP. |
| D-7 | Keep (A). Add `UDP_LOSS_PINGS`. |
| D-8 | Keep (A). |
| D-9 | Keep (A). STEP 9.6 has merged, so the rumble side can start once WP-L05 merges. |
| WP-R02 R-D1, R-D2, R-D4, R-D6 | Keep (A). For R-D6, R5-04 reduces how often a mid-connection fallback line appears together with a mark; the chat line itself is fine. |
| R-D3 | **Keep (A)**, with the key carried in the event (R5-09). UDP reachability belongs to the network path to an address, not to the server's identity, so `host:port` is at least as good as upstream's public-key digest. It also matches the trust store's literal, unnormalized key (`rumble/net/trust_store.rs:12-17, 152-154`). A wrong mark costs one probe of about 20 s. |
| R-D5 | Keep (A). Fix the plumbing (R5-08). |

---

## Checks that hold

- Upstream client: `bUdp` true at construction, false at `connectToHost`, then `database->getUdp(sha1(publicKey DER))`
  (`ServerHandler.cpp:120, 487, 833-834`). `getUdp`/`setUdp` (`Database.cpp:775-793`). `TcpModeEnabled` = proxy or
  `bTCPCompat` (`NetworkConfig.cpp:119-136`, `Settings.h:470`). Tunnel when `TcpModeEnabled() || !bUdp`, and nothing
  at all without a UDP socket (`:335-358`). Ticker and `tTimestamp` at `connectToHost` (`:497-502`). UDP ping before
  the TCP `Ping` carrying the local counters (`:635-656`). Fallback, its three messages, and `setUdp` only when not
  forced (`:708-722`). Return at `> 3` both (`:724-731`).
- The counters are cumulative and never reset in a connection (`CryptStateOCB2.cpp:209`, `setKey` `:59-68`). The
  server reports its own `m_statsLocal.good` for the client in the `Ping` reply (`Messages.cpp:2157-2177`). Upstream
  also keeps rolling-window stats (`CryptState.h:36-49`), but never for the fallback.
- #7302: `forcedTcp = TcpModeEnabled() || !bUdp` at `ca092bfa:ServerHandler.cpp:635-648` and `v1.5.939:590`.
  Unconditional `if (qusUdp)` at `v1.5.915:585` and `v1.6.870:622`. The consequence the plan draws (no return within
  a connection, a remembered server stays on TCP) follows from the code.
- Resync: `tLastGood > 5 s && tLastRequest > 5 s` (`ServerHandler.cpp:275-283`); `tLastGood` restarts on every
  decrypt (`CryptStateOCB2.cpp:224`); `Timer(bool start = true)` (`Timer.h:15`). Murmur applies the same rule on its
  side (`Server.cpp:1078-1090`, `doSync` `:1953-1960`).
- Murmur: the echo is forced over UDP (`Server.cpp:1044-1056`); the address is learned at the first decrypting
  datagram (`:1000-1012`); `aiUdpFlag` (see R5-03).
- librumble: `good()` and its increment (`src/voice_crypto.rs:163-165, 382`); `KeepAlive` first tick after one
  interval, `Delay` (`src/ping.rs:146-160`); `Tick` exhaustive (`:72-75`); `Message::Ping(mumble_proto::tcp::Ping)`
  (`src/message.rs:41`). `crypt_state()`, `encode_ping_into`, `decode_packet_into`, `encode_tunnel_audio_frame_into`
  and `send_udp_tunnel`/`send_ping`/`send_raw` exist as named. tokio `time` is a normal dependency. Nothing proposed
  needs Rust > 1.85 (enum `#[default]` 1.62).
- Bot: `UdpPolicy`/`ResyncRule`, 15 s / 2 pongs, 13 tests (`bot/src/voice/udp.rs`). The UDP ping on every tick
  (`task.rs:416-434`). `on_good` also for a decrypted but undecodable datagram (`:478-497`). `UdpMode` with
  `TunnelOnly` binding no socket (`config.rs:96-114`, `voice/mod.rs:192-200`). The actor consumes `Ping` without
  forwarding it (`actor/live.rs:377-380`). The conformance outage tests at 8 s and 22 s (`tests/conformance.rs:761,
  805-814`). The plan's "correction to the brief" is right: the bot does not implement upstream's counter rule.
- rumble `@32e10d7`: `UdpPolicy` confirm-first with a 1 s timer, and `ResyncPolicy` every 5th failure
  (`net/voice.rs:343-445`, `bridge.rs:985-988, 1146-1157`). Unchanged by 9.6.
- No secret in any proposed type, so derived `Debug` is fine. WP-R02 extends `ConnectParams`' hand-written `Debug`.
- O-1..O-5 are implemented as given: UDP start, pings on the fallback, no pings under Force TCP, a hint in the
  library and persistence in rumble, an icon outside the status bar, tests only. R5-04 is the one place where "as
  upstream does" is not met.

---

## Response (author, rev. 2 of both plans, 2026-12-06)

Every finding is accepted; none is rejected. The mapping to the changes is in WP-L05 §10 ("Changes in rev. 2") and in
WP-R02 §2.9. In short:

| Finding | Response |
| --- | --- |
| R5-01 | `TransportPolicy::on_udp_ping_sent`; a direction fails only after 20 s **and** `UDP_LOSS_PINGS` = 4 attempted UDP pings without a rise. Tests `three_pings_are_not_a_loss`, `no_ping_sent_never_falls_back`, `a_stall_without_pings_is_not_a_loss`, timeline `suspend_like_gap`. |
| R5-02 | Monotonic accounting exactly as proposed (`new < last` = restart from 0, saturating sums since the fallback, no baseline subtraction); the local re-key by `apply_crypt_setup_update` is documented on `observe`. Tests `…_during_the_fallback_neither_panics_nor_returns`, `a_rekey_does_not_cause_a_loss`. |
| R5-03 | Made an explicit owner decision, **D-10**, as a deliberate deviation from upstream: (A) recommended, a tunnelled ping with every tick while on the tunnel and one at once on each move to it (including entering Force TCP); (B) only at the moves; (C) none, documented. API: `PingPlan { udp, tunnel }`, `set_mode` returns one, `VoiceSession::encode_tunnel_ping_into`. |
| R5-04 | `FellBack { cause, remember }` with upstream's condition; `memory_update()` returns `None` for a mid-connection fallback. This restores O-3's "as upstream does", so no new decision; WP-L05 §3.2 states what is remembered when. |
| R5-05 | Scripted server answers 50 ms later; timelines assert 20.05 s; WP-R02's test and table agree. |
| R5-06 | Covered by R5-01; stated in WP-L05 §3.3/§7.1; WP-R02 test `legacy_server_reports_no_fallback_and_marks_nothing`. |
| R5-07 | Claim corrected; rumble passes `tokio::time::Instant::now()` at the policy and resync call sites only. |
| R5-08 | WP-R02: `force_tcp` and the memory held and stamped by `NetworkBridge` like `SelfAudioState`, dual send for live changes; `ConnectParams` unchanged. |
| R5-09 | WP-R02: `VoiceTransportChanged` carries the server key (`host:port`); test extended. |
| R5-10 | `Recovered` sets `confirmed`; leaving Force TCP keeps the cause of the connection's last fallback. |
| R5-11 | Only `Decrypt(Rejected)` is a failure; `TooShort` ignored. |
| R5-12 | WP-R02 rebased on `409895e`; file list, `settings.toml`, icon path, line numbers fixed; `forget_sender` noted as unrelated. |
| R5-13 | §3.5 example rewritten with every name defined; doctests in the gate. |
| R5-14 | Citations corrected (#7302 `87bb9bcd`, #7317 `aeb7b719`, #7306; `CryptStateOCB2.cpp:59-68`; `ServerHandler.cpp:957`). |
| R5-15 | `UDP_RECOVERY_PACKETS = 4` with `>=`; doc leftovers added to T5. |

The verdicts on the decisions are followed: D-1 (B) amended, D-3 (A) with `on_udp_ping_sent` and `PingPlan`, D-6 (A)
plus the tunnelled ping on entering `Forced` (through D-10), D-7 (A) plus `UDP_LOSS_PINGS`, R-D3 (A) with the key in
the event, R-D5 (A) with the fixed plumbing; the rest unchanged.
