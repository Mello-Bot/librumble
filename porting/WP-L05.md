# WP-L05: voice transport policy (UDP or TCP tunnel) and crypt-resync rule

## Status
T0-T8 are done on the work branch `wip/wp-l05` (from `claude/festive-fermat-82mikw` at `3ffcabe`, the plan rev. 2 on
top of `main` `6132f2e`). Nothing pushed. The consumer checks of T7 ran in scratch worktrees that were removed
afterwards; the bot's prototype alignment is kept as a diff outside the repository (see "Consumer checks").

## Goal
One implementation, in `mumble-client`, of the two voice-transport rules a Mumble client needs, without I/O and
without a clock of its own: which transport outgoing voice uses (UDP or the TCP tunnel, with Force TCP and a
per-server "UDP broken" hint), and when a datagram that does not decrypt asks for a crypt resync. Both consumers
implement both rules today, differently, and neither as the official client. Plan:
`porting/plans/WP-L05-udp-transport-policy.md` (rev. 2) and its review; the owner decisions D-1..D-10 (all as
recommended, D-1 (B) as amended in rev. 2, D-10 (A)) are in `porting/decisions/ADR-0052-udp-transport-policy.md`.
Compatibility bar: every change additive; both consumers compile and pass unchanged against the last commit.

## What changed

| Task | Change | Commit |
| --- | --- | --- |
| T0 | Plan status "Accepted"; ADR-0052 | `7063663 docs(porting): accept the WP-L05 plan and record ADR-0052` |
| T1 | New module `transport`: `TransportMode`, `VoiceRoute`, `PingPlan`, `TransportState`, `FallbackCause` (`#[non_exhaustive]`), constants `UDP_LOSS_AFTER` (20 s), `UDP_LOSS_PINGS` (4), `UDP_RECOVERY_PACKETS` (4); `TransportPolicy::{new, route, state, mode, ping_plan, on_udp_ping_sent}` | `7c4e2bc feat(transport): add the voice transport types and the start rule` |
| T2 | `TransportChange::{FellBack { cause, remember }, Recovered}` with `memory_update()`; `TransportPolicy::{on_tcp_pong, observe, udp_confirmed}`: monotonic per-pong deltas, loss after > 20 s **and** ≥ 4 attempted pings without a rise, return at ≥ 4 each way since the fallback, `remember` only when a direction never rose since the reference | `4ebae4d feat(transport): fall back and return on the good-packet counters` |
| T3 | `TransportPolicy::set_mode(mode, now) -> PingPlan`: entering Force TCP asks for one tunnelled ping now; leaving restarts the probe (UDP, or the tunnel with the connection's last cause / `RememberedBroken` for a marked server) | `15a109e feat(transport): apply Force TCP during a connection` |
| T4 | `voice::{ResyncRule, RESYNC_AFTER}`; `VoiceSession::encode_tunnel_ping_into` (refused on a legacy session) | `f7f299d feat(voice): add upstream's resync rule and a tunnelled ping encoder` |
| T5 | `#[deprecated(note = "use transport::TransportPolicy")]` on `udp::UdpFallbackPolicy` (its three tests `#[allow(deprecated)]`) | `14f9f94 refactor(udp): deprecate UdpFallbackPolicy in favour of TransportPolicy` |
| T5 | Module docs of `transport` (the rule, the comparison with upstream, a compiling `no_run` `select!` loop with `KeepAlive`, the UDP socket, `ResyncRule` and the tunnelled ping); doc fixes: `udp` module head, `build_resync_request` (the wrong "5 failed decrypts within 5 s" removed, points to `ResyncRule`), `Connection::send_udp_tunnel` (points to `TransportPolicy`; the split twin refers to it), the voice hot-path table lists `encode_tunnel_ping_into`; README "Status" bullet | `1876900 docs(transport): describe the transport rule with a compiling select! loop` |
| T6 | `tests/transport_timeline.rs`: eight paused-clock timelines with the real `KeepAlive` | `3944bf3 test(transport): drive the policy with KeepAlive on a paused clock` |
| T7, T8 | Consumer checks (below); this log | this commit |

### Public API added (all additive)
- `mumble_client::transport`: `TransportMode` (`Auto` default, `ForceTcp`), `VoiceRoute` (`Udp`, `Tunnel`),
  `PingPlan { udp, tunnel }`, `TransportState` (`Udp`, `Fallback { cause }`, `Forced`), `FallbackCause`
  (`RememberedBroken`, `CannotSend`, `CannotReceive`, `CannotSendOrReceive`; `#[non_exhaustive]`), `TransportChange`
  (`FellBack { cause, remember }`, `Recovered`) with `memory_update() -> Option<bool>`, `TransportPolicy` (`new`,
  `route`, `state`, `mode`, `ping_plan`, `on_udp_ping_sent`, `udp_confirmed`, `on_tcp_pong`, `observe`, `set_mode`),
  `UDP_LOSS_AFTER`, `UDP_LOSS_PINGS`, `UDP_RECOVERY_PACKETS`.
- `mumble_client::voice`: `ResyncRule` (`new`, `on_decrypted`, `on_decrypt_failure`), `RESYNC_AFTER`,
  `VoiceSession::encode_tunnel_ping_into(&self, timestamp, &mut BytesMut)`.
- Deprecated: `udp::UdpFallbackPolicy` (unchanged otherwise).

### Breaking changes for consumers
None. No existing signature, enum, error variant, feature or behaviour changed; `ping::Tick`, `connection::Event`
and `Connection` are untouched. The deprecation warns only where `UdpFallbackPolicy` is named; neither consumer names
it (checked: both build without warnings). All new enums except `FallbackCause` are exhaustive (D-8). No type holds a
secret, so derived `Debug` is fine.

### Behaviour changes for consumers
None until they adopt the new API.

## Verification
All at `3944bf3` (library code; T8 adds docs only), `CARGO_BUILD_JOBS=3`, rustc 1.97; MSRV 1.85 enforced by
clippy's `incompatible_msrv` (workspace `rust-version`). No new crate, no `Cargo.toml` change.

| Command | Result |
| --- | --- |
| `cargo test --workspace` | **356 passed**, 1 ignored (baseline after WP-L04: 318): `mumble-client` lib 320 (291 + 29), `alloc_free_voice` 11, `transport_timeline` 8 (new), `mumble-crypto` 11, `mumble-proto` 3, doc-tests 3 (+1, the `transport` loop, compiled) |
| `cargo test -p mumble-client --no-default-features --features legacy-udp` | lib 296 (1 ignored), alloc 11, timeline 8, doc 3 |
| `cargo test -p mumble-client --no-default-features` | lib 276 (1 ignored), alloc 9, timeline 8, doc 3 |
| `cargo clippy --workspace --all-targets -- -D warnings`; `-p mumble-client --all-targets` with `--no-default-features` and with `--no-default-features --features legacy-udp` | clean |
| `cargo fmt --check` | clean |
| `RUSTDOCFLAGS='-D warnings' cargo doc -p mumble-client --no-deps` (default and `--no-default-features`) | clean |

New tests: 29 lib tests: `transport` 25 (every row of plan §5.1 for the module), `voice` 4
(`encode_tunnel_ping_into_matches_udp_encode`, `resync_waits_for_five_quiet_seconds`,
`resync_requests_are_more_than_five_seconds_apart`, `a_decrypted_datagram_postpones_the_resync`); the §5.1 row
`deprecated_fallback_policy_still_works` is the three existing `udp` tests under `#[allow(deprecated)]`, names kept.
Timeline tests (§5.2), all asserting the paused-clock instant of every change and of every UDP and tunnelled ping:

| Test | Result |
| --- | --- |
| `udp_works_all_along` | no change in 5 min; 60 UDP pings, 0 tunnelled |
| `udp_blocked_from_the_start` | `FellBack { CannotSendOrReceive, remember: true }` at **20.05 s**; then one UDP and one tunnelled ping per tick, plus one tunnelled at 20.05 s |
| `udp_blocked_then_unblocked` | fallback at 20.05 s, `Recovered` at **80.05 s**; tunnelled pings at 20.05 s and 25-80 s, none after |
| `udp_breaks_mid_connection` | last rise at 40.05 s, fallback at **65.05 s** (not at 60.05 s), `remember: false`, `memory_update() == None` |
| `suspend_like_gap` | a 40 s jump at 32 s, the late tick at 72 s (then 77 s), its ping counted one reply later: no change |
| `force_tcp_whole_connection` | `Forced`, 0 UDP pings, 60 tunnelled, no change |
| `force_tcp_toggled` | tunnelled at 31 s and 35-90 s; UDP pings 5-30 s and 95-120 s; `Forced` from 31 s, `Udp` from 92 s; no change event |
| `remembered_broken_and_still_broken` | no event in 5 min; 60 UDP and 60 tunnelled pings |

Fail-before evidence for the ping gate (R5-01): with `UDP_LOSS_PINGS` temporarily set to 1, `suspend_like_gap`,
`a_stall_without_pings_is_not_a_loss` and `three_pings_are_not_a_loss` fail (reverted, not committed).

## Consumer checks (T7)
Scratch worktrees in the session scratchpad with an uncommitted `.cargo/config.toml`
(`[patch."https://github.com/Mello-Bot/librumble"] mumble-client = { path = ".../wt-librumble-l05/crates/mumble-client" }`),
nothing committed or pushed in either consumer; worktrees and the bot's `target/` removed afterwards. Free disk
before the checks: 37 GB.

### librumble-bot (`origin/main` = `a299bd6`, code `dbd1b79`, pins librumble `d0e8e59`)
The bot builds `mumble-client` with `default-features = false, features = ["rustls"]`.

| Step | Result |
| --- | --- |
| (a) patched to WP-L05 (`3944bf3`), `cargo update -p mumble-client` (the pin move's own lock effect, as in WP-L03/L04: `protox` 0.9 → 0.10, `rustc_version`/`semver` removed), bot code unchanged: `cargo check --workspace --all-targets`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test -p mumble-bot` | passed: no warning; **605 passed, 39 ignored**, 0 failed |
| (b) prototype alignment of plan §7.2, then fmt, clippy `-D warnings`, rustdoc, `cargo test -p mumble-bot`, the conformance test compiled (`--no-run`; it needs Murmur) | passed: **595 passed, 39 ignored**, 0 failed (lib 412 → 402: 13 policy/resync tests removed with the rules, 3 ping-clock tests added). `git diff --shortstat -- crates`: **6 files, +239 −407** |

The prototype diff (with the `Cargo.lock` of the pin move) is
`/tmp/claude-0/s/629712503306/scratchpad/bot-l05-alignment.diff` (session scratchpad, not durable). In short:
- `voice/udp.rs`: `UdpPolicy`, `PingPlan`, `PongOutcome`, `LOSS_AFTER`, `RECOVERY_PONGS`, `ResyncRule`, `RESYNC_AFTER`
  and their 13 tests removed; a crate-private `PingClock` keeps what the library leaves to the caller (ping timestamps
  in ms since the connection, strictly increasing; a 4-slot ring matching pongs for `stats().udp_rtt`), 3 tests.
- `voice/mod.rs`: `VoiceCommand::TcpPong { remote_good }`. `actor/live.rs`: the actor sends it for every `Ping` it
  consumes (keep-alive and barrier pongs), with `ping.good.unwrap_or(0)`.
- `voice/task.rs`: `UdpState` holds `TransportPolicy::new(TransportMode::Auto, known_broken, now)`, the
  `PingClock` and the library's `ResyncRule`. `ping_tick` follows `ping_plan()` (the UDP ping then
  `on_udp_ping_sent`, a tunnelled ping through the existing tunnel lane `VoiceJob::Tunnel`); `tcp_pong` calls
  `on_tcp_pong(remote_good, crypt.good(), now)`; `switched(TransportChange)` sets the transport, applies
  `memory_update()` to the `known_broken` flag (a `None` leaves it), logs the cause, sends the tunnelled ping of a
  fallback at once and replans the bitrate. `datagram`: `on_decrypt_failure` only for `Decrypt(Rejected)`, nothing
  for `Decrypt(TooShort)`, `on_decrypted` otherwise.
- `voice/udp_tests.rs` (task level): the rig's `tick_at` now delivers the TCP pong with the server's count after
  each tick, and the tunnel collector records tunnelled pings. Changed tests: `no_fallback_within_15s_grace` →
  `no_fallback_within_20s`; `falls_back_after_15s_without_good_pong_at_start` →
  `falls_back_at_the_20s_pong_when_nothing_is_received`; `mid_connection_break_falls_back_and_recovers` (fallback at
  the 35 s pong, **not marked**, return at the 55 s pong); `a_transient_receive_error_does_not_stop_udp_from_recovering`
  (return at the fourth echo, 20 s); `a_single_receive_error_is_retried_at_once` (asserts the two pongs read, not a
  return); `udp_pings_continue_while_on_tunnel` (+ 4 tunnelled pings); `single_pong_on_lossy_path_does_not_switch_back`
  → `a_lossy_path_returns_once_four_echoes_arrived`; `mismatched_pong_resets_consecutive_good` →
  `a_stray_pong_is_not_a_round_trip` (no RTT sample, but it decrypts and counts, as upstream counts any datagram);
  `known_broken_server_starts_on_tunnel_after_reconnect_and_recovers` (return at the fourth echo, 15 s).
- `tests/conformance.rs` (needs Murmur, not run): the "below the grace" threshold 15 s → 20 s, the long outage
  22 s → **35 s** (the fallback comes 20-30 s after the last datagram that got through).
- `UdpMode::TunnelOnly` keeps binding no socket and creates no policy (no `UdpState`); see "Deviations".
- No library API change was needed.

### rumble (`origin/main` = `409895e`, pins librumble `6132f2e`)
`cargo check -p rumble --all-targets` against WP-L05 (`3944bf3`) after `cargo update -p mumble-client`,
`CARGO_TARGET_DIR=/home/user/target-shared`, `CARGO_BUILD_JOBS=3`: **passed, no warnings** (no deprecation warning:
rumble does not name `UdpFallbackPolicy`). rumble was not aligned.

## Deviations from the plan
- **A legacy session does encode UDP pings.** Plan §2.2, §3.3 and R5-06 say that on a legacy (pre-1.5) server neither
  voice nor the UDP ping can be encoded, so `on_udp_ping_sent` is never called and the policy never falls back. Only
  the audio encoders refuse (`LegacySendingNotSupported`); `encode_ping`/`encode_ping_into` encode a protobuf ping on
  any session (`src/voice.rs`, unchanged since WP-L04, documented "None in practice"), which a pre-1.5 server does not
  read as a ping. Changing that would change an existing function's behaviour, against the compatibility bar, so it
  was left alone: `on_udp_ping_sent`'s rustdoc tells the consumer to send no UDP ping on a legacy session and not to
  report one, and the module example guards on `session.format() == WireFormat::Protobuf`. rumble sends UDP pings on
  legacy sessions today (`net/voice.rs:972-983`): see the follow-ups. The bot refuses voice on legacy servers
  altogether (`VoiceUnavailable::LegacyServer`) and is not affected. The new `encode_tunnel_ping_into` refuses a
  legacy session, as the plan specifies.
- **`set_mode` with the current mode** changes nothing and returns an empty `PingPlan` (the plan does not say).
- **`udp_confirmed()` is also cleared on entering Force TCP** (plan step 6 names only the fallback and
  `set_mode(Auto)`; its rustdoc in §3.3 says "since … the last mode change", which this follows).
- **Under Force TCP a pong records the counters fully** (the plan's step 4 says "only updates `last`"): rises also
  move the per-direction loss clock. Nothing reads it while forced, and `set_mode(Auto)` resets the probe, so the
  observable behaviour is the plan's.
- **The tunnelled ping of a fallback** is sent by the consumer on `TransportChange::FellBack` (documented on the
  variant; `ping_plan().tunnel` is `true` from then on); there is no separate API for it, as in plan §3.3.
- **`on_udp_ping_sent(now)` does not use `now`** today (the gate counts pings, the clock is the pongs'); the argument
  stays as planned, for symmetry and a later use.
- **Temporary `#[allow(dead_code)]`** on the two private structs in T1 (every commit is clippy-clean), removed in T2.
- **Branch and base:** `wip/wp-l05` from `claude/festive-fermat-82mikw` (`3ffcabe`, plan rev. 2 on `6132f2e`), not
  `wp-l05-transport-policy` from `main`; `CARGO_BUILD_JOBS=3` instead of 2, as the brief asked.
- **Bot prototype, `TunnelOnly`:** plan §7.2 creates the policy with `TransportMode::ForceTcp` so that the state reads
  `Forced`. The bot exposes no transport state publicly and in `TunnelOnly` has no `UdpState` at all, so the prototype
  creates no policy there (as it created no `UdpPolicy`); Murmur never learns a UDP address of such a bot and tunnels
  everything already. A bot WP may still add it if the state is ever exposed.

## Findings
- **Upstream #7302** (plan "Finding on O-1"): since #7302 (`87bb9bcd` on master; back-ported as #7317 to 1.5.939 and
  #7306 to 1.6.x) the official client stops its UDP pings after any fallback and for a server remembered as broken,
  so it can no longer return to UDP within a connection, and a remembered server stays on TCP for good. This WP
  follows the pre-#7302 behaviour for the fallback and the post-#7302 behaviour for Force TCP (O-1, O-2).
- **Murmur moves its downstream only on tunnelled packets** (`Server.cpp:1785-1795`); a silent client that falls back
  would keep receiving on a dead UDP path. The tunnelled ping (D-10 A) is this WP's answer; with Murmur it is decoded
  and dropped after it clears the flag.

## Follow-ups
- **rumble, WP-R02 part 2** (plan §7.1): replace `UdpPolicy`, its 1 s timer, `ResyncPolicy` and the
  `Transport`-tagged ping confirmation with `TransportPolicy` (pings per `ping_plan()` at `Tick::Ping`,
  `on_udp_ping_sent`, route per frame, `observe` on every TCP message) and `ResyncRule` (only `Decrypt(Rejected)`
  counts), passing `tokio::time::Instant::now()` at these call sites only; send a tunnelled ping
  (`encode_tunnel_ping_into` + `send_udp_tunnel`) at `TransportChange::FellBack` and for the plan returned by
  `set_mode(ForceTcp)`; **send no UDP ping on a legacy session** (guard on `WireFormat::Protobuf`, see "Deviations"),
  so a legacy server never falls back or gets marked; Force TCP setting applied live with `set_mode`; the per-server
  memory from `memory_update()` with the server key in the event; icon and tooltip from `TransportState`, chat lines
  from `FallbackCause`. Pin move to this WP's last commit.
- **librumble-bot (only when the owner says so)**: adopt the prototype above; **amend ADR-0014 D11** (signal: the
  server-reported and local good counters at TCP pongs instead of UDP pongs at ticks; loss after > 20 s and 4 pings
  without a rise, 20-30 s after a break instead of up to 20 s; return after 4 good datagrams each way, ≈ 15-20 s,
  instead of 2 consecutive pongs; a path with RTT > 5 s can now return; the in-memory mark only when a direction
  never worked in the connection; a tunnelled ping every tick while on the tunnel); **conformance tests**: run
  `udp_outage_below_the_grace_period_is_repaired` (8 s, unchanged) and `udp_outage_beyond_the_grace_period_is_repaired`
  with the outage grown to **35 s** and the threshold to 20 s against Murmur; decide whether `TunnelOnly` gets a
  `ForceTcp` policy.
- **librumble, later**: decide whether `encode_ping`/`encode_ping_into` should refuse a legacy session (or encode a
  legacy ping) — a behaviour change, so a breaking release; check how uMurmur and Grumble handle a tunnelled ping
  (ADR-0052 R-1); remove `udp::UdpFallbackPolicy` in the next breaking release.

## Amendment, 2026-12-06: tunnelled ping is the consumer's choice (ADR-0052 D-10)

After the librumble-bot WP-B04 review (M-1), the owner kept the tunnelled ping as optional: `PingPlan::tunnel` is for
clients that play incoming voice (rumble sends it, the bot ignores it). The docs of `PingPlan::tunnel`,
`TransportChange::FellBack` and the module now say so, state that it never replaces the UDP ping, and record why
librumble differs from the official client (upstream bug on one-way, server-to-client UDP loss for listen-only users;
ADR-0052 "Amendment to D-10"). `encode_tunnel_ping_into` sends timestamp 0 as 1, since Murmur drops tunnelled messages
under 2 bytes; new test `a_tunnelled_ping_is_never_shorter_than_murmur_accepts`.
