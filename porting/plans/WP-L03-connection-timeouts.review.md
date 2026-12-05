# WP-L03 — adversarial review (revision 1 of the plan)

**Reviewer:** adversary, fresh context. **Plan reviewed:** `porting/plans/WP-L03-connection-timeouts.md`, draft rev. 1
(commit `4ee1642`).
**Sources checked:** librumble `4ee1642` (tree of `1027aea`/`188f1da`): `Cargo.toml` (workspace `rust-version`),
`crates/mumble-client/{Cargo.toml,src/{lib,ping,connection,handshake,tls}.rs}`; librumble-bot `56d1992`:
`Cargo.toml`, `crates/mumble-bot/Cargo.toml`, `src/{connect,config,budget}.rs`, `src/actor/live.rs`,
`tests/lifecycle.rs`, `docs/decisions/ADR-0014-librumble-bot.md` (D6, D11, D23, D25 and amendments),
`docs/plans/WP-B01-librumble-bot.md` (D23); rumble `e2c5779`: `Cargo.toml`, `crates/rumble/Cargo.toml`,
`src/net/{bridge,voice,client_cert_tls}.rs`, `planning/STEP_9.2_upstream_fix_port.md`; near (only its `Cargo.toml`
pins); upstream Mumble `ca092bfa` (blobless clone, `git show`): `src/mumble/ServerHandler.cpp`, `src/mumble/Settings.h`,
`src/murmur/{Server,Messages,Meta,ServerUser}.cpp`, and `git log -S handshakeTimeout` (`f069be9d`, 2026-10-06).
**Experiments:** none compiled or run. Everything below is source reading with line evidence.

Severity counts: **0 blockers, 2 major, 8 minor, 3 nits.**

Most of the plan holds up against the code: the API really is additive, the feature flags work as claimed, the
cancel-safety argument for `KeepAlive::tick` is right, and the budget hook sits at the right point (see "Checks that
hold" at the end). The problems are in what the plan promises about the consumers' alignment, and in two pieces of
evidence that are slightly wrong.

---

## Major

### M-1 — §7.2 contradicts the bot's tests: without the outer timeout of `try_addresses` the tests named "pass unchanged" hang or no longer compile, and nothing in this WP checks the alignment

**Claim (§7.2, §5.1):** the bot alignment "Removes … the outer `timeout(per_address, dial(...))` and the TCP/`set_nodelay`/
TLS body of `dial` (`:243-296`)", and `handshake_bound` (`:360-370`); "Behaviour: none … The tests named in §5.1 and
`keepalive_every_five_seconds`, `barrier_pings_do_not_count_towards_liveness` pass unchanged." §5.1 names
`blackholed_first_address_falls_back_to_next_after_connect_timeout` and
`the_attempt_timeout_does_not_include_the_wait_for_the_budget` among them.

**Evidence:**
- These tests do not go through `dial`. They call `try_addresses` with a fake dial closure and the `per_address`
  argument (`bot/src/connect.rs:525-544, 547-569, 572-595, 598-611, 614-639, 642-654`).
  `blackholed_first_address_falls_back_to_next_after_connect_timeout` passes a dial that is
  `std::future::pending()` for the first address (`:532-535`) and asserts `start.elapsed() == 30 s` (`:541`). Only
  the outer `timeout(per_address, dial(address, slot.mark()))` of `try_addresses` (`:279`) ends that future. If the
  outer timeout is removed and the per-address window moves into `connect_address`, the test waits forever on the
  paused clock. If `per_address` is also removed from the signature, six tests stop compiling.
- `handshake_bound_is_ping_interval_times_in_flight_plus_one` (`:657-670`) tests the bot's `handshake_bound`, which
  §7.2 removes. It has to be deleted or rewritten against the library's function, so it does not "pass unchanged".
- T7 compiles and tests the bot **without** any code change, so it never runs the alignment. The claims "public API
  unchanged", "behaviour none" and "tests pass unchanged" are first tested in a later bot WP, after this WP has fixed
  the library API (which is additive-only from then on, so it cannot be fixed afterwards).

**Failure scenario:** the bot WP follows §7.2 to the letter. The blackholed-address test hangs, the implementer
"fixes" it by rewriting the fake to go through a real socket or a new seam, and the test that guards D23's per-address
window loses its fail-before value. The other way: the implementer finds that `connect_address` does not fit the seam
and keeps `dial`, so the duplication D-9 (A) was supposed to remove stays.

**Resolution:**
- §7.2: keep `try_addresses` with its `per_address` outer timeout unchanged. `dial` becomes
  `connect_address(address, name, tls, &timeouts, move || mark.connected())` mapped into `Transport`. In production
  both windows start at the same instant (after the reservation), so the inner one fires first and the stage is
  exact. The outer one stays as the seam the tests drive. State this explicitly, or list the tests that will be
  rewritten and drop "pass unchanged" for them. Say the same for `handshake_bound_is_…` (it moves or is deleted).
- T7: add a **scratch, uncommitted prototype alignment** of the bot (`dial` → `connect_address`, `Live` →
  `ping::KeepAlive`, `establish_with` → `Connection::establish`) and run `cargo test -p mumble-bot` on it. Record the
  diff size and the test result in `porting/WP-L03.md`. That is the only way to show, before the API is fixed, that it
  fits the bot without breaking its public API. It costs one bot build, and the bot is needed for T7 anyway.

### M-2 — rumble's worst-case connect time is understated, and D-7 (B) / §8 describe an outer cap that cannot keep rumble's stage message

**Claim (§7.1):** "One address that blackholes the SYN still fails after 30 s; a host with two dead addresses takes up
to 60 s; a server that completes TLS and stalls the handshake fails after 25 s instead of the rest of 30 s." §8:
"rumble may keep an outer cap of its own if the owner wants one."

**Evidence:**
- Today rumble has one deadline over everything (`rumble/net/bridge.rs:624-626`: "the user-visible promise is
  'connected or failed within `timeout`'"). Under D-7 (A) the stages add up: resolve ≤ 30 s (`connect_host` bounds DNS
  by `timeouts.connect`, §3.5) + n × 30 s (TCP + TLS per address) + 25 s (handshake), with the trust check in between.
  Examples: a dual-stack name whose resolver is slow and whose two addresses blackhole fails after **90 s**, not 60 s. A
  server whose first address blackholes and whose second address completes TLS and then stalls fails after
  30 + 30 + 25 = **85 s**. Round-robin names with 4 records reach two minutes and more. The user can abort with
  Disconnect (`bridge.rs:525-527`), so nothing hangs forever, but the plan presents the change as at most 2×.
- rumble's X3 requirement is that the message names the stage that hung (`bridge.rs:597-600`, STEP 9.2). The plan
  itself builds the one-window design on that requirement ("The stage of a timeout is therefore exact, which rumble
  needs for its message", §3.5). An outer cap in rumble around the opaque `connect_host` + `establish` cannot know the
  stage when it fires. So §8's mitigation silently drops X3's stage naming, and D-7 (B)'s `Timeouts::overall` is the
  only way to keep both. The options are not described fairly.

**Failure scenario:** the owner picks D-7 (A) based on "up to 60 s". rumble users on a host with a broken AAAA record
and a slow resolver wait 1.5 minutes before the error. Or the owner asks for "an outer cap" in rumble, and its
timeouts then read "timed out" with no stage.

**Resolution:** in §7.1 and D-7, give the worst-case formula `connect (DNS) + n × connect + handshake_bound` with the
examples above. Correct §8: a consumer-side cap loses the stage. Either add a stage-aware alternative to D-7 (B), such
as `Timeouts::overall: Option<Duration>` enforced inside `connect_host` + `establish` with the stage that was running,
or say plainly that choosing (A) together with a cap in rumble gives up X3's stage text.

---

## Minor

### m-1 — The evidence for L03-2 rests on a scenario the real client never produces; the conclusion holds for a different reason

**Claim (§2.1, §3.4, T8 step 3):** "Murmur ignores a `Ping` from a connection that has not authenticated … During the
handshake no ping is answered." T8 (3) sends "`Version` and a `Ping` without `Authenticate`" and expects no answer.

**Evidence:** the official client sends `Version` and `Authenticate` synchronously in `serverConnectionConnected`
(`ServerHandler.cpp:809-865`), before any ping can be sent: `sendPingInternal` returns until TLS is up (`:624`).
So every ping of a real client follows `Authenticate` in the TCP stream. Murmur handles messages in order.
`msgAuthenticate` sets `sState = Authenticated` (`Messages.cpp:474`) and queues the burst, `ServerSync` (`:576-590`) and
`ServerConfig` (`:625-631`) before the next message is read. So the client's pings **are** answered, right behind the
burst. `MSG_SETUP_NO_UNIDLE` (`:49-51`, `:2154`) only matters for pings that arrive before `Authenticate` was
processed, and a real client sends none. The equivalence of "deadline" and "ping rule" still holds: no pong can arrive
before `ServerSync`, so a client that misses `ServerSync` within the bound misses the pongs too. But the reason is the
ordering, not the pre-auth filter.

**Resolution:** rewrite the §2.1 bullet and the §3.4 argument in those terms. Change T8 (3) to the real sequence:
`Version`, `Authenticate`, then `Ping` at once; assert that the pong arrives after `ServerSync` (and `ServerConfig`),
never before. Optionally keep the pre-auth case as a second observation.

### m-2 — T8 step (2) expects the wrong window

**Claim:** after `docker pause`, `Tick::Dead { unanswered: 4 }` "20-25 s after the last pong".

**Evidence:** with `KeepAlive`, a pong resets the count shortly after the tick that sent its ping (tick at T, pong at
T + RTT). If the pause comes after that pong, the ticks at T+5, +10, +15 and +20 count 1 to 4 and T+25 is `Dead`:
25 s − RTT after the last pong. If the pause comes before it, the last pong was at T−5+RTT and `Dead` comes at T+20:
again 25 s − RTT. "20-25 s" is the time after the **pause** (the server's death), not after the last pong.

**Resolution:** expect "≈ 25 s after the last pong, 20-25 s after `docker pause`", and record both times.

### m-3 — The `Delay` rationale overstates the suspend case

**Claim (§3.3, D-4):** "After the process was suspended, `Burst` fires every missed tick at once."

**Evidence:** Tokio's clock is `std::time::Instant`. On Linux that is `CLOCK_MONOTONIC`, and on macOS it is the uptime
clock. Neither advances while the system is suspended, so a laptop sleep produces no missed ticks there. Bursts come
from process stalls (SIGSTOP, a debugger, a VM pause, a starved runtime) and from platforms whose monotonic clock
counts sleep. D-4 (A) is still the right choice (bot parity, `QTimer` parity, no spurious `Dead` after a stall).

**Resolution:** word the reason as "after a stall of the process or the runtime"; mention suspend only for the
platforms where it applies.

### m-4 — `Connection::establish` returns an error type with five variants it can never produce, against the crate's own error rule

**Claim (§3.4, D-6 A):** `establish` returns `connect::ConnectError`.

**Evidence:** `establish` can only produce `TimedOut { MumbleHandshake, .. }` and `Handshake(_)`. `Resolve`,
`NoAddress`, `InvalidServerName`, `Tcp` and `Tls` cannot occur. The crate's own documented rule
(`src/connection.rs:80-86`) refuses this for `Error`/`HandshakeError`: "folding it in here would force every later …
call site to also handle a variant that can, by construction, never occur there." The bot's mapping in §7.2 then needs
arms for impossible variants. Under the additive-only regime the choice is permanent.

**Resolution:** add option (D) to D-6: a dedicated `#[non_exhaustive] enum EstablishError { TimedOut { after },
Handshake(HandshakeError) }` with `From<EstablishError> for ConnectError`, so `connect_host` + `establish` callers can
still use one type. Or keep (A) and record in the rustdoc and in ADR-0050 why the rule is set aside.

### m-5 — `Tick` is `#[non_exhaustive]`, which forces every consumer to write a `_` arm with no safe meaning

**Evidence (§3.3, §4 "Every new enum is `#[non_exhaustive]`"):** a downstream `match keepalive.tick().await` must add
`_ => …`. For a liveness verdict there is no correct default: ignoring an unknown variant may ignore a death verdict,
and treating it as `Dead` may tear down healthy connections. A variant added later would compile silently in both
consumers. `ConnectStage` and `ConnectError` are fine as `#[non_exhaustive]`, because a `_` arm has an obvious meaning
there (a generic message).

**Resolution:** make `Tick` exhaustive (adding a variant is then a deliberate breaking change), or document the
required `_` behaviour on the type.

### m-6 — Three tests cannot be written as described

- `connect_address_against_a_silent_tls_peer` asserts "`TCP_NODELAY` set on the reached socket", but on the timeout
  path `connect_address` returns an error and drops the socket, and `TCP_NODELAY` cannot be seen from the peer side.
  Move the assertion to `connect_host_reaches_a_tls_server` (`stream.get_ref().0.nodelay()`).
- "the existing self-signed test server of `tls.rs`": `test_server_config()` and the fixture are private to
  `tls::tests` (`src/tls.rs:140, 157-164`). They must move into `test_support`, gated by
  `#[cfg(all(test, feature = "rustls"))]`, which is a file change T5 does not list.
- §7.1 says the two X3 tests keep their assertions, but `drive_connection_disconnects_when_tcp_pings_go_unanswered`
  asserts against `MAX_IN_FLIGHT_TCP_PINGS` (`rumble/net/bridge.rs:1603`), which §7.1 removes. It must use
  `ping::MAX_IN_FLIGHT_PINGS`.

**Resolution:** make these three corrections in §5.1, T5 and §7.1.

### m-7 — The zero-duration semantics are inconsistent

**Evidence (§3.2):** a zero `ping_interval` is "raised to 1 ms by `KeepAlive`", but `handshake_bound()` returns
`0 × 5 = 0` for it, so `establish` gets a zero deadline. Also, "`connect` of zero fails every attempt at once with
`TimedOut`" is not guaranteed: `tokio::time::timeout`/`timeout_at` polls the inner future before the delay, so an
attempt that is ready on its first poll succeeds.

**Resolution:** state one rule (for example "zero is clamped to 1 ms everywhere: `KeepAlive`, `handshake_bound`,
`connect`") and test it. Or document that zero values are the caller's error and their result is unspecified.

### m-8 — Budget hook: the placement is right, but the wording inherited from the bot points the wrong way for completed connects

**Evidence:** Murmur counts an attempt in `Meta::banCheck` (`Meta.cpp:1000-1020`; defaults 10/120 s at `:131-133`,
successful connections included). It is called from `Server::newClient` (`Server.cpp:1440`), which runs on Qt's
`newConnection`, queued (`Server.cpp:80, 122`, `Qt::QueuedConnection`), **before** `startServerEncryption`
(`:1555`). So a TLS failure or a TLS timeout after the TCP connect counts as one of the ten, and a hook at TCP
completion is the correct point: the earliest moment the client knows the server can count the attempt. Two caveats:
1. For a connect that completed, Murmur dates the attempt **after** our mark (the final ACK, then the queued
   `newClient` on Murmur's event loop). The bot's budget doc says "The server's accept is never later than that moment"
   (`bot/src/budget.rs:8-13`), which is inverted for this case. The bot's 10 s margin (D25 amendment, 130 s window)
   absorbs this lag in practice. This is not librumble's to fix, but §3.5 should not repeat the bot's wording, and the
   bot should be told.
2. §3.5's "a timed-out attempt is dated at its end, which is never earlier than Murmur's accept" is fine for a
   TCP-stage timeout. For a TLS-stage timeout the hook has already dated the slot at the TCP completion, not "at its
   end". Say so.

**Resolution:** reword §3.5 accordingly. Make `connect_host`'s rustdoc say that every address whose TCP connect
completes counts at Murmur, whether TLS then fails or not. Add a note for the bot's next WP about the budget doc
wording.

---

## Nits

- **n-1 — Base revisions.** rumble pins `188f1da` (`rumble/crates/rumble/Cargo.toml:15`), a merge with the same tree
  as `1027aea`. The bot pins `d0e8e59` (`librumble-bot/Cargo.toml`), 7 commits earlier, before DEP-01 (protox 0.10,
  lockfile refresh). A bot pin move to WP-L03 therefore also carries DEP-01. T7 should say so and refresh the bot's
  lock in the scratch copy, so a DEP-01 effect is not attributed to WP-L03.
- **n-2 — `connect_address` takes `&Timeouts` but uses only `connect`.** The bot then has to build a full library
  `Timeouts` from the single `Duration` of `TcpTlsConnector::new` (§7.2). A `connect_timeout: Duration` parameter is
  simpler and decouples the TCP path from the ping settings. `establish` could likewise take the bound (or keep
  `&Timeouts`, which is reasonable there).
- **n-3 — The rustdoc `select!` example.** When a tick and a buffered pong are ready in the same poll, an unbiased
  `select!` may take the tick first. That only matters when the task was starved for several intervals, but the
  example in T6 can use `biased;` with `next_event` before `keepalive.tick()` at no cost.

---

## Checks that hold

- **Additive:** no new variant in `Event` (`src/connection.rs:91-101`) or `HandshakeError` (`src/handshake.rs:208-214`),
  which the bot matches exhaustively (`bot/src/connect.rs:403-412, 422-434`). No consumer imports a glob from
  `mumble_client`, so the new `connect` module and the new `ping` items cannot collide (`grep` over both consumers).
- **Feature flags:** `tokio` has only `io-util` today (`crates/mumble-client/Cargo.toml:12`). Adding `time`
  unconditionally and `"tokio/net"` to `rustls = [...]` is valid resolver-2 syntax. The bot
  (`default-features = false, features = ["rustls"]`, `librumble-bot/Cargo.toml`) gets `net` through `rustls`, and
  already enables `rt, net, time, …` itself (`crates/mumble-bot/Cargo.toml`). rumble enables `rt, net, time, macros`
  (`crates/rumble/Cargo.toml:40`). `test-util` in dev-dependencies does not leak into consumers. Without `rustls`,
  `Timeouts`/`Liveness`/`KeepAlive`/`establish` need only `time`.
- **Cancel-safety:** `next_event` is untouched. `KeepAlive::tick` updates state only after `Interval::tick` returns
  `Ready`, and `select!` completes at most one branch per poll, so a losing tick branch changes nothing.
  `interval_at` with a zero period does panic, so the clamp is needed.
- **Upstream citations:** defaults `Settings.h:486, 492, 509`; connect timer started on `ConnectingState`
  (`ServerHandler.cpp:794-802`) and stopped in the `encrypted` slot (`:480, 821`), so it covers TCP + TLS per address
  and the plan's correction of STEP 9.2 §3 (`rumble/planning/STEP_9.2_upstream_fix_port.md:58`) is right. Next address
  only on refused/timeout (`:768-772`); ticker from `connectToHost` (`:495-502`); in-flight rule (`:628-631, 673, 699,
  819`). Murmur's `handshakeTimeout` exists upstream (`Server.cpp:1537-1544, 1912-1931`, default 10 s at
  `Meta.cpp:96`, introduced by `f069be9d` on 2026-10-06), so it is not in the pinned v1.5.939 image, as the plan's
  "newer servers" implies.
- **rumble feasibility:** `tls::client_config_with_client_auth` exists (`src/tls.rs:107-112`), so the identity path
  can produce the `Arc<ClientConfig>` `connect_host` needs, and `client_cert_tls.rs`'s premise "librumble can't be
  modified" is obsolete. Side effect: a bad key now fails before the TCP connect instead of as a TLS error, which saves
  one of Murmur's ten attempts. `connect_host` returning the reached `SocketAddr` covers `VoiceSetup { peer }`
  (`net/voice.rs:49-55, 569-570`).
- **MSRV:** workspace `rust-version = "1.85"`. Nothing proposed needs newer std. `clippy::incompatible_msrv` under
  `-D warnings` in the gate catches a slip such as `Duration::from_mins`, which the bot uses at MSRV 1.97.
- **Decisions:** D-1 to D-10 cover the real choices, and the alternatives are fairly described, except D-7 (B) (M-2) and
  the missing error-type option in D-6 (m-4). No decision is missing beyond those.

---

## Verdict

**Accept with changes.** Before T0, revise the plan for M-1 (keep `try_addresses`' outer timeout, or name the
rewritten tests; add the scratch prototype alignment of the bot to T7) and M-2 (state the real worst-case formula;
correct D-7 (B) and §8 about stage naming). Fold m-1 to m-8 into the revision. The nits are at the implementer's
discretion.
