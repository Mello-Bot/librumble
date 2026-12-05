# WP-L03: connection timeouts and dead-connection detection

## Status
T1-T7 and T9 are done on the work branch `wip/wp-l03`. T8 (the check against a real Murmur server) was **not
run**: the Docker client is installed on the work machine but its daemon is not running, and starting one was
out of scope. The example it needs (`examples/l03_check.rs`) is committed and compiles; T8 is carried as a
follow-up.

## Goal
One implementation, in `mumble-client`, of the three time rules a Mumble client needs, with the official
client's defaults: a 30 s window for TCP connect plus TLS handshake per resolved address, a 25 s bound on the
Mumble handshake, and a keep-alive ping every 5 s that declares the connection dead at the fifth tick with four
pings unanswered. Both consumers implement these rules today (`rumble` STEP 9.2, `librumble-bot` WP-B01); they
align afterwards, each in its own work package. The design and the evidence are in the plan
`porting/plans/WP-L03-connection-timeouts.md` (rev. 2) and its review; the owner decisions D-1..D-11 (all as
recommended) are in `porting/decisions/ADR-0050-connection-timeouts.md`. The compatibility bar: every change is
additive, and both consumers compile unchanged against the last commit.

## What changed

| Task | Change | Commit |
| --- | --- | --- |
| T1 | `connect` module: `Timeouts` (`connect`, `ping_interval`, `max_in_flight_pings`, optional `deadline`; `with_*`; `handshake_bound()`), `CONNECT_TIMEOUT`, `ConnectStage`, `ConnectError` (`stage()`, `is_timeout()`, `Display`, `source`); `ping::MAX_IN_FLIGHT_PINGS`; tokio `time` always on, dev `test-util` | `81ea4c1 feat(connect): add the connection time rules and their error type` |
| T2 | `ping::Liveness` (clock-free rule) and `ping::Tick` (exhaustive) | `d7fd2b9 feat(ping): add the dead-connection rule as a clock-free state machine` |
| T3 | `ping::KeepAlive` (interval, first tick after one interval, `MissedTickBehavior::Delay`, cancel-safe `tick()`) | `c2b24e9 feat(ping): add KeepAlive, the keep-alive timer of a connection` |
| T4 | `Connection::establish`, `EstablishError { TimedOut, Handshake }`, `From<EstablishError> for ConnectError` | `7a38581 feat(connection): bound the Mumble handshake with Connection::establish` |
| T5 | The self-signed TLS test server moved from `tls::tests` into `test_support` (with `rustls`) | `bef019f test(tls): share the self-signed TLS test server through test_support` |
| T5 | `connect::connect_address`, `connect::connect_host` (feature `rustls`, which now also enables `tokio/net`), over generic cores `dial_with`, `resolve_with`, `try_addresses` in `connect/dial.rs` | `4c60d2e feat(connect): connect to an address or a host under the connect window` |
| T6 | Module docs of `ping`, `handshake` and `Connection` (timeless; the `select!` example with `biased;`, `next_event` first), `send_ping` doc, README "Status" bullet | `c38e4b4 docs: describe the connection time rules the crate now offers` |
| T8 | `examples/l03_check.rs` (steps `live`, `dead`, `order`, `preauth`); not run, see below | `7655a5c feat(examples): add l03_check, a real-server check of the time rules` |
| T9 | This log | this commit |

### Breaking changes for consumers
None. `Event`, `HandshakeError`, `from_stream*`, `next_event` and every other existing item are unchanged;
`next_event` gained nothing and stays cancel-safe. `ConnectStage`, `ConnectError`, `EstablishError` and
`Timeouts` are `#[non_exhaustive]`; `Tick` is exhaustive on purpose (D-11). Neither consumer imports a glob
from `mumble_client`, so the new names cannot collide.

### Behaviour changes for consumers
None for existing items. The new timed items need a Tokio runtime with the time driver (`connect_*` also the
I/O driver); the existing API needs neither. Feature unification: both consumers already enable tokio `time`
and `net`, so their dependency graphs do not change (the bot's lock refresh in T7 removed nothing that WP-L03
brings; see below).

## Deviations from the plan

- **`time` and `test-util` arrive in T1, not T3.** `Timeouts::deadline` is a `tokio::time::Instant`, so T1
  needs `time`; the dev `test-util` came along in the same manifest edit.
- **`MAX_IN_FLIGHT_PINGS` arrives in T1, not T2,** because `Timeouts::default()` and `handshake_bound()` use it.
- **The zero-duration rule is split by module.** `zero_durations_are_one_millisecond` (in `connect`) checks
  `handshake_bound()` and the clamp; the `KeepAlive` half is `zero_ping_interval_ticks_every_millisecond`
  (`ping`) and the dial half `zero_connect_window_is_one_millisecond` (`connect::dial`, which also shows that a
  step ready on its first poll still succeeds).
- **Upper clamp.** Besides "zero is 1 ms", a duration longer than 30 years counts as 30 years. tokio's
  `Interval` (with `Delay`) and `Instant + Duration` panic on overflow, so `KeepAlive::new(Duration::MAX)` would
  otherwise panic at its first late tick. `handshake_bound()` itself still saturates as specified; only the
  instant arithmetic is clamped.
- **`after` of a TLS timeout.** `ConnectError::TimedOut { after }` is the time the stage was given *from the
  start of the stage*; TCP and TLS share one window, so for `TlsHandshake` it is the whole window from the start
  of the TCP connect (30 s by default), not what was left of it. Documented on the variant.
- **Small additions:** `ConnectError::is_timeout()`, `Display` for `ConnectStage` ("host name resolution",
  "TCP connect", "TLS handshake", "Mumble handshake"), `Hash` on `ConnectStage`, and the tests
  `with_methods_set_their_field`, `a_stage_end_is_cut_short_by_the_overall_deadline`, `stage_names_the_step`,
  `keepalive_declares_the_connection_dead_at_the_fifth_tick`, `the_last_error_is_returned_when_every_address_fails`,
  `an_invalid_server_name_fails_before_any_connection`.
- **`connect_address` folds `set_nodelay` into the TCP step:** the hook runs after `TCP_NODELAY` is set (or
  fails), i.e. still at TCP completion; a `set_nodelay` failure is `ConnectError::Tcp` with the hook called, as
  planned.
- **Address loop and the overall deadline.** A timeout that the overall deadline caused ends the loop at once;
  before each further address the loop also checks the deadline and returns the last error if it has passed.
- **T8** was not run (no Docker daemon), see below.

## Verification
All run at `7655a5c` with `CARGO_BUILD_JOBS=2` (rustc 1.97; MSRV 1.85 is enforced through clippy's
`incompatible_msrv`, which reads the workspace `rust-version`).

| Command | Result |
| --- | --- |
| `cargo test --workspace` | **281 passed** (baseline 247): `mumble-client` lib 266 (233 + 33), `mumble-crypto` 11, `mumble-proto` 3, doc-tests 1 (the new `ping` `select!` example, `no_run`, compiled) |
| `cargo test -p mumble-client --no-default-features --features legacy-udp` | 242 + 1 doc passed |
| `cargo test -p mumble-client --no-default-features` | 224 + 1 doc passed (the `connect_*` functions, their tests and the TLS fixture are absent) |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean (baseline clean) |
| `cargo clippy -p mumble-client --no-default-features --all-targets -- -D warnings`, same with `--features legacy-udp` | clean |
| `cargo fmt --check` | clean |
| `RUSTDOCFLAGS='-D warnings' cargo doc -p mumble-client --no-deps` (default and `--no-default-features`) | clean |

New tests (33): `connect` 7, `connect::dial` 13, `ping` 9 (4 `Liveness`, 5 `KeepAlive`), `connection` 4
(`establish_*`). Every row of plan §5.1 is covered. All timed tests run on Tokio's paused clock except the two
real-loopback tests (300 ms window). None can fail on the base commit: everything tested is new API; the
fail-before evidence of this work package is the consumers' tests below.

## Consumer checks (T7)
Scratch worktrees under the session scratchpad, an uncommitted `.cargo/config.toml` with
`[patch."https://github.com/Mello-Bot/librumble"] mumble-client = { path = ".../crates/mumble-client" }`, nothing
committed or pushed in either consumer; the worktrees and their `target/` were removed afterwards.

### librumble-bot (`origin/main` = `dbd1b79`, pins librumble `d0e8e59`)

| Step | Result |
| --- | --- |
| (a0) patch to the librumble base `9408eff` (same code as `1027aea`), `cargo update -p mumble-client`, `cargo check --workspace --all-targets`, `cargo test -p mumble-bot` | passed: **605 passed, 39 ignored** (conformance), 0 failed. The lock refresh is the pin move's own effect (DEP-01 and the other commits since `d0e8e59`: `protox` 0.9 → 0.10, `rustc_version`/`semver` removed) |
| (a) patch to WP-L03 (`c38e4b4`), lock refreshed, bot code unchanged: `cargo check --workspace --all-targets`, `cargo clippy --workspace --all-targets` (the bot's pedantic lint set), `cargo test -p mumble-bot` | passed: compiles and lints clean unchanged; **605 passed, 39 ignored**, 0 failed |
| (b) prototype alignment of plan §7.2, then `cargo clippy --workspace --all-targets` and `cargo test -p mumble-bot` | passed: **604 passed, 39 ignored**, 0 failed (one test moved to librumble, see below). `git diff --stat`: `connect.rs` and `actor/live.rs`, **2 files, +51 −73** (`Cargo.lock` aside) |

The prototype alignment, as §7.2 describes it:
- `dial` keeps its signature apart from a new `timeout` argument and calls
  `connect_address(address, name, tls, &lib::Timeouts::default().with_connect(timeout), move || mark.connected())`;
  the library's `ConnectError` maps `TimedOut` → `Timeout`, `Tcp`/`Tls` → `Tcp`/`Tls` (`Arc`-wrapped), anything
  else → `Tcp`. `try_addresses` with its outer `timeout(per_address, …)` and the `per_address` argument is
  unchanged.
- `DEFAULT_MAX_IN_FLIGHT_PINGS` and `handshake_bound` removed; a `library_timeouts(&config::Timeouts)` helper
  builds the library's `Timeouts`. `establish_with` sets `deadline = now + handshake_bound()`, passes it as
  `Timeouts::deadline` to `Connection::establish` and keeps the `ServerConfig` wait under the same deadline.
  `EstablishError::TimedOut` → `Timeout`; `Handshake(Rejected)` → `Rejected`; `Handshake(Message)` →
  `Handshake(text)`; the `#[non_exhaustive]` rest → `Handshake(text)`.
- `Live`: `unanswered` and the raw `Interval` replaced by a `ping::KeepAlive`; the `select!` arm yields the
  `Tick`; `Tick::Dead { unanswered }` → `Teardown(LivenessTimeout)` with the same `warn!`; `on_pong` calls
  `keepalive.on_pong()`. Barrier pings stay uncounted. `Actor::keepalive` lost its use of `self`, so the bot's
  pedantic `clippy::unused_self` asks for an associated function (done in the prototype).
- The tests named in §7.2 pass unchanged (checked one by one):
  `blackholed_first_address_falls_back_to_next_after_connect_timeout`,
  `the_attempt_timeout_does_not_include_the_wait_for_the_budget`, `a_silent_server_hits_the_handshake_bound`,
  `four_unanswered_keepalives_disconnect_at_fifth_tick`, `keepalive_every_five_seconds`,
  `barrier_pings_do_not_count_towards_liveness`. Deleted: `handshake_bound_is_ping_interval_times_in_flight_plus_one`
  (covered by librumble's `handshake_bound_is_interval_times_in_flight_plus_one`).

No API change was needed: the library API is fixed as committed.

### rumble (`origin/main` = `ebde9d7`, pins librumble `188f1da`)

`cargo check -p rumble --all-targets` against WP-L03 at `c38e4b4` (the later example commit adds no library code), `CARGO_TARGET_DIR` shared with
another agent, after `cargo update -p mumble-client`: **passed, no warnings**. rumble was not aligned (a later
STEP). Free disk before the check: 42 GB.

## Real-Murmur check (T8)
**Not run.** `docker` is installed but `docker info` reports no daemon (`/var/run/docker.sock` missing), and no
container runtime was started or installed. To run it where Docker works (image of WP-L02 T6,
`mumblevoip/mumble-server:v1.5.939-0` by digest, bound to `127.0.0.1`, `MUMBLE_CONFIG_AUTOBAN_ATTEMPTS=0`):

```sh
MUMBLE_TEST_HOST=127.0.0.1 cargo run -p mumble-client --example l03_check -- live     # step 1, 30 s
MUMBLE_TEST_HOST=127.0.0.1 cargo run -p mumble-client --example l03_check -- dead     # step 2: docker pause while it runs
MUMBLE_TEST_HOST=127.0.0.1 cargo run -p mumble-client --example l03_check -- order    # step 3
MUMBLE_TEST_HOST=127.0.0.1 cargo run -p mumble-client --example l03_check -- preauth  # step 3b
```

Step 2 prints the time of every pong and tick and the time from the last pong to `Tick::Dead` (expected about
25 s, minus one round trip; 20-25 s after the pause, which the operator notes). Remove the container and the image
afterwards.

## Follow-ups
- **T8**: run the four steps above where a Docker daemon is available and record them here. Until then the
  ordering argument of plan §2.1 (no pong before `ServerSync`) rests on the upstream sources only.
- **rumble (its next pin move, plan §7.1)**: move the pin to this work package's last commit; replace
  `CONNECT_TIMEOUT`, `MAX_IN_FLIGHT_TCP_PINGS`, the three `timeout_at` wrappers, `TcpStream::connect`/`set_nodelay`/
  `peer_addr` and the ping counter by `connect_host` (with `Timeouts::default().with_deadline(now + 30 s)`, which
  keeps the 30 s promise and the stage in the message), `Connection::establish` and a `KeepAlive` in a `biased;`
  `select!`; map `ConnectError::TimedOut { stage, after, .. }` to the existing text; assert against
  `ping::MAX_IN_FLIGHT_PINGS` in `drive_connection_disconnects_when_tcp_pings_go_unanswered`; correct
  STEP 9.2 §3 ("covers the TCP connect only": upstream's timer covers TCP and TLS). Behaviour change for users:
  missed keep-alive ticks are delayed instead of burst, and with the deadline the next address is tried after a
  timeout too while the 30 s last.
- **librumble-bot (only when the owner says so, plan §7.2)**: the scratch alignment above (2 files, +51 −73)
  passes the bot's suite; its public API stays unchanged. Note when doing it: `EstablishError` is
  `#[non_exhaustive]` (a `_` arm is required), and `clippy::unused_self` fires on `Actor::keepalive`.
- **librumble-bot, next WP (review m-8)**: the budget module doc (`bot/src/budget.rs:8-13`) says the server's
  accept "is never later than" the TCP completion. For a completed connect Murmur dates its count slightly
  **after** that moment (final ACK, then the queued `newClient`); the 10 s margin of the 130 s window absorbs it.
  The wording should say so; the behaviour needs no change. The comment on `mark.connected()` in `dial` repeats
  the same claim.
