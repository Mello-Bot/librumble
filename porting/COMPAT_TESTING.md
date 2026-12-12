# Compatibility testing against a real Mumble server

> Names used below that WP-L07 removed: `handshake::perform_handshake` (use `Connection::from_stream`) and
> `udp::UdpFallbackPolicy` (use `transport::TransportPolicy`). The phase records keep the names of their time.

## Status
**Phase 1 done and verified live (2026-07-25).** `crates/mumble-client/examples/live_compat.rs`
exists and has been run successfully against a real Mumble 1.5 test server: TLS handshake completed
against its self-signed-to-us certificate (847-byte leaf DER), then `handshake::perform_handshake`
completed a full real round trip — see "Phase 1 result" below for the captured output. This is live
proof STEPs 2-5's wire framing/handshake/TLS interoperate with an actual, unmodified Mumble server, not
just our own round-trip tests. Phases 2-4 (UDP/crypto/Opus/final-API rebuild) remain unbuilt, gated on
STEP_6 onward landing first — see "Plan for the actual test client" below.

## Why this file exists
`libmumble/porting/PORTING.md` (the read-only master spec — see STEP_1.md's "Master spec" note, this
repo does not own that file and must not modify it) already plans a real-server interop check as part
of its own roadmap: §12 step 9 ("Conformance examples / tests... against a real Mumble server") and
§14's overall acceptance criteria ("the ported client can complete the full handshake... against at
least one real, unmodified Mumble server"). This file records concrete, session-specific details for
that effort — a reference implementation to compare against and an actual test server to point at —
that don't belong in the (not-owned, read-only) master document. Once a real Rust test client exists,
treat this as a living companion to whatever `STEP_9.md` (or earlier ad-hoc compat-testing) ends up
being.

## Reference implementation: `pymumble-typed`
Location: a local checkout of `pymumble-typed` (a sibling repository, not part of this one) — a Python implementation of the Mumble client
protocol (not owned by `librumble`; treat as read-only reference, same as `mumble`/`libmumble`).

- Test client: its bundled test script. Useful for two things: (a) it's runnable against a real server and
  produces logs (`tests/out.txt` has a captured real handshake — see below), (b) its
  `Mumble(...)` constructor shows real connection parameters (host, port 64738 default, cert/key
  files, password, `stereo`, `db_path`, etc.).
- **Do not copy its behavior wholesale.** That script moves a real user (`nico9889`) into its own
  channel via `user.channel().move_in(...)` and has a commented-out `channels.new_channel(...)` call —
  exactly the kind of state-modifying action our own test client must never do (see "Constraints"
  below). It's a bot-support test script, not a template.
- **Philosophy divergence — do not port this part.** Per the user's explicit direction: unlike the
  original C++ `libmumble`/upstream Mumble client, which sends control-channel packets
  fire-and-forget, `pymumble-typed` was rewritten to *heuristically* detect when a packet's effect
  landed (e.g. the script's `move_future.add_done_callback(...)`, `get_description()` returning a
  `Future` resolved once the corresponding state update arrives) — useful for bot-building (its actual
  purpose, per its own README: "the main purpose of this library is to work as a base for Mello... a
  private bot"), but bot-building is explicitly **out of scope** for this porting effort
  (`libmumble/porting/PORTING.md` §1 scopes this to a GUI-client-embeddable library). `librumble`
  must keep following upstream `libmumble`'s original fire-and-forget philosophy (already reflected
  in `handshake.rs`/`ping.rs`'s design — no request/response future-matching machinery). Use
  `pymumble-typed` for wire-format/sequencing comparison only, never as an API/behavior model.
- **Captured real handshake** (`tests/out.txt`, timestamped 2026-06-13, against the live test server):
  confirms the observed server reply order is `Version → CryptSetup → CodecVersion → ChannelState
  (×N) → PermissionQuery → UserState (×N)`, consistent with — and a useful concrete instance of —
  PORTING.md §6.1 point 3's "CryptSetup, ChannelState×N, UserState×N, ServerSync" description
  (`CodecVersion`/`PermissionQuery` interleave in the middle; §6.1 already documents this whole block
  as "loosely coupled," not a strictly fixed order). Worth re-diffing a fresh capture once
  `librumble`'s own test client can produce equivalent logs.

## Real test server
- **Host:** a real Mumble 1.5 test server, supplied at run time through `MUMBLE_TEST_HOST` (not recorded in this repository).
- Port: 64738 (Mumble's standard port; `pymumble_typed.mumble.Mumble.__init__`'s default, and what
  that script implicitly uses).
- Auth: a server password. **Not recorded here** — supply it at run time through `MUMBLE_TEST_PASSWORD`
  (or a local, gitignored config file, never committed).
  Username used by the existing Python test client is `"TestBot"`; **use a different username for
  `librumble`'s own test client** (e.g. `"librumble-test"`) to avoid session collisions if both ever
  run concurrently against the same server.

## Constraints for any `librumble` test client against this server
Explicit, non-negotiable per the user:
- **Must never modify server-visible user or channel state.** No channel create/remove/rename, no
  moving any user (including itself) between channels beyond whatever the server does automatically
  on join, no mute/deafen/kick/ban, no ACL/permission changes, no user comment/texture changes.
- **Allowed:** `TextMessage` (send/receive), `Ping` (TCP and, once STEP 5 lands, UDP), audio packets
  (send/receive, once STEP 5/6/7 land), `RequestBlob` (`BlobRequest` — fetching user comments/textures
  and channel descriptions is read-only and explicitly fine), and generally anything read-only
  (observing `ChannelState`/`UserState`/`ServerSync`/etc. as they arrive).
- When in doubt about whether an action is read-only, don't send it without checking first.

## Blocking prerequisite: TLS (STEP 4) — CLEARED
The live test server, like any real Mumble server, requires the TLS handshake (PORTING.md §6.1 point 1: "TCP
connect + TLS handshake") to happen *before* `Version`/`Authenticate` are sent. `mumble-client::tls`
(STEP_4, `rustls` backend, accept-any-certificate verifier per §8) now exists, and
`handshake::perform_handshake` (STEP 3) — which deliberately operates over generic
`AsyncRead + AsyncWrite` rather than a concrete `TcpStream` (STEP_3.md's DEV-8) specifically so it could
be built and tested before TLS existed — has been proven to run unchanged over a `tls::connect()`-
produced `TlsStream` in STEP_4's own test suite (in-process, not yet against a real server). A real
connection to the live test server still requires the actual `tokio::net::TcpStream` plumbing + the example
binary described below, which has not been written yet.

## Phase 1 result (2026-07-25, live run against the live test server)
Ran via `MUMBLE_TEST_PASSWORD=... cargo run -p mumble-client --example live_compat` (password supplied at
run time, never written into this repo). Username
`librumble-test`, distinct from the Python client's `TestBot`. Only `Version` and `Authenticate` were
sent — both required just to complete the handshake, nothing else — and the connection was then
dropped; no channel/user state was modified. Captured output:

```
connecting to <test-host>:64738 as "librumble-test" ...
TLS handshake (accept-any-certificate verifier, PORTING.md §8) ...
server presented 1 certificate(s); leaf is 847 bytes (DER)
sending Version + Authenticate, waiting for ServerSync ...
handshake complete:
  session:        12
  max_bandwidth:  Some(558000)
  welcome_text:   Some("<br />Benvenuto nel server <b>Mumble</b> dei FrostGlitches!.<br />Non rompere le palle. Grazie!<br />")
  permissions:    Some(134217728)
  crypt_setup:    true
  channel_states: 14 seen before ServerSync
  user_states:    4 seen before ServerSync
read-only check complete -- no user/channel state was modified. Disconnecting.
```

Confirms: the server accepted our TLS connection without us presenting a client certificate (matching
§8's analysis of `SSL_VERIFY_PEER | SSL_VERIFY_CLIENT_ONCE` — requested, not required); `CryptSetup`
arrived (not yet consumed — that's STEP 6); 14 channels and 4 users synced before `ServerSync`, in line
with `pymumble-typed`'s own `out.txt` capture's shape (§"Reference implementation" above). Re-run this
example after each significant later step lands, per the user's standing "keep it maintained" instruction.

## Plan for the actual test client
Per the user: build a `librumble` test client once the library "contains enough elements," and **keep
it maintained as the library evolves** (a living example/binary, re-run manually against
the live test server after significant steps land — not part of `cargo test`, since it needs network access,
a real external server, and a human judging the output, same reasoning as PORTING.md §14's
interoperability criterion).

Suggested incremental shape (adjust as steps actually land):
1. **DONE.** Minimal connectivity check — TLS connect, run `handshake::perform_handshake` with the
   `librumble-test` identity, print the resulting `HandshakeOutcome`, then cleanly disconnect. See
   "Phase 1 result" above for the captured live output.
2. **Unblocked (STEP 5 is DONE) but not yet built.** Extend to send/receive `Ping` over UDP with
   TCP-tunnel fallback (`udp::UdpFallbackPolicy`, `udp::{encode,decode}`), and issue a `RequestBlob`
   for a known user/channel (comparing against what `pymumble-typed`'s `BlobDB` observed in
   `out.txt`, if still relevant). Not done alongside phase 1 because the user's request that triggered
   phase 1 was scoped to "test against the live test server as previously planned" — phase 1 specifically —
   not an instruction to jump ahead; revisit explicitly when asked.
3. **After STEP 6/7 (crypto/Opus):** send/receive an actual audio packet round-trip.
4. **After STEP 8 (client API surface):** rebuild the test client on top of the finalized public API
   instead of calling internal-ish module functions directly, folding it into (or replacing) what
   PORTING.md §12 step 9 calls for.

Where it lives: `crates/mumble-client/examples/live_compat.rs` (a Cargo example — not a `#[test]`,
so it never runs under `cargo test --workspace`, and won't accidentally end up in any CI that gets set
up later). Connection details (host, port, username, password) are read from environment variables
(`MUMBLE_TEST_HOST`/`MUMBLE_TEST_PORT`/`MUMBLE_TEST_USERNAME`/`MUMBLE_TEST_PASSWORD`) — never hard-coded into the
example source; the password itself is never written anywhere in this repo, only supplied at run time.
