# ADR-0063: librumble — review fixes, wave 2 (WP-L07): one breaking release

**Status:** Accepted
**Date:** 2026-12-12
**Deciders:** Project owner
**Plan:** `porting/plans/WP-L07-review-fixes-wave-2.md` (rev. 2), review `WP-L07-review-fixes-wave-2.review.md`

## Context

Wave 1 (ADR-0058) kept every public signature. Wave 2 makes every breaking change the Rust review of 2026-12-11 and the
register deferred, in one release, so that the consumers (`librumble-bot`, then `near` and `rumble`) move their pins
once: secrets in types that wipe themselves, a bounded handshake, error enums that can grow, a public API without
rough edges or parallel and dead surface, and own types where a generated type carries secrets or needs
interpretation. The plan was reviewed adversarially (17 findings, all adopted in rev. 2). The owner answered its
decisions on 2026-12-12: all as recommended in rev. 2, with the additions marked below.

## Decision

- **D-1 (A) Scope:** everything in the plan's section 1 "In scope", nothing from section 10.2.
- **D-2 (A) Generated types in the public API:** own types only where a value received by a client carries a secret
  or needs interpretation (`SecretCryptSetup`, `Reject`); the rest stays prost by a written rule, with the written
  exception of a decoded `Authenticate` (register row F-L07-1). Rejected: (A2) a public `SecretAuthenticate`; (B) own
  types for the whole catalog; (C) `Drop` on the prost `CryptSetup`.
- **D-3 (A) Username:** a plain `String` in `Credentials`.
- **D-4 (A) Handshake limits, with the owner's figures:** 65,536 distinct channels, 65,536 distinct users and 16 MiB of
  estimated decoded state. Rejected: 8 MiB, wire bytes, no default.
- **D-5 (A) Exhaustiveness:** errors and kinds `#[non_exhaustive]`; protocol catalogs, voice events and transport
  changes exhaustive with a rustdoc line; one `compile_fail,E0004` doc test per enum.
- **D-6 (B) Datagram limit before decryption:** 1028 bytes (`MAX_DATAGRAM_LEN`), the largest datagram a conforming
  Murmur sends; a deliberate deviation from the official client's 1024. Larger datagrams are dropped before decryption.
- **D-7 (A) `ServerSync` without session:** an error (`HandshakeError::MissingSession`); `Some(0)` stays valid.
- **D-8 (A) `HandshakeOutcome`:** `#[non_exhaustive]`.
- **D-9 (A) Prost `CryptSetup`:** stays `Zeroize`-only (no `Drop`).
- **D-10 (A) Version tags:** the owner places them on the current heads of `main` (librumble `v1.1.83` at `073fd70`);
  the tag push is blocked in the agent environment, so agents create no tag. The manifests' `0.1.0` stays.
- **D-11 (A) Exact-read frame functions:** kept, documented for peers, servers and fakes, and as not wiping.
- **D-12 (A) `mumble-server`:** the `server` feature of `mumble-client` is dropped; the empty crate stays a reserved
  workspace member.
- **D-13 (A) One implementer, tasks in order.**
- **D-14 (A) `PermissionDenied` typed kinds:** not in this wave.
- **D-15 (A) Lints and comments (F-R1-8, F-R1-13):** not in this wave.
- **D-16 (A) Comparing `SecretCryptSetup` values:** a plain comparison (the derived one of `Zeroizing`), documented as
  not constant-time; no `subtle` in `mumble-client`.

## Dependencies

None added. `zeroize` and `bytes` are already direct dependencies of `mumble-client` (ADR-0058 D-10); the features
`openssl` and `server` and the dependency edge to `mumble-server` are removed.

## Consequences

- Every consumer adapts once (`porting/MIGRATION-L07.md`); WP-B06 first, then near through the bot, and rumble.
- Handshake memory before `ServerSync` is bounded; key material read from the wire is wiped except for the residuals
  of register row F-L07-2.
- Behaviour changes without a signature change: see the plan's section 4.
