# WP-L08: a shared permission type

## Status
Done. Additive: no existing item changed.

## Goal
rumble needs the permissions a server grants, to show only the menu entries that can work (rumble
`planning/WP-R04-parity-waves.md`, wave 1). librumble-bot already has the type. The owner chose on 2026-12-21 to keep one
list of the bits here, taken from the bot's; the bot switches to it when the owner says so.

## What changed
- New module `mumble_client::permissions` with `Permissions`, a newtype over the wire bits: the constants of upstream's
  `ChanACL::Perm` (`src/ACL.h`), `from_bits`, `bits`, `contains`, `is_empty`, `|` and `|=`. Same names and tests as
  `mumble-bot/src/ids.rs`.
- Unknown bits are kept, so a newer server's permissions survive a round trip.

## Not included
- What a permission allows (for example that `WRITE` implies most others) is the server's rule and each client's use of
  it. It stays with the consumers until two of them need the same thing.
- `ServerSync.permissions` is a `uint64` on the wire and stays so in `HandshakeOutcome`; the bits in use fit in 32.

## The bot
Aligned in its WP-B07 (2026-12-21). It takes the values from here but keeps its own type: its ADR-0014 allows no librumble
type in its public API, and its type also has a `Display` with the names of the permissions. The re-export first proposed
here did not take either into account.
