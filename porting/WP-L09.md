# WP-L09: reading comments, avatars and descriptions

## Status
Done. Additive: no existing item changed.

## Goal
rumble needs avatars and comments that the server sends only on request (rumble `planning/WP-R05-seeing-people-and-channels.md`).
librumble-bot already tells an announced hash, whole content and the answer to a request apart. The owner chose on
2026-12-21 to write that rule once, here (follow-up F-R1-A2).

## What changed
- New module `mumble_client::blob`: `BlobUpdate` says what a `UserState` or `ChannelState` means for one field (unchanged,
  cleared, inline, announced, answer), given whether a hash was known before (`BlobKnown`). `BLOB_INLINE_LIMIT` is
  Murmur's 128.
- The rule is the bot's `merge_blob`. One corner differs: when a message carries both a hash and content, which Murmur
  never sends, the hash wins and the content is ignored.

## Keeping content is not librumble's
The library reads messages and stores nothing. librumble-bot keeps content in memory and, with `with_blob_dir`, on disk;
near uses the disk store (checked on near `3c52d960`, `crates/near-mumble/src/config.rs`). rumble keeps it in memory only.
The borrowed values fit both.

## The bot
Aligned in its WP-B08, together with this change. Its public `BlobField` and `BlobHash` stay its own (ADR-0014).
