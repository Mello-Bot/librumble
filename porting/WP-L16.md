# WP-L16: positions in voice packets

## Status
Done. For positional audio in `rumble` (its `planning/WP-R27-positional-audio.md`), decided with the owner on 2026-12-28.

## What changed
- **Receiving:** the `Audio` variants of `RawVoiceEvent`, `RawVoiceEventRef`, `VoiceEvent` and `DecodedVoice` have a new field
  `position: Option<[f32; 3]>`. It is there only when the packet has exactly three finite numbers that are not all 0. All 0 is what Mumble
  Link uses for "no position"; the official client also moves a player who is exactly there by a hair.
- **Sending:** `VoiceSession::set_position` sets the position of every following frame, or none. It makes a packet 14 bytes larger: at most
  1002 of the 1024 bytes a server accepts.
- Neither direction allocates (`tests/alloc_free_voice.rs`).
- Not read: positions in the format of servers before 1.5. This library does not send voice in that format either.

The four enums are exhaustive on purpose, so a pattern that names every field needs `position` too. Patterns with `..` are not affected.

## The context
A server passes a position on only between users whose `UserState.plugin_context` is the same, byte by byte, and two empty contexts are the
same. So whoever sends a position sends a context first. The library does not check it: the context is a message of the control channel.

## The bot
It sends music and has no position: nothing to align. Its patterns on these enums are to be checked when it moves its pin.
