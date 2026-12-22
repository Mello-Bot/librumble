# WP-L12: no channel passwords in debug text

## Status
Done. Not breaking.

## Goal
The password of a channel is a rule for the group `#password` in an `ACL` message. The `Debug` of `Message` printed it, although it
hides the password and the tokens of `Authenticate`. Found while planning rumble's `planning/WP-R13-access-rules.md` (accepted by
the owner on 2026-12-22).

## What changed
- `Debug` of `Message::Acl` shows `#<redacted>` instead of an access token, with whatever other prefixes it has. The other rules are
  shown as before.
- The generated `mumble_proto::tcp::Acl` still prints everything: whoever logs it alone has to hide the tokens.

## The bot
Moves its `rev` in its WP-B13, together with this change.
