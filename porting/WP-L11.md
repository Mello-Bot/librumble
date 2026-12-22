# WP-L11: the volume adjustment of received audio

## Status
Done. **Breaking**: the `Audio` variants have a new field, and `DecodedVoice` and `RawVoiceEventRef` lose `Eq`, because the
field is an `f32`.

## Goal
A user can set a volume for each channel they listen to. From Mumble 1.5 the server sends it with the audio
(`Audio.volume_adjustment`) and the client applies it. The library read the field and dropped it. rumble needs it (rumble
`planning/WP-R09-listening-and-volume.md`, accepted by the owner on 2026-12-22).

## What changed
- `VoiceEvent`, `DecodedVoice`, `RawVoiceEvent` and `RawVoiceEventRef`: `Audio` has `volume_adjustment`, a factor.
  - 1.0 when the packet has none, as upstream reads a 0, and for the format before Mumble 1.5, which cannot carry it.
  - 1.0 also for a negative, infinite or NaN value, so a consumer can multiply by it.
- The library does not apply it to the PCM, and does not limit it. The volume belongs to the playback, and the raw events
  carry Opus, where it could not be applied.

## The bot
Aligned in its WP-B10, together with this change.
