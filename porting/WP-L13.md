# WP-L13: received voice without phase inversion

## Status
Done. Not breaking.

## Goal
`rumble` starts to play received voice in stereo. For the echo canceller and for loudspeakers with one channel it adds the two
channels up. libopus may invert the phase of some bands in one of the channels (intensity stereo), and what is inverted cancels out
in the sum: in measurements with synthetic signals up to 4 dB in single bands above 8 kHz.

## What changed
- The decoders that a `VoiceSession` keeps for the senders have `PhaseInversion::Disabled`, as the official client
  (`AudioOutputSpeech.cpp`, "for better mono downmix"). For mono, the default layout, nothing changes: libopus never inverts there.
- `Decoder::new` keeps libopus's default for whoever uses it alone.

## The bot
Nothing to align: it hands received voice over undecoded (`decode_packet_raw_ref`). It gets the change whenever it moves its `rev`.
