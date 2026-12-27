# WP-L14: lost voice packets

## Status
Done. One field is new in an exhaustive enum: `DecodedVoice::Audio::concealed_len`. Patterns with `..` are not affected.

## Goal
Use what Opus offers against lost packets, without waiting for anything and without a change that the official client would notice.
Decided with the owner on 2026-12-27.

## What changed
- **Receiving**, `VoiceSession::set_loss_concealment(LossConcealment::On)`: decoding a packet first fills in the ones missing right before
  it, up to 120 ms. libopus recovers the last of them from the copy in the packet, if there is one, and makes up the rest.
  `VoiceSession::conceal_into` continues a voice when there is no next packet to decode yet. What it made up stands for lost
  packets: the next one does not fill in the same time again. The official client makes up lost packets
  too (`AudioOutputSpeech.cpp`), but does not use the copies.
- **Sending**, `Encoder::set_inband_fec`, `Encoder::set_expected_packet_loss` and `VoiceSession::set_encoder_loss_protection`: each packet
  also carries a small copy of the one before it.
- Both are off unless asked for.

## Measured
libopus 1.6.1. Five recordings of speech, 40 kb/s, 20 ms, packets lost at random, PESQ (up to about 4.6; only the differences count):

| | Nothing lost | 3 % | 10 % |
| --- | --- | --- | --- |
| Silence | 4.50 | 3.03 | 1.77 |
| Made up | 4.50 | 3.51 | 2.43 |
| Copies, expected loss 5 % | 4.48 | 4.30 | 4.07 |

- There are no copies with `Preset::LowDelay` and at 16 kb/s with 60 ms.
- libopus 1.4 decodes the packets with copies as before.
- **Music** (three stereo recordings, constant 57 and 81 kb/s): copies make it worse, a little at 5 % and much at 10 %, where libopus leaves its
  music mode. The expected loss alone costs almost nothing and helps a little.
- Not used: concealment with a neural network (a little better, 4.5 MB more), and DRED (worse than now when nothing is lost).

## The bot
It sends music: no copies, but the expected loss. It does not decode what it receives, so it fills in nothing.
