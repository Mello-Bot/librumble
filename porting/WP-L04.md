# WP-L04: allocation-free voice hot path

## Status
Draft (T1). Completed at T10.

## Baseline (T1, base code `7f45e13` = `main` `7416705` + plan)

Measured by `tests/alloc_free_voice.rs` (`baseline_counts_of_the_allocating_api`,
`baseline_counts_of_the_legacy_decoders`), 50 measured calls each after a warm-up, every call
exactly the count below. Every value equals the prediction of plan §2.5; §2 needed no correction.

| Call (one packet) | Allocations |
| --- | --- |
| `encode_audio_frame` | 3 |
| `encode_ping` | 2 |
| `decode_packet`, audio | 4 |
| `decode_packet`, audio with 3 positional floats | 5 |
| `decode_packet_raw`, audio | 3 |
| `decode_packet`, ping | 1 |
| `decode_packet`, tag failure | 1 |
| `decode_packet`, duplicate / too short | 0 |
| `decode_tunnel_packet_raw`, audio | 2 |
| `decode_tunnel_packet`, audio | 3 |
| `decode_packet`, legacy Opus | 4 |
| `decode_packet_raw`, legacy Opus | 3 |
| `decode_packet`, legacy CELT | 1 |
| `VoiceCryptState::encrypt` / `decrypt` | 1 / 1 |

Base benchmark (`cargo run --release -p mumble-client --example l04_bench`, 100 000 packets, median of 5).
