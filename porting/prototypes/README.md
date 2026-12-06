# Throwaway alignment prototypes

Diffs against `librumble-bot` main, tried while implementing a librumble work package to prove the library API
fits. They are references, not patches to apply: the bot's own work packages supersede them.

- `WP-L04-librumble-bot-alignment.diff`: superseded by librumble-bot WP-B03.
- `WP-L05-librumble-bot-alignment.diff`: superseded by librumble-bot WP-B04. Do not reuse as is:
  - it forwards every TCP pong (including command-barrier pongs) to the voice task through its 16-slot
    command channel, which can saturate it; feed only keep-alive pongs to `TransportPolicy`;
  - it predates WP-B03 and reverts to the allocating `encode_ping`/`decode_packet_raw`;
  - its conformance classifier's "< 20 s" cut does not match the rule (a relay outage falls back between 15 s
    and 30 s).
