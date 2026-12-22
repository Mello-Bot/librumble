# WP-L10: server ping, retry delays, token update

## Status
Done. Additive: no existing item changed.

## Goal
Three things rumble needs for connecting (rumble `planning/WP-R08-connecting.md`). The owner accepted that plan on 2026-12-22.

## What changed
- **`mumble_client::server_ping`**: asks a server for its version, users, limits and latency without logging in. It writes the
  request in the form before Mumble 1.5 and in the present one, and reads both answers. It opens no socket. The tests hold two
  answers recorded from the official server 1.5.517.
- **`mumble_client::backoff`**: the delays before connecting again, taken from librumble-bot with their tests. The defaults
  are the bot's (1 second, doubling up to 60, partly random, starting over after 60 seconds connected). A test shows that
  they stay below Murmur's ban of more than 10 connections in 120 seconds.
- **`RejectKind::is_configuration`**: which refusals waiting cannot change, also taken from the bot.
- **`Connection::send_access_tokens`**, also on `ConnectionWriter`: replaces the access tokens while connected.
  `send_raw` could send the same message, but it would leave the tokens in a buffer that is reused and never wiped. The frame has
  its own buffer, wiped once written, and keeps the promise that a cancelled send never tears the stream.

## Not included
- Whether to retry, and what to do after a kick: the policy stays with each consumer.
- The budget of connections per address: the bot's `budget.rs` serves many bots in one process. rumble has one connection.

## The bot
Aligned in its WP-B09, together with this change. Its `ReconnectPolicy` and its own `RejectKind` stay its public API (ADR-0014).
