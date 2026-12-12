//! Which transport outgoing voice uses: UDP or the TCP tunnel (WP-L05, ADR-0052).
//!
//! [`TransportPolicy`] is the official client's rule, without I/O and without a clock of its own: the caller
//! asks it at every keep-alive tick which pings to send ([`TransportPolicy::ping_plan`]), tells it about each
//! UDP ping it attempted ([`TransportPolicy::on_udp_ping_sent`]), feeds it every TCP `Ping` the server sends
//! back ([`TransportPolicy::observe`]) and routes each outgoing voice packet per [`TransportPolicy::route`].
//! The library opens no socket, runs no timer and persists nothing.
//!
//! # The rule
//!
//! - A connection starts on UDP, unless the server is remembered as having no working UDP (the hint the
//!   consumer stored from [`TransportChange::memory_update`]) or the user forced TCP.
//! - Every keep-alive tick sends a UDP ping, also while voice is on the tunnel, so that voice can return; under
//!   [`TransportMode::ForceTcp`] none is sent.
//! - Both sides count the datagrams that decrypt, pings included: the server reports its count of ours in
//!   each TCP `Ping` reply (`good`), and [`VoiceCryptState::good`] is ours of the server's. At each reply, a
//!   direction whose count has not risen for more than [`UDP_LOSS_AFTER`] while at least [`UDP_LOSS_PINGS`]
//!   UDP pings were attempted has failed: voice falls back to the tunnel ([`TransportChange::FellBack`], with
//!   the failed direction as [`FallbackCause`]).
//! - On the fallback, voice returns to UDP once both directions counted [`UDP_RECOVERY_PACKETS`] good
//!   datagrams ([`TransportChange::Recovered`]).
//! - The server is marked only when a direction never worked in the connection (as upstream); a break after
//!   UDP had worked both ways falls back without marking it. A return clears the mark.
//! - While voice is on the tunnel, [`PingPlan::tunnel`] also asks for a plaintext ping through the tunnel at
//!   every tick, and at once on each move to it. It is for clients that **receive** voice; a client that does
//!   not play incoming voice (a bot that only sends) should ignore it. The official client does not send it:
//!   see [`PingPlan::tunnel`] for why librumble differs (ADR-0052 D-10, as amended).
//!
//! Compared with the official client (`ServerHandler.cpp`, `mumble@ca092bfa`): the same result at the start
//! of a connection and for a remembered server (which returns to UDP as before upstream PR #7302); a break in
//! the middle of a connection is detected too (20-30 s after it), which upstream never does; a stall, a
//! suspend or a session that cannot send pings never causes a fallback.
//!
//! # Example
//!
//! One `select!` loop per connection, next to [`KeepAlive`](crate::ping::KeepAlive) (see the
//! [`ping`](crate::ping) module). The UDP ping goes just before the TCP ping of the same tick, so the reply
//! usually counts it. The resync rule ([`ResyncRule`](crate::voice::ResyncRule)) sits on the UDP receive path.
//!
//! ```no_run
//! use bytes::BytesMut;
//! use mumble_client::connect::Timeouts;
//! use mumble_client::connection::{Connection, Event};
//! use mumble_client::message::Message;
//! use mumble_client::ping::{KeepAlive, PingStats, Tick};
//! use mumble_client::tcp::MessageType;
//! use mumble_client::transport::{TransportMode, TransportPolicy};
//! use mumble_client::voice::{build_resync_request, ResyncRule, VoiceSession, VoiceSessionError, WireFormat};
//! use mumble_client::voice_crypto::DecryptError;
//! use tokio::io::{AsyncRead, AsyncWrite};
//! use tokio::net::UdpSocket;
//! use tokio::time::Instant;
//!
//! async fn run<S: AsyncRead + AsyncWrite + Unpin>(
//!     mut connection: Connection<S>,
//!     mut session: VoiceSession,
//!     udp: UdpSocket,
//!     udp_known_broken: bool,
//! ) -> Result<(), Box<dyn std::error::Error>> {
//!     let mut keepalive = KeepAlive::new(&Timeouts::default());
//!     let mut policy = TransportPolicy::new(TransportMode::Auto, udp_known_broken, Instant::now());
//!     let mut resync = ResyncRule::new(Instant::now());
//!     let (mut out, mut datagram, mut pcm) = (BytesMut::with_capacity(1024), vec![0u8; 2048], Vec::new());
//!     let mut timestamp = 0u64;
//!     loop {
//!         tokio::select! {
//!             biased;
//!             event = connection.next_event() => match event? {
//!                 Event::Message(message) => {
//!                     keepalive.observe(&message);
//!                     if let Some(change) = policy.observe(&message, session.crypt_state(), Instant::now()) {
//!                         // Store `change.memory_update()` for this server, show `policy.state()`, and on a
//!                         // fallback send one tunnelled ping now.
//!                         let _ = (change.memory_update(), policy.state());
//!                         out.clear();
//!                         if policy.ping_plan().tunnel && session.encode_tunnel_ping_into(timestamp, &mut out).is_ok() {
//!                             connection.send_udp_tunnel(&out).await?;
//!                         }
//!                     }
//!                     if let Message::UdpTunnel(payload) = &*message {
//!                         pcm.clear();
//!                         let _ = session.decode_tunnel_packet_into(payload, &mut pcm);
//!                     }
//!                 }
//!                 Event::Closed => return Ok(()),
//!             },
//!             received = udp.recv(&mut datagram) => {
//!                 let len = received?;
//!                 pcm.clear();
//!                 match session.decode_packet_into(&datagram[..len], &mut pcm) {
//!                     Err(VoiceSessionError::Decrypt(DecryptError::Rejected)) => {
//!                         if resync.on_decrypt_failure(Instant::now()) {
//!                             connection.send_raw(MessageType::CryptSetup, &build_resync_request()).await?;
//!                         }
//!                     }
//!                     Err(VoiceSessionError::Decrypt(DecryptError::TooShort)) => {}
//!                     _ => resync.on_decrypted(Instant::now()),
//!                 }
//!             }
//!             tick = keepalive.tick() => match tick {
//!                 Tick::Ping => {
//!                     timestamp += 1;
//!                     let plan = policy.ping_plan();
//!                     if plan.tunnel {
//!                         out.clear();
//!                         if session.encode_tunnel_ping_into(timestamp, &mut out).is_ok() {
//!                             connection.send_udp_tunnel(&out).await?;
//!                         }
//!                     }
//!                     // A legacy (pre-1.5) server does not understand the protobuf ping: send none, so the
//!                     // policy never falls back there.
//!                     if plan.udp && session.format() == WireFormat::Protobuf {
//!                         out.clear();
//!                         if session.encode_ping_into(timestamp, &mut out).is_ok() {
//!                             let _ = udp.send(&out).await; // a refused send still counts as attempted
//!                             policy.on_udp_ping_sent(Instant::now());
//!                         }
//!                     }
//!                     let crypt = session.crypt_state();
//!                     let stats = PingStats { good: crypt.good(), late: crypt.late(), lost: crypt.lost(), resync: crypt.resync() };
//!                     connection.send_ping(timestamp, &stats).await?;
//!                 }
//!                 Tick::Dead { .. } => return Err("server is not responding to TCP pings".into()),
//!             },
//!         }
//!         // Outgoing voice (another arm in a real loop): `match policy.route()`: `VoiceRoute::Udp` →
//!         // `encode_audio_frame_into` + `udp.send`; `VoiceRoute::Tunnel` → `encode_tunnel_audio_frame_into` +
//!         // `connection.send_udp_tunnel`.
//!     }
//! }
//! ```
//!
//! Force TCP switched during the connection goes through [`TransportPolicy::set_mode`], whose returned
//! [`PingPlan`] asks for one tunnelled ping at once on entering it.

use std::time::Duration;

use tokio::time::Instant;

use crate::message::Message;
use crate::voice_crypto::VoiceCryptState;

/// A direction with no good datagram counted for longer than this, while pings went out, has failed
/// (upstream: 20 s since the connection started, `ServerHandler.cpp:708-709`).
pub const UDP_LOSS_AFTER: Duration = Duration::from_secs(20);

/// ...and at least this many UDP pings were attempted since its last rise (20 s at one ping per 5 s tick), so
/// time alone, a stall or a suspend is never read as a loss.
pub const UDP_LOSS_PINGS: u32 = 4;

/// Voice returns to UDP when both directions counted at least this many good datagrams since the fallback
/// (upstream: `good > 3`, `ServerHandler.cpp:724`).
pub const UDP_RECOVERY_PACKETS: u32 = 4;

/// The user's choice (upstream's "Force TCP mode", `bTCPCompat`).
///
/// Exhaustive on purpose: a new mode needs the consumer to act, so the compiler shows every `match` that needs a
/// new arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportMode {
    /// Start on UDP, fall back to the tunnel when UDP stops working, return when it works again.
    #[default]
    Auto,
    /// Voice always goes through the tunnel and no UDP ping is sent.
    ForceTcp,
}

/// Where the next outgoing voice packet goes.
///
/// Exhaustive on purpose: a new route needs the consumer to act, so the compiler shows every `match` that needs a
/// new arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceRoute {
    /// Encrypted, over the UDP socket
    /// ([`VoiceSession::encode_audio_frame_into`](crate::voice::VoiceSession::encode_audio_frame_into)).
    Udp,
    /// Plaintext, in a TCP `UDPTunnel` message
    /// ([`VoiceSession::encode_tunnel_audio_frame_into`](crate::voice::VoiceSession::encode_tunnel_audio_frame_into)
    /// and [`Connection::send_udp_tunnel`](crate::connection::Connection::send_udp_tunnel)).
    Tunnel,
}

/// Which pings to send now, besides the TCP `Ping` of a keep-alive tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PingPlan {
    /// An encrypted UDP ping ([`VoiceSession::encode_ping_into`](crate::voice::VoiceSession::encode_ping_into));
    /// call [`TransportPolicy::on_udp_ping_sent`] after attempting it.
    pub udp: bool,
    /// A plaintext ping in a `UDPTunnel` message
    /// ([`VoiceSession::encode_tunnel_ping_into`](crate::voice::VoiceSession::encode_tunnel_ping_into)), asked
    /// for while voice goes through the tunnel. **Optional:** send it only if this client plays incoming voice;
    /// a client that does not (a bot that only sends) should ignore it, since it only moves the voice the server
    /// sends it from UDP to the slower TLS stream.
    ///
    /// It does **not** replace the UDP ping in [`Self::udp`], which is still sent and is what detects that UDP
    /// works again: Murmur answers UDP pings over UDP whatever path it uses for voice (`Server.cpp:1057`,
    /// `force = true`, `mumble@ca092bfa`).
    ///
    /// **Why librumble differs from the official client**, which never tunnels a ping (`ServerHandler.cpp:638-647`
    /// sends the UDP ping only as a datagram, and only while on UDP): Murmur chooses the path of the voice it
    /// sends a client from the last packet it received from that client. It starts on UDP once it knows the
    /// client's UDP address (`ServerUser.cpp:34`), moves to TCP on any tunnelled message of at least 2 bytes
    /// (`Server.cpp:1786-1795`) and back to UDP only on UDP **voice** (`Server.cpp:1038`); the TCP `Ping` and UDP
    /// pings change nothing. When UDP fails only from the server to the client (the client's pings arrive, the
    /// replies do not), the client falls back but the server keeps sending voice to the dead UDP path, and a
    /// client that does not talk hears nobody until it talks or reconnects: an upstream bug for listen-only users
    /// behind such a network. The tunnelled ping moves the server's voice to TCP at once. Cost: a few bytes every
    /// keep-alive interval; after a return to UDP, a client that does not talk keeps receiving over TCP (which
    /// works) until it sends UDP voice.
    pub tunnel: bool,
}

/// The state a UI shows.
///
/// Exhaustive on purpose: a new state needs the consumer to act, so the compiler shows every `match` that needs a
/// new arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportState {
    /// Voice goes over UDP.
    Udp,
    /// Voice goes through the tunnel because UDP does not work (or is remembered not to); UDP is still probed.
    Fallback {
        /// Why.
        cause: FallbackCause,
    },
    /// Voice goes through the tunnel because the user forced it ([`TransportMode::ForceTcp`]).
    Forced,
}

/// Why voice is on the tunnel without Force TCP. Non-exhaustive: a UI shows a generic text for a cause it does
/// not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FallbackCause {
    /// The server is remembered as having no working UDP; UDP is being probed.
    RememberedBroken,
    /// The server counted none of our datagrams (upstream: "UDP packets cannot be sent to the server").
    CannotSend,
    /// We counted none of the server's datagrams ("UDP packets cannot be received from the server").
    CannotReceive,
    /// Neither ("UDP packets cannot be sent to or received from the server").
    CannotSendOrReceive,
}

/// A transition the consumer acts on. Exhaustive: a new transition must be handled.
///
/// Exhaustive on purpose: a new kind of transport change needs the consumer to act, so the compiler shows every
/// `match` that needs a new arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportChange {
    /// Voice moved to the tunnel. A client that plays incoming voice sends one tunnelled ping now
    /// ([`VoiceSession::encode_tunnel_ping_into`](crate::voice::VoiceSession::encode_tunnel_ping_into)), so that
    /// Murmur moves this client's incoming voice to TCP as well (see [`PingPlan::tunnel`], ADR-0052 D-10).
    FellBack {
        /// Which direction failed.
        cause: FallbackCause,
        /// Whether to mark the server as having no working UDP: upstream's condition, a direction that was
        /// never counted since the start of the connection (or the last return to [`TransportMode::Auto`]).
        /// `false` for a break after UDP had worked both ways (roaming, a NAT rebinding).
        remember: bool,
    },
    /// Voice moved back to UDP; clear the mark.
    Recovered,
}

impl TransportChange {
    /// What to store for the server: `Some(true)` mark it as having no working UDP, `Some(false)` clear the
    /// mark, `None` leave the memory as it is.
    pub fn memory_update(&self) -> Option<bool> {
        match self {
            TransportChange::FellBack { remember: true, .. } => Some(true),
            TransportChange::FellBack { remember: false, .. } => None,
            TransportChange::Recovered => Some(false),
        }
    }
}

/// Counting of one direction (remote: the server's count of our datagrams; local: ours of the server's).
#[derive(Debug, Clone)]
struct Direction {
    /// The counter's value at the previous pong.
    last: u32,
    /// The pong at which the counter last rose (or the start of the probe).
    rose_at: Instant,
    /// UDP pings attempted since `rose_at`.
    pings_since_rise: u32,
    /// Whether the counter rose since the start of the connection or the last return to `Auto`.
    rose_since_reference: bool,
    /// Good datagrams counted since the last fallback (or the start of the probe).
    since_fallback: u32,
}

impl Direction {
    fn new(now: Instant) -> Self {
        Self { last: 0, rose_at: now, pings_since_rise: 0, rose_since_reference: false, since_fallback: 0 }
    }

    /// Counts the value `new` reported at a pong. A value below the previous one is a counter that restarted
    /// at 0 (a server that reset its counters, or a full `CryptSetup` that replaced the local crypt state), so
    /// nothing is ever subtracted from a stored value and no wire value can underflow.
    fn count(&mut self, new: u32, now: Instant) {
        let delta = if new >= self.last { new - self.last } else { new };
        self.last = new;
        if delta > 0 {
            self.rose_at = now;
            self.pings_since_rise = 0;
            self.rose_since_reference = true;
            self.since_fallback = self.since_fallback.saturating_add(delta);
        }
    }

    /// Whether the direction has failed: no rise for more than [`UDP_LOSS_AFTER`] while at least
    /// [`UDP_LOSS_PINGS`] UDP pings were attempted.
    fn stale(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.rose_at) > UDP_LOSS_AFTER && self.pings_since_rise >= UDP_LOSS_PINGS
    }

    /// Restarts the loss clock at `now`.
    fn restart(&mut self, now: Instant) {
        self.rose_at = now;
        self.pings_since_rise = 0;
    }
}

/// The voice transport rule (ADR-0052), without I/O and without a clock.
///
/// A plain value owned by the task that runs the connection; every method takes the current instant.
#[derive(Debug, Clone)]
pub struct TransportPolicy {
    mode: TransportMode,
    state: TransportState,
    /// This connection's copy of the "UDP broken" memory: the hint at creation, then every memory update.
    known_broken: bool,
    /// The cause of the last fallback in this connection.
    last_cause: Option<FallbackCause>,
    confirmed: bool,
    remote: Direction,
    local: Direction,
}

impl TransportPolicy {
    /// A policy for a voice session that starts at `now` (after the handshake). `udp_known_broken`: the
    /// remembered hint for this server (the consumer's storage of [`TransportChange::memory_update`]).
    ///
    /// Starts [`TransportState::Forced`] under [`TransportMode::ForceTcp`], else
    /// [`FallbackCause::RememberedBroken`] if the hint is set, else [`TransportState::Udp`].
    pub fn new(mode: TransportMode, udp_known_broken: bool, now: Instant) -> Self {
        let state = start_state(mode, udp_known_broken, None);
        Self {
            mode,
            state,
            known_broken: udp_known_broken,
            last_cause: None,
            confirmed: false,
            remote: Direction::new(now),
            local: Direction::new(now),
        }
    }

    /// Where the next outgoing voice packet goes: [`VoiceRoute::Udp`] in [`TransportState::Udp`], the tunnel
    /// otherwise.
    pub fn route(&self) -> VoiceRoute {
        match self.state {
            TransportState::Udp => VoiceRoute::Udp,
            TransportState::Fallback { .. } | TransportState::Forced => VoiceRoute::Tunnel,
        }
    }

    /// The state to show.
    pub fn state(&self) -> TransportState {
        self.state
    }

    /// The user's mode.
    pub fn mode(&self) -> TransportMode {
        self.mode
    }

    /// What to send at this keep-alive tick, just before the TCP `Ping`: a UDP ping unless the mode is
    /// [`TransportMode::ForceTcp`], and a tunnelled ping while voice goes through the tunnel.
    pub fn ping_plan(&self) -> PingPlan {
        PingPlan { udp: self.mode == TransportMode::Auto, tunnel: self.route() == VoiceRoute::Tunnel }
    }

    /// A UDP ping was attempted: encoded and handed to the socket, whatever the send result. Not called when
    /// encoding failed or no ping was sent: a direction only fails after [`UDP_LOSS_PINGS`] attempted pings, so
    /// a session that cannot send pings never falls back. On a legacy (pre-1.5) session send no UDP ping and do
    /// not call this: `encode_ping_into` encodes a protobuf ping there too, which such a server does not echo.
    pub fn on_udp_ping_sent(&mut self, _now: Instant) {
        self.remote.pings_since_rise = self.remote.pings_since_rise.saturating_add(1);
        self.local.pings_since_rise = self.local.pings_since_rise.saturating_add(1);
    }

    /// Whether UDP has proven itself both ways (both counters rose) since the start, the last return to UDP or
    /// the last mode change. For a "checking UDP" hint in a UI only; the route does not depend on it.
    pub fn udp_confirmed(&self) -> bool {
        self.confirmed
    }

    /// A TCP `Ping` arrived from the server: `remote_good` is its `good` field (absent = 0), the server's count
    /// of our datagrams it decrypted; `local_good` is [`VoiceCryptState::good`], our count of the server's.
    /// Every reply counts, whichever ping it answers.
    ///
    /// On UDP, voice falls back to the tunnel when a direction has not risen for more than [`UDP_LOSS_AFTER`]
    /// while at least [`UDP_LOSS_PINGS`] UDP pings were attempted. On the fallback, voice returns to UDP once
    /// both directions counted at least [`UDP_RECOVERY_PACKETS`] good datagrams since the fallback. Under
    /// [`TransportMode::ForceTcp`] the counters are only recorded.
    ///
    /// A server that never reports `good` (a non-Murmur server answering `Ping` without counters) makes the
    /// policy fall back after 20 s and stay on the tunnel, as the official client does.
    pub fn on_tcp_pong(&mut self, remote_good: u32, local_good: u32, now: Instant) -> Option<TransportChange> {
        self.remote.count(remote_good, now);
        self.local.count(local_good, now);
        match self.state {
            TransportState::Forced => None,
            TransportState::Udp => {
                let (remote, local) = (self.remote.stale(now), self.local.stale(now));
                let cause = match (remote, local) {
                    (true, true) => FallbackCause::CannotSendOrReceive,
                    (true, false) => FallbackCause::CannotSend,
                    (false, true) => FallbackCause::CannotReceive,
                    (false, false) => {
                        if self.remote.rose_since_reference && self.local.rose_since_reference {
                            self.confirmed = true;
                        }
                        return None;
                    }
                };
                let remember = !self.remote.rose_since_reference || !self.local.rose_since_reference;
                self.state = TransportState::Fallback { cause };
                self.last_cause = Some(cause);
                self.remote.since_fallback = 0;
                self.local.since_fallback = 0;
                self.confirmed = false;
                if remember {
                    self.known_broken = true;
                }
                Some(TransportChange::FellBack { cause, remember })
            }
            TransportState::Fallback { .. } => {
                if self.remote.since_fallback < UDP_RECOVERY_PACKETS || self.local.since_fallback < UDP_RECOVERY_PACKETS
                {
                    return None;
                }
                self.state = TransportState::Udp;
                self.remote.restart(now);
                self.local.restart(now);
                self.confirmed = true;
                self.known_broken = false;
                Some(TransportChange::Recovered)
            }
        }
    }

    /// [`Self::on_tcp_pong`] for a [`Message::Ping`], with the local count read from `crypt`
    /// ([`VoiceSession::crypt_state`](crate::voice::VoiceSession::crypt_state)); any other message changes
    /// nothing. The local counter restarts at 0 when `VoiceSession::apply_crypt_setup_update` applies a full
    /// `CryptSetup` (a new crypt state); the policy counts that as a restart, not as a loss.
    pub fn observe(&mut self, message: &Message, crypt: &VoiceCryptState, now: Instant) -> Option<TransportChange> {
        match message {
            Message::Ping(ping) => self.on_tcp_pong(ping.good.unwrap_or(0), crypt.good(), now),
            _ => None,
        }
    }

    /// The user switched Force TCP on or off during the connection; applied at once (upstream reads the mode
    /// for every packet). Returns the pings to send now.
    ///
    /// - To [`TransportMode::ForceTcp`]: [`TransportState::Forced`], no more UDP pings, and one tunnelled ping
    ///   now, so that Murmur moves this client's incoming voice to TCP at once instead of at its next word.
    /// - Back to [`TransportMode::Auto`]: the probe restarts at `now`: [`TransportState::Udp`], or the tunnel
    ///   if the server is marked (with the cause of this connection's last fallback, else
    ///   [`FallbackCause::RememberedBroken`]). Nothing to send at once; pings resume at the next tick.
    /// - The current mode: nothing changes.
    ///
    /// Returns no [`TransportChange`]: entering or leaving Force TCP is never remembered; read [`Self::state`].
    pub fn set_mode(&mut self, mode: TransportMode, now: Instant) -> PingPlan {
        if mode == self.mode {
            return PingPlan::default();
        }
        self.mode = mode;
        self.confirmed = false;
        self.state = start_state(mode, self.known_broken, self.last_cause);
        match mode {
            TransportMode::ForceTcp => PingPlan { udp: false, tunnel: true },
            TransportMode::Auto => {
                for direction in [&mut self.remote, &mut self.local] {
                    direction.restart(now);
                    direction.rose_since_reference = false;
                    direction.since_fallback = 0;
                }
                PingPlan::default()
            }
        }
    }
}

/// The state at the start of a probe: forced, else the tunnel if the server is marked, else UDP.
fn start_state(mode: TransportMode, known_broken: bool, last_cause: Option<FallbackCause>) -> TransportState {
    match mode {
        TransportMode::ForceTcp => TransportState::Forced,
        TransportMode::Auto if known_broken => {
            TransportState::Fallback { cause: last_cause.unwrap_or(FallbackCause::RememberedBroken) }
        }
        TransportMode::Auto => TransportState::Udp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TICK: Duration = Duration::from_secs(5);
    const PONG_DELAY: Duration = Duration::from_millis(50);

    fn start() -> Instant {
        Instant::now()
    }

    /// A scripted connection: keep-alive tick `n` comes at `n × 5 s`; the UDP ping of the plan is attempted
    /// then, the server counts it (`up`) and we count its echo (`down`), and the TCP pong arrives 50 ms later.
    struct Sim {
        policy: TransportPolicy,
        start: Instant,
        tick: u32,
        remote: u32,
        local: u32,
        udp_pings: u32,
    }

    impl Sim {
        fn new(mode: TransportMode, hint: bool) -> Self {
            let start = start();
            Self { policy: TransportPolicy::new(mode, hint, start), start, tick: 0, remote: 0, local: 0, udp_pings: 0 }
        }

        /// The instant of the last pong.
        fn pong_at(&self) -> Instant {
            self.start + TICK * self.tick + PONG_DELAY
        }

        fn step(&mut self, up: bool, down: bool) -> Option<TransportChange> {
            self.tick += 1;
            let tick_at = self.start + TICK * self.tick;
            if self.policy.ping_plan().udp {
                self.policy.on_udp_ping_sent(tick_at);
                self.udp_pings += 1;
                self.remote += u32::from(up);
                self.local += u32::from(down);
            }
            self.policy.on_tcp_pong(self.remote, self.local, self.pong_at())
        }

        /// `ticks` steps; every change with the number of the tick whose pong caused it.
        fn run(&mut self, ticks: u32, up: bool, down: bool) -> Vec<(u32, TransportChange)> {
            (0..ticks).filter_map(|_| self.step(up, down).map(|change| (self.tick, change))).collect()
        }
    }

    fn fell_back(cause: FallbackCause, remember: bool) -> TransportChange {
        TransportChange::FellBack { cause, remember }
    }

    #[test]
    fn falls_back_when_the_server_counts_nothing() {
        let mut sim = Sim::new(TransportMode::Auto, false);
        // The pong of the 20 s tick (20.05 s) is the first more than 20 s after the start, with 4 pings.
        assert_eq!(sim.run(4, false, true), [(4, fell_back(FallbackCause::CannotSend, true))]);
        assert_eq!(sim.udp_pings, 4);
        assert_eq!(sim.policy.state(), TransportState::Fallback { cause: FallbackCause::CannotSend });
        assert_eq!(sim.policy.route(), VoiceRoute::Tunnel);
        assert_eq!(fell_back(FallbackCause::CannotSend, true).memory_update(), Some(true));
    }

    #[test]
    fn falls_back_when_nothing_is_received() {
        let mut sim = Sim::new(TransportMode::Auto, false);
        assert_eq!(sim.run(4, true, false), [(4, fell_back(FallbackCause::CannotReceive, true))]);
    }

    #[test]
    fn falls_back_when_neither_direction_works() {
        let mut sim = Sim::new(TransportMode::Auto, false);
        assert_eq!(sim.run(60, false, false), [(4, fell_back(FallbackCause::CannotSendOrReceive, true))]);
        assert_eq!(sim.policy.ping_plan(), PingPlan { udp: true, tunnel: true });
    }

    #[test]
    fn exactly_twenty_seconds_is_not_a_loss() {
        let start = start();
        let mut policy = TransportPolicy::new(TransportMode::Auto, false, start);
        for n in 1..=4 {
            policy.on_udp_ping_sent(start + TICK * n);
        }
        assert_eq!(policy.on_tcp_pong(0, 0, start + UDP_LOSS_AFTER), None);
        assert_eq!(
            policy.on_tcp_pong(0, 0, start + UDP_LOSS_AFTER + Duration::from_millis(1)),
            Some(fell_back(FallbackCause::CannotSendOrReceive, true))
        );
    }

    #[test]
    fn three_pings_are_not_a_loss() {
        let start = start();
        let mut policy = TransportPolicy::new(TransportMode::Auto, false, start);
        for n in 1..=3 {
            policy.on_udp_ping_sent(start + TICK * n);
        }
        assert_eq!(policy.on_tcp_pong(0, 0, start + Duration::from_secs(30)), None);
        policy.on_udp_ping_sent(start + Duration::from_secs(31));
        assert_eq!(
            policy.on_tcp_pong(0, 0, start + Duration::from_secs(32)),
            Some(fell_back(FallbackCause::CannotSendOrReceive, true))
        );
    }

    #[test]
    fn no_ping_sent_never_falls_back() {
        let start = start();
        let mut policy = TransportPolicy::new(TransportMode::Auto, false, start);
        for n in 1..=60 {
            assert_eq!(policy.on_tcp_pong(0, 0, start + TICK * n + PONG_DELAY), None);
        }
        assert_eq!(policy.state(), TransportState::Udp);
    }

    #[test]
    fn a_stall_without_pings_is_not_a_loss() {
        let mut sim = Sim::new(TransportMode::Auto, false);
        assert!(sim.run(6, true, true).is_empty());
        // The runtime stalls for 60 s: one late tick, whose ping the reply does not count yet.
        let late = sim.pong_at() + Duration::from_secs(60);
        sim.policy.on_udp_ping_sent(late);
        assert_eq!(sim.policy.on_tcp_pong(sim.remote, sim.local, late + PONG_DELAY), None);
        // The next reply counts it.
        sim.policy.on_udp_ping_sent(late + TICK);
        assert_eq!(sim.policy.on_tcp_pong(sim.remote + 2, sim.local + 2, late + TICK + PONG_DELAY), None);
        assert_eq!(sim.policy.state(), TransportState::Udp);
    }

    #[test]
    fn stays_on_udp_while_both_counters_rise() {
        let mut sim = Sim::new(TransportMode::Auto, false);
        assert!(sim.run(120, true, true).is_empty());
        assert_eq!(sim.policy.state(), TransportState::Udp);
        assert!(sim.policy.udp_confirmed());
    }

    #[test]
    fn detects_a_break_in_mid_connection() {
        for (up, down, cause) in [
            (false, false, FallbackCause::CannotSendOrReceive),
            (false, true, FallbackCause::CannotSend),
            (true, false, FallbackCause::CannotReceive),
        ] {
            let mut sim = Sim::new(TransportMode::Auto, false);
            assert!(sim.run(12, true, true).is_empty()); // last rise at the 60 s tick's pong
                                                         // At 80.05 s exactly 20 s have passed (no loss); at 85.05 s more than 20 s and 5 pings.
            let changes = sim.run(10, up, down);
            assert_eq!(changes, [(17, fell_back(cause, false))]);
            assert_eq!(changes[0].1.memory_update(), None);
        }
    }

    #[test]
    fn a_break_after_udp_worked_is_not_remembered() {
        // The server counted one ping at 5 s; we never counted anything: a direction never worked, and it is
        // the one that fails (at 20.05 s, while the remote side still has until 25.05 s).
        let mut sim = Sim::new(TransportMode::Auto, false);
        assert_eq!(sim.step(true, false), None);
        assert_eq!(sim.run(5, false, false), [(4, fell_back(FallbackCause::CannotReceive, true))]);

        // Both rose, then the remote side freezes: not remembered.
        let mut sim = Sim::new(TransportMode::Auto, false);
        assert_eq!(sim.step(true, true), None);
        assert_eq!(sim.run(5, false, true), [(6, fell_back(FallbackCause::CannotSend, false))]);
    }

    #[test]
    fn returns_after_four_each_way() {
        let mut sim = Sim::new(TransportMode::Auto, false);
        assert_eq!(sim.run(4, false, false).len(), 1);
        assert!(!sim.policy.udp_confirmed());
        // +4 remote, +3 local: not yet.
        assert!(sim.run(3, true, true).is_empty());
        assert_eq!(sim.step(true, false), None);
        // +4 / +4.
        assert_eq!(sim.step(false, true), Some(TransportChange::Recovered));
        assert_eq!(TransportChange::Recovered.memory_update(), Some(false));
        assert_eq!(sim.policy.state(), TransportState::Udp);
        assert_eq!(sim.policy.route(), VoiceRoute::Udp);
        assert_eq!(sim.policy.ping_plan(), PingPlan { udp: true, tunnel: false });
        assert!(sim.policy.udp_confirmed());
    }

    #[test]
    fn remembered_broken_returns_like_upstream_before_7302() {
        let mut sim = Sim::new(TransportMode::Auto, true);
        assert!(sim.run(10, false, false).is_empty());
        assert!(sim.run(3, true, true).is_empty());
        assert_eq!(sim.step(true, true), Some(TransportChange::Recovered));
        assert_eq!((sim.remote, sim.local), (4, 4));
    }

    #[test]
    fn a_lossy_path_does_not_flap() {
        // One datagram each way every 15 s (every third tick) for 10 minutes: no fallback.
        let mut sim = Sim::new(TransportMode::Auto, false);
        for n in 1..=120 {
            let through = n % 3 == 0;
            assert_eq!(sim.step(through, through), None, "tick {n}");
        }
        // Break it, then the same lossy path: the return waits for 4 each way since the fallback.
        let changes = sim.run(10, false, false);
        assert_eq!(changes.len(), 1);
        assert!(matches!(changes[0].1, TransportChange::FellBack { remember: false, .. }));
        let mut recovered = Vec::new();
        for n in 1..=12 {
            let through = n % 3 == 0;
            if let Some(change) = sim.step(through, through) {
                recovered.push((n, change));
            }
        }
        assert_eq!(recovered, [(12, TransportChange::Recovered)]);
    }

    #[test]
    fn a_counter_that_goes_down_is_a_restart_not_a_loss() {
        let start = start();
        let mut policy = TransportPolicy::new(TransportMode::Auto, false, start);
        let mut t = start;
        let mut pong = |policy: &mut TransportPolicy, remote: u32, local: u32| {
            t += TICK;
            policy.on_udp_ping_sent(t);
            policy.on_tcp_pong(remote, local, t + PONG_DELAY)
        };
        for n in 1..=10 {
            assert_eq!(pong(&mut policy, 5 * n, n), None);
        }
        // The server's counter restarts: 50 → 2 → 3 rises, never a loss.
        assert_eq!(pong(&mut policy, 2, 11), None);
        for n in 0..10 {
            assert_eq!(pong(&mut policy, 3 + n, 12 + n), None);
        }
        assert_eq!(policy.state(), TransportState::Udp);
    }

    #[test]
    fn a_counter_that_goes_down_during_the_fallback_neither_panics_nor_returns() {
        let start = start();
        let mut policy = TransportPolicy::new(TransportMode::Auto, false, start);
        let mut t = start;
        let mut pong = |policy: &mut TransportPolicy, remote: u32, local: u32| {
            t += TICK;
            policy.on_udp_ping_sent(t);
            policy.on_tcp_pong(remote, local, t + PONG_DELAY)
        };
        assert_eq!(pong(&mut policy, 50, 50), None);
        let mut change = None;
        for _ in 0..5 {
            change = change.or(pong(&mut policy, 50, 50));
        }
        assert_eq!(change, Some(fell_back(FallbackCause::CannotSendOrReceive, false)));
        // Remote restarts: 2 (+2), 3 (+1); local rises by 1 per pong.
        assert_eq!(pong(&mut policy, 2, 51), None);
        assert_eq!(pong(&mut policy, 3, 52), None);
        assert_eq!(pong(&mut policy, 3, 53), None);
        // Remote 4 counted since the fallback (2 + 1 + 1), local 4.
        assert_eq!(pong(&mut policy, 4, 54), Some(TransportChange::Recovered));

        // The extremes: u32::MAX, then 0, then a rise.
        assert_eq!(pong(&mut policy, u32::MAX, u32::MAX), None);
        assert_eq!(pong(&mut policy, 0, 0), None);
        assert_eq!(pong(&mut policy, 1, 1), None);
        assert_eq!(policy.state(), TransportState::Udp);
    }

    /// A crypt state and its server-side twin, with the same key and swapped nonces.
    fn crypt_pair() -> (VoiceCryptState, VoiceCryptState) {
        let key = [7u8; mumble_crypto::KEY_SIZE];
        let (a, b) = ([1u8; mumble_crypto::NONCE_SIZE], [2u8; mumble_crypto::NONCE_SIZE]);
        (VoiceCryptState::new(&key, a, b), VoiceCryptState::new(&key, b, a))
    }

    fn ping_message(good: Option<u32>) -> Message {
        Message::Ping(mumble_proto::tcp::Ping { good, ..Default::default() })
    }

    #[test]
    fn a_rekey_does_not_cause_a_loss() {
        let start = start();
        let mut policy = TransportPolicy::new(TransportMode::Auto, false, start);
        let (mut client, mut server) = crypt_pair();
        let mut t = start;
        for n in 1..=60u32 {
            t += TICK;
            if n == 20 {
                // A full `CryptSetup` replaces the client's crypt state: its `good` restarts at 0.
                (client, server) = crypt_pair();
            }
            let packet = server.encrypt(&[1, 2, 3]).unwrap();
            client.decrypt(&packet).unwrap();
            policy.on_udp_ping_sent(t);
            assert_eq!(policy.observe(&ping_message(Some(n)), &client, t + PONG_DELAY), None, "tick {n}");
        }
        assert_eq!(policy.state(), TransportState::Udp);
    }

    #[test]
    fn observe_reads_ping_and_crypt_counters() {
        let start = start();
        let (mut client, mut server) = crypt_pair();
        for _ in 0..5 {
            let packet = server.encrypt(&[1, 2, 3]).unwrap();
            client.decrypt(&packet).unwrap();
        }
        assert_eq!(client.good(), 5);

        let mut observed = TransportPolicy::new(TransportMode::Auto, false, start);
        let mut fed = observed.clone();
        assert_eq!(observed.observe(&ping_message(Some(7)), &client, start + TICK), None);
        assert_eq!(fed.on_tcp_pong(7, 5, start + TICK), None);
        assert_eq!(format!("{observed:?}"), format!("{fed:?}"));
        assert!(observed.udp_confirmed());

        // An absent `good` is 0: with pings sent and nothing else rising, the remote side fails.
        let mut policy = TransportPolicy::new(TransportMode::Auto, false, start);
        let mut change = None;
        let mut t = start;
        for _ in 0..5 {
            t += TICK;
            policy.on_udp_ping_sent(t);
            change = change.or(policy.observe(&ping_message(None), &client, t + PONG_DELAY));
        }
        assert_eq!(change, Some(fell_back(FallbackCause::CannotSend, true)));

        // Any other message changes nothing.
        let before = format!("{policy:?}");
        let other = Message::UdpTunnel(bytes::Bytes::from_static(&[1, 2]));
        assert_eq!(policy.observe(&other, &client, t + Duration::from_secs(60)), None);
        assert_eq!(format!("{policy:?}"), before);
    }

    #[test]
    fn udp_confirmed_after_one_each_way() {
        let mut sim = Sim::new(TransportMode::Auto, false);
        assert!(!sim.policy.udp_confirmed());
        assert_eq!(sim.step(true, false), None);
        assert!(!sim.policy.udp_confirmed());
        assert_eq!(sim.step(false, true), None);
        assert!(sim.policy.udp_confirmed());
        assert_eq!(sim.run(10, false, false).len(), 1);
        assert!(!sim.policy.udp_confirmed());
        assert_eq!(sim.run(4, true, true), [(16, TransportChange::Recovered)]);
        assert!(sim.policy.udp_confirmed());
        sim.policy.set_mode(TransportMode::ForceTcp, sim.pong_at());
        assert!(!sim.policy.udp_confirmed());
        sim.policy.set_mode(TransportMode::Auto, sim.pong_at());
        assert!(!sim.policy.udp_confirmed());
        assert_eq!(sim.step(true, true), None);
        assert!(sim.policy.udp_confirmed());
    }

    #[test]
    fn force_tcp_suspends_the_rule() {
        let mut sim = Sim::new(TransportMode::ForceTcp, false);
        assert!(sim.run(12, false, false).is_empty());
        assert_eq!(sim.udp_pings, 0);
        // Even with pings reported and counters frozen for a minute.
        let start = start();
        let mut policy = TransportPolicy::new(TransportMode::ForceTcp, false, start);
        for n in 1..=12 {
            policy.on_udp_ping_sent(start + TICK * n);
            assert_eq!(policy.on_tcp_pong(0, 0, start + TICK * n + PONG_DELAY), None);
        }
        assert_eq!(policy.state(), TransportState::Forced);
    }

    #[test]
    fn entering_force_tcp_asks_for_a_tunnelled_ping_now() {
        for hint in [false, true] {
            let start = start();
            let mut policy = TransportPolicy::new(TransportMode::Auto, hint, start);
            assert_eq!(policy.set_mode(TransportMode::ForceTcp, start + TICK), PingPlan { udp: false, tunnel: true });
            assert_eq!(policy.state(), TransportState::Forced);
            assert_eq!(policy.mode(), TransportMode::ForceTcp);
            assert_eq!(policy.ping_plan(), PingPlan { udp: false, tunnel: true });
            // Setting the current mode again changes nothing and asks for nothing.
            assert_eq!(policy.set_mode(TransportMode::ForceTcp, start + TICK * 2), PingPlan::default());
            assert_eq!(policy.state(), TransportState::Forced);
        }
    }

    #[test]
    fn leaving_force_tcp_restarts_the_probe() {
        let mut sim = Sim::new(TransportMode::Auto, false);
        sim.policy.set_mode(TransportMode::ForceTcp, sim.pong_at());
        assert!(sim.run(12, false, false).is_empty());
        // Back to `Auto` at the 60.05 s pong: UDP, the loss counted from there (4 pings and more than 20 s).
        assert_eq!(sim.policy.set_mode(TransportMode::Auto, sim.pong_at()), PingPlan::default());
        assert_eq!(sim.policy.state(), TransportState::Udp);
        assert_eq!(sim.policy.ping_plan(), PingPlan { udp: true, tunnel: false });
        assert!(sim.run(4, false, false).is_empty()); // the 80.05 s pong: exactly 20 s
        assert_eq!(sim.step(false, false), Some(fell_back(FallbackCause::CannotSendOrReceive, true)));
    }

    #[test]
    fn leaving_force_tcp_keeps_the_earlier_cause() {
        let mut sim = Sim::new(TransportMode::Auto, false);
        assert_eq!(sim.run(4, true, false), [(4, fell_back(FallbackCause::CannotReceive, true))]);
        sim.policy.set_mode(TransportMode::ForceTcp, sim.pong_at());
        assert_eq!(sim.policy.state(), TransportState::Forced);
        sim.policy.set_mode(TransportMode::Auto, sim.pong_at());
        assert_eq!(sim.policy.state(), TransportState::Fallback { cause: FallbackCause::CannotReceive });
        assert_eq!(sim.policy.ping_plan(), PingPlan { udp: true, tunnel: true });

        // A server marked by the hint, without a fallback in this connection, reads `RememberedBroken`.
        let start = start();
        let mut policy = TransportPolicy::new(TransportMode::ForceTcp, true, start);
        policy.set_mode(TransportMode::Auto, start + TICK);
        assert_eq!(policy.state(), TransportState::Fallback { cause: FallbackCause::RememberedBroken });

        // A fallback that was not remembered leaves the memory clear: back to UDP.
        let mut sim = Sim::new(TransportMode::Auto, false);
        assert!(sim.run(2, true, true).is_empty());
        assert_eq!(sim.run(10, false, false).len(), 1);
        sim.policy.set_mode(TransportMode::ForceTcp, sim.pong_at());
        sim.policy.set_mode(TransportMode::Auto, sim.pong_at());
        assert_eq!(sim.policy.state(), TransportState::Udp);
    }

    #[test]
    fn starts_on_udp_without_a_hint() {
        let policy = TransportPolicy::new(TransportMode::Auto, false, start());
        assert_eq!(policy.state(), TransportState::Udp);
        assert_eq!(policy.route(), VoiceRoute::Udp);
        assert_eq!(policy.mode(), TransportMode::Auto);
        assert_eq!(policy.ping_plan(), PingPlan { udp: true, tunnel: false });
    }

    #[test]
    fn starts_on_the_tunnel_when_remembered_broken() {
        let policy = TransportPolicy::new(TransportMode::Auto, true, start());
        assert_eq!(policy.state(), TransportState::Fallback { cause: FallbackCause::RememberedBroken });
        assert_eq!(policy.route(), VoiceRoute::Tunnel);
        assert_eq!(policy.ping_plan(), PingPlan { udp: true, tunnel: true });
    }

    #[test]
    fn force_tcp_tunnels_and_sends_no_udp_ping() {
        for hint in [false, true] {
            let policy = TransportPolicy::new(TransportMode::ForceTcp, hint, start());
            assert_eq!(policy.state(), TransportState::Forced);
            assert_eq!(policy.route(), VoiceRoute::Tunnel);
            assert_eq!(policy.mode(), TransportMode::ForceTcp);
            assert_eq!(policy.ping_plan(), PingPlan { udp: false, tunnel: true });
        }
    }
}
