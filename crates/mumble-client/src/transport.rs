//! Which transport outgoing voice uses: UDP or the TCP tunnel (WP-L05, ADR-0052).
//!
//! [`TransportPolicy`] is the official client's rule, without I/O and without a clock of its own: the caller
//! asks it at every keep-alive tick which pings to send, tells it about the UDP pings it attempted, and feeds
//! it every TCP `Ping` the server sends back.

use std::time::Duration;

use tokio::time::Instant;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportMode {
    /// Start on UDP, fall back to the tunnel when UDP stops working, return when it works again.
    #[default]
    Auto,
    /// Voice always goes through the tunnel and no UDP ping is sent.
    ForceTcp,
}

/// Where the next outgoing voice packet goes.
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
    /// ([`VoiceSession::encode_tunnel_ping_into`](crate::voice::VoiceSession::encode_tunnel_ping_into)). Murmur
    /// decodes and drops it, but it makes Murmur send this client's voice over TCP as well, which a client that
    /// does not talk would otherwise never achieve. Not sent by the official client (ADR-0052 D-10).
    pub tunnel: bool,
}

/// The state a UI shows. Exhaustive: a new state must be handled.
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

/// Counting of one direction (remote: the server's count of our datagrams; local: ours of the server's).
#[derive(Debug, Clone)]
#[allow(dead_code)] // read by the rule (T2)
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
}

/// The voice transport rule (ADR-0052), without I/O and without a clock.
///
/// A plain value owned by the task that runs the connection; every method takes the current instant.
#[derive(Debug, Clone)]
#[allow(dead_code)] // read by the rule (T2)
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
    /// encoding failed or no ping was sent: a direction only fails after [`UDP_LOSS_PINGS`] attempted pings.
    pub fn on_udp_ping_sent(&mut self, _now: Instant) {
        self.remote.pings_since_rise = self.remote.pings_since_rise.saturating_add(1);
        self.local.pings_since_rise = self.local.pings_since_rise.saturating_add(1);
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

    fn start() -> Instant {
        Instant::now()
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
