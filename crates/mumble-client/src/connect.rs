//! The time rules of establishing a connection, with the official client's defaults
//! (`mumble/src/mumble/Settings.h`, `ServerHandler.cpp`).
//!
//! | Rule | Default | Where |
//! | --- | --- | --- |
//! | TCP connect plus TLS handshake, per resolved address | 30 s ([`CONNECT_TIMEOUT`]) | `connect_address`, `connect_host` (feature `rustls`) |
//! | The Mumble handshake, from `Version`/`Authenticate` to `ServerSync` | 25 s ([`Timeouts::handshake_bound`]) | [`Connection::establish`](crate::connection::Connection::establish) |
//! | A keep-alive `Ping` every interval; a tick that finds `max_in_flight_pings` unanswered ends the connection | 5 s, 4 | [`ping::KeepAlive`](crate::ping::KeepAlive) |
//!
//! [`Timeouts`] carries all of them, plus an optional overall deadline: when it is set, every stage also
//! ends at that instant, and a [`ConnectError::TimedOut`] still names the stage that was running.
//!
//! Without an overall deadline the stages add up. The worst case of `connect_host` followed by `establish`
//! is `connect` (name resolution) + `n × connect` (one window per resolved address) + `handshake_bound`,
//! plus whatever the caller does between the two calls: 55 s with the defaults for one address that
//! completes TLS and then stalls the handshake, 85 s when a first address blackholes as well. A cap put
//! around the calls instead of [`Timeouts::deadline`] cannot know the stage that was running.
//!
//! The library bounds one attempt. How many attempts, when, and against which budget (Murmur bans an
//! address that opens more than 10 connections within 120 s by default) is decided by the caller.
//!
//! # Durations
//!
//! A zero `connect` or `ping_interval` is not a useful value; it is treated as 1 ms wherever it is used, so
//! nothing panics and every bound stays non-zero. A 1 ms window is still not a guaranteed failure: a step
//! that is ready on its first poll completes. A duration longer than about 30 years is treated as 30 years.
//! Validating user input is the application's job.

use std::fmt;
use std::io;
use std::time::Duration;

use tokio::time::Instant;

use crate::handshake::HandshakeError;
use crate::ping::{MAX_IN_FLIGHT_PINGS, PING_INTERVAL};

#[cfg(feature = "rustls")]
mod dial;
#[cfg(feature = "rustls")]
pub use dial::{connect_address, connect_host, connect_host_with};

/// `iConnectionTimeoutDurationMsec`'s default (`Settings.h`): TCP connect plus TLS handshake, per resolved
/// address.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// The shortest window a duration is turned into (see the module docs).
const MIN_WINDOW: Duration = Duration::from_millis(1);

/// The longest window a duration is turned into, so that adding it to an instant cannot overflow.
const MAX_WINDOW: Duration = Duration::from_secs(86_400 * 365 * 30);

/// `duration` limited to the range every timer of this crate accepts (see the module docs).
pub(crate) fn window(duration: Duration) -> Duration {
    duration.clamp(MIN_WINDOW, MAX_WINDOW)
}

/// The time rules of a connection, with the official client's defaults.
///
/// Build it with `Timeouts::default()` and the `with_*` methods; the struct is `#[non_exhaustive]` so
/// rules can be added without breaking callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Timeouts {
    /// TCP connect plus TLS handshake, per resolved address; also bounds the host name resolution of
    /// `connect_host` (default [`CONNECT_TIMEOUT`]).
    pub connect: Duration,
    /// Interval of keep-alive pings (default [`PING_INTERVAL`]).
    pub ping_interval: Duration,
    /// Keep-alive pings that may be unanswered; a tick that finds this many ends the connection (default
    /// [`MAX_IN_FLIGHT_PINGS`]); 0 disables the check.
    pub max_in_flight_pings: u32,
    /// An overall deadline for every stage of establishing a connection (default `None`). When set, name
    /// resolution, each TCP connect, each TLS handshake and the Mumble handshake also end at this instant,
    /// in addition to their own timeouts. It is an absolute instant, so one value passed to
    /// `connect_host` and then to [`Connection::establish`](crate::connection::Connection::establish)
    /// spans both calls and whatever the caller does between them.
    pub deadline: Option<Instant>,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: CONNECT_TIMEOUT,
            ping_interval: PING_INTERVAL,
            max_in_flight_pings: MAX_IN_FLIGHT_PINGS,
            deadline: None,
        }
    }
}

impl Timeouts {
    /// Sets the window of the TCP connect plus TLS handshake per address (and of name resolution).
    pub fn with_connect(mut self, connect: Duration) -> Self {
        self.connect = connect;
        self
    }

    /// Sets the interval of keep-alive pings.
    pub fn with_ping_interval(mut self, ping_interval: Duration) -> Self {
        self.ping_interval = ping_interval;
        self
    }

    /// Sets how many keep-alive pings may be unanswered; 0 disables the check.
    pub fn with_max_in_flight_pings(mut self, max_in_flight_pings: u32) -> Self {
        self.max_in_flight_pings = max_in_flight_pings;
        self
    }

    /// Every stage ends at `deadline` at the latest, in addition to its own timeout.
    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// The bound of the Mumble handshake: `ping_interval × (max_in_flight_pings + 1)`, the time in which
    /// the official client gives up on a server that does not complete the handshake (no answer to a ping
    /// can arrive before `ServerSync`, so its ping rule fails exactly such a handshake). With the check
    /// disabled, [`MAX_IN_FLIGHT_PINGS`] is used, so the handshake stays bounded. A zero `ping_interval`
    /// counts as 1 ms. Saturating: never panics.
    pub fn handshake_bound(&self) -> Duration {
        let pings = if self.max_in_flight_pings == 0 { MAX_IN_FLIGHT_PINGS } else { self.max_in_flight_pings };
        self.ping_interval.max(MIN_WINDOW).saturating_mul(pings.saturating_add(1))
    }

    /// The end of a stage that may last `duration` from now, cut short by [`Timeouts::deadline`].
    pub(crate) fn stage_end(&self, duration: Duration) -> StageEnd {
        let now = Instant::now();
        let after = window(duration);
        let own = now + after;
        match self.deadline {
            Some(deadline) if deadline < own => {
                StageEnd { at: deadline, after: deadline.saturating_duration_since(now), overall: true }
            }
            _ => StageEnd { at: own, after, overall: false },
        }
    }
}

/// When a stage ends, and how to report it if it does.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StageEnd {
    /// The instant the stage ends.
    pub(crate) at: Instant,
    /// The time the stage was given, from its start.
    pub(crate) after: Duration,
    /// Whether the overall deadline set `at` rather than the stage's own timeout.
    pub(crate) overall: bool,
}

impl StageEnd {
    /// The timeout error of `stage` ending here.
    #[cfg(feature = "rustls")]
    pub(crate) fn timed_out(&self, stage: ConnectStage) -> ConnectError {
        ConnectError::TimedOut { stage, after: self.after, overall: self.overall }
    }
}

/// Which step of establishing a connection a timeout or an error belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConnectStage {
    /// Resolving the host name to addresses.
    Resolve,
    /// Waiting for the caller's connection budget before an address is tried, see
    /// [`connect_host_with`]. Only the overall deadline ends this stage.
    Budget,
    /// The TCP connect to one address.
    TcpConnect,
    /// The TLS handshake over a connected TCP stream.
    TlsHandshake,
    /// The Mumble handshake, from `Version`/`Authenticate` to `ServerSync`.
    MumbleHandshake,
}

impl fmt::Display for ConnectStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ConnectStage::Resolve => "host name resolution",
            ConnectStage::Budget => "waiting for the connection budget",
            ConnectStage::TcpConnect => "TCP connect",
            ConnectStage::TlsHandshake => "TLS handshake",
            ConnectStage::MumbleHandshake => "Mumble handshake",
        })
    }
}

/// Why a connection could not be established. Never contains credentials.
#[derive(Debug)]
#[non_exhaustive]
pub enum ConnectError {
    /// Nothing answered in time during `stage`. `after` is the time the stage was given, from the start of
    /// the stage (for the TLS handshake: from the start of the TCP connect, the two share one window);
    /// `overall` is true when the overall deadline of [`Timeouts::deadline`] ended it rather than the
    /// stage's own timeout.
    TimedOut {
        /// The stage that was running.
        stage: ConnectStage,
        /// The time the stage was given.
        after: Duration,
        /// Whether the overall deadline ended the stage.
        overall: bool,
    },
    /// The host name did not resolve.
    Resolve(io::Error),
    /// The host name resolved to no address.
    NoAddress,
    /// The host is not a valid TLS server name.
    InvalidServerName(String),
    /// The TCP connect failed (or `TCP_NODELAY` could not be set).
    Tcp(io::Error),
    /// The TLS handshake failed.
    Tls(io::Error),
    /// The Mumble handshake failed; [`HandshakeError::Rejected`] carries the server's `Reject`.
    Handshake(HandshakeError),
}

impl ConnectError {
    /// The stage the error belongs to; `None` for an invalid server name, which fails before any stage.
    pub fn stage(&self) -> Option<ConnectStage> {
        match self {
            ConnectError::TimedOut { stage, .. } => Some(*stage),
            ConnectError::Resolve(_) | ConnectError::NoAddress => Some(ConnectStage::Resolve),
            ConnectError::InvalidServerName(_) => None,
            ConnectError::Tcp(_) => Some(ConnectStage::TcpConnect),
            ConnectError::Tls(_) => Some(ConnectStage::TlsHandshake),
            ConnectError::Handshake(_) => Some(ConnectStage::MumbleHandshake),
        }
    }

    /// The pin mismatch, when a pinned config ([`crate::tls::pin_server_certificate`] or
    /// [`crate::tls::pin_or_pkix_server_certificate`]) refused the server in the TLS handshake ([`ConnectError::Tls`]): the certificate it presented and its pin, for a prompt or a record.
    #[cfg(feature = "rustls")]
    pub fn pin_mismatch(&self) -> Option<&crate::tls::CertificatePinMismatch> {
        match self {
            ConnectError::Tls(error) => crate::tls::pin_mismatch(error),
            _ => None,
        }
    }

    /// Whether the error is a timeout (of a stage or of the overall deadline).
    pub fn is_timeout(&self) -> bool {
        matches!(self, ConnectError::TimedOut { .. })
    }
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConnectError::TimedOut { stage, after, overall: false } => {
                write!(f, "{stage} timed out: no answer within {after:?}")
            }
            ConnectError::TimedOut { stage, after, overall: true } => {
                write!(f, "{stage} timed out: the overall deadline passed after {after:?}")
            }
            ConnectError::Resolve(e) => write!(f, "host name resolution failed: {e}"),
            ConnectError::NoAddress => f.write_str("the host name resolved to no address"),
            ConnectError::InvalidServerName(name) => write!(f, "not a valid TLS server name: {name:?}"),
            ConnectError::Tcp(e) => write!(f, "TCP connect failed: {e}"),
            ConnectError::Tls(e) => write!(f, "TLS handshake failed: {e}"),
            ConnectError::Handshake(e) => write!(f, "Mumble handshake failed: {e}"),
        }
    }
}

impl std::error::Error for ConnectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ConnectError::Resolve(e) | ConnectError::Tcp(e) | ConnectError::Tls(e) => Some(e),
            ConnectError::Handshake(e) => Some(e),
            ConnectError::TimedOut { .. } | ConnectError::NoAddress | ConnectError::InvalidServerName(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::Connection;
    use crate::message::{self, MessageError};
    use crate::tcp::{self, MessageType};
    use crate::test_support::client_info;

    #[test]
    fn defaults_match_the_official_client() {
        let timeouts = Timeouts::default();
        assert_eq!(timeouts.connect, Duration::from_secs(30));
        assert_eq!(timeouts.ping_interval, Duration::from_secs(5));
        assert_eq!(timeouts.ping_interval, PING_INTERVAL);
        assert_eq!(timeouts.max_in_flight_pings, 4);
        assert_eq!(timeouts.deadline, None);
    }

    #[test]
    fn with_methods_set_their_field() {
        let deadline = Instant::now();
        let timeouts = Timeouts::default()
            .with_connect(Duration::from_secs(1))
            .with_ping_interval(Duration::from_secs(2))
            .with_max_in_flight_pings(3)
            .with_deadline(deadline);
        assert_eq!(timeouts.connect, Duration::from_secs(1));
        assert_eq!(timeouts.ping_interval, Duration::from_secs(2));
        assert_eq!(timeouts.max_in_flight_pings, 3);
        assert_eq!(timeouts.deadline, Some(deadline));
    }

    #[test]
    fn handshake_bound_is_interval_times_in_flight_plus_one() {
        assert_eq!(Timeouts::default().handshake_bound(), Duration::from_secs(25));
        let two = Timeouts::default().with_ping_interval(Duration::from_secs(2)).with_max_in_flight_pings(1);
        assert_eq!(two.handshake_bound(), Duration::from_secs(4));
        // The check disabled: 4 is used, the handshake stays bounded.
        assert_eq!(Timeouts::default().with_max_in_flight_pings(0).handshake_bound(), Duration::from_secs(25));
        // Saturating, no panic.
        let many = Timeouts::default().with_max_in_flight_pings(u32::MAX);
        assert_eq!(many.handshake_bound(), Duration::from_secs(5) * u32::MAX);
        let huge = Timeouts::default().with_ping_interval(Duration::MAX).with_max_in_flight_pings(u32::MAX);
        assert_eq!(huge.handshake_bound(), Duration::MAX);
    }

    #[test]
    fn zero_durations_are_one_millisecond() {
        let zero = Timeouts::default().with_ping_interval(Duration::ZERO);
        assert_eq!(zero.handshake_bound(), Duration::from_millis(5));
        assert_eq!(window(Duration::ZERO), Duration::from_millis(1));
        assert_eq!(window(Duration::MAX), MAX_WINDOW);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stage_end_is_cut_short_by_the_overall_deadline() {
        let now = Instant::now();
        let own = Timeouts::default().stage_end(Duration::from_secs(30));
        assert_eq!((own.at - now, own.after, own.overall), (Duration::from_secs(30), Duration::from_secs(30), false));

        let early = Timeouts::default().with_deadline(now + Duration::from_secs(10)).stage_end(Duration::from_secs(30));
        assert_eq!(
            (early.at - now, early.after, early.overall),
            (Duration::from_secs(10), Duration::from_secs(10), true)
        );

        let late = Timeouts::default().with_deadline(now + Duration::from_secs(60)).stage_end(Duration::from_secs(30));
        assert!(!late.overall);

        // A huge duration does not overflow the instant.
        let huge = Timeouts::default().stage_end(Duration::MAX);
        assert_eq!(huge.after, MAX_WINDOW);
    }

    #[test]
    fn budget_stage_display() {
        assert_eq!(ConnectStage::Budget.to_string(), "waiting for the connection budget");
        let timed_out =
            ConnectError::TimedOut { stage: ConnectStage::Budget, after: Duration::from_secs(5), overall: true };
        assert_eq!(timed_out.stage(), Some(ConnectStage::Budget));
        assert!(timed_out.is_timeout());
        assert_eq!(
            timed_out.to_string(),
            "waiting for the connection budget timed out: the overall deadline passed after 5s"
        );
    }

    #[test]
    fn stage_names_the_step() {
        let timed_out =
            ConnectError::TimedOut { stage: ConnectStage::TlsHandshake, after: CONNECT_TIMEOUT, overall: false };
        assert_eq!(timed_out.stage(), Some(ConnectStage::TlsHandshake));
        assert!(timed_out.is_timeout());
        assert_eq!(timed_out.to_string(), "TLS handshake timed out: no answer within 30s");
        assert_eq!(ConnectError::NoAddress.stage(), Some(ConnectStage::Resolve));
        assert_eq!(ConnectError::InvalidServerName("a b".into()).stage(), None);
        assert_eq!(ConnectError::Tcp(io::ErrorKind::ConnectionRefused.into()).stage(), Some(ConnectStage::TcpConnect));
        assert!(!ConnectError::Tls(io::ErrorKind::InvalidData.into()).is_timeout());
    }

    /// Runs a handshake with a secret password against a server that answers with `reply` (a raw frame).
    async fn handshake_error_after(reply: Vec<u8>) -> HandshakeError {
        use tokio::io::AsyncWriteExt;

        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            tcp::read_frame(&mut server_io).await.unwrap();
            tcp::read_frame(&mut server_io).await.unwrap();
            server_io.write_all(&reply).await.unwrap();
            server_io
        });
        let credentials = crate::handshake::Credentials {
            username: "alice".into(),
            password: Some("hunter2-secret".into()),
            tokens: vec!["token-secret".into()],
        };
        let error = Connection::from_stream(client_io, &client_info(), &credentials).await.unwrap_err();
        drop(server.await.unwrap());
        error
    }

    #[tokio::test]
    async fn connect_error_display_has_no_secret() {
        let mut reject = Vec::new();
        let reason = mumble_proto::tcp::Reject { reason: Some("wrong password".into()), ..Default::default() };
        message::encode_frame_into(&mut reject, MessageType::Reject, &reason).unwrap();
        let rejected = handshake_error_after(reject).await;
        assert!(matches!(rejected, HandshakeError::Rejected(_)));

        // A `TextMessage` whose text field is truncated: a decode error.
        let mut garbage = Vec::new();
        message::encode_raw_frame_into(&mut garbage, MessageType::TextMessage.into(), &[0x2a, 0x05, 0x68]).unwrap();
        let decode = handshake_error_after(garbage).await;
        assert!(matches!(decode, HandshakeError::Message(MessageError::Decode(_))));

        for error in [ConnectError::Handshake(rejected), ConnectError::Handshake(decode)] {
            let shown = format!("{error} {error:?}");
            assert!(!shown.contains("hunter2-secret"), "{shown}");
            assert!(!shown.contains("token-secret"), "{shown}");
            assert_eq!(error.stage(), Some(ConnectStage::MumbleHandshake));
        }
    }
}
