//! TCP connect and TLS handshake under the connect window (feature `rustls`).
//!
//! The public functions are thin wrappers over generic cores ([`dial_with`], [`resolve_with`],
//! [`try_addresses`]) that take the TCP connect, the TLS handshake and the attempt as futures, so the time
//! rules are tested with futures that never complete, on Tokio's paused clock.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::client::TlsStream;

use super::{ConnectError, ConnectStage, Timeouts};
use crate::tls;

/// Connects to one address: TCP connect, `TCP_NODELAY`, TLS handshake, all under one `timeouts.connect`
/// window (the official client's connect timer covers TCP and TLS together), and under `timeouts.deadline`
/// when it is set.
///
/// `on_tcp_connected` runs once when the TCP connect completes, whether it succeeded or failed, and not at
/// all when the timeout fires first. It is the earliest moment at which the client knows that the server
/// has seen a connection: Murmur counts a connection for its autoban when it accepts it, before the TLS
/// handshake, so a caller that budgets its attempts dates one here (Murmur's own count follows a moment
/// later, so a budget needs a small margin).
///
/// Opens exactly one connection and never retries. Needs a Tokio runtime with the time and I/O drivers. The
/// returned future is `Send`; it is not resumable: dropping it drops the half-built connection.
///
/// # Errors
///
/// [`ConnectError::TimedOut`] with [`ConnectStage::TcpConnect`] or [`ConnectStage::TlsHandshake`],
/// [`ConnectError::Tcp`] (the connect failed or `TCP_NODELAY` could not be set) or [`ConnectError::Tls`].
pub async fn connect_address<F: FnOnce() + Send>(
    address: SocketAddr,
    server_name: ServerName<'static>,
    config: Arc<ClientConfig>,
    timeouts: &Timeouts,
    on_tcp_connected: F,
) -> Result<TlsStream<TcpStream>, ConnectError> {
    let tcp = async move {
        let stream = TcpStream::connect(address).await?;
        stream.set_nodelay(true)?;
        Ok(stream)
    };
    dial_with(timeouts, tcp, on_tcp_connected, |stream| tls::connect_with_config(stream, server_name, config)).await
}

/// Resolves `host` (bounded by `timeouts.connect`) and calls [`connect_address`] for each address in the
/// resolver's order until one succeeds. Returns the stream and the address it reached (the address voice over
/// UDP goes to).
///
/// Moves to the next address after a TCP error (refused, unreachable, reset) or a timeout, so that a
/// dual-stack host whose first address has no route still connects; not after a TLS error, which another
/// address of the same host will not fix. When the overall deadline of `timeouts` has passed, no further
/// address is tried. The TLS server name is `host` (an IP literal becomes an IP address name).
///
/// # Connection budget
///
/// Every address whose TCP connect completes is one connection the server counts, whether the TLS
/// handshake then fails or not: Murmur bans an address that opens more than 10 connections within 120 s (its
/// defaults). This function opens up to one connection per resolved address and never retries; a caller that
/// reconnects, or runs many clients against one server, budgets its attempts itself and uses
/// [`connect_address`] for each one.
///
/// A resolution that times out keeps one of Tokio's blocking threads busy until the system resolver returns;
/// the call returns at the deadline regardless. Not resumable, like [`connect_address`].
///
/// # Errors
///
/// [`ConnectError::InvalidServerName`] before anything is sent; [`ConnectError::Resolve`],
/// [`ConnectError::NoAddress`] or a timeout of [`ConnectStage::Resolve`]; otherwise the error of the last
/// address tried.
pub async fn connect_host(
    host: &str,
    port: u16,
    config: Arc<ClientConfig>,
    timeouts: &Timeouts,
) -> Result<(TlsStream<TcpStream>, SocketAddr), ConnectError> {
    let server_name =
        ServerName::try_from(host.to_owned()).map_err(|_| ConnectError::InvalidServerName(host.to_owned()))?;
    let addresses = resolve_with(timeouts, tokio::net::lookup_host((host, port))).await?;
    try_addresses(addresses, timeouts, |address| {
        connect_address(address, server_name.clone(), Arc::clone(&config), timeouts, || {})
    })
    .await
}

/// The core of [`connect_address`]: `tcp_connect`, the hook, then `tls_handshake`, under one window.
async fn dial_with<T, S, Tcp, Tls, TlsFuture, Hook>(
    timeouts: &Timeouts,
    tcp_connect: Tcp,
    on_tcp_connected: Hook,
    tls_handshake: Tls,
) -> Result<S, ConnectError>
where
    Tcp: Future<Output = io::Result<T>>,
    Hook: FnOnce(),
    Tls: FnOnce(T) -> TlsFuture,
    TlsFuture: Future<Output = io::Result<S>>,
{
    let end = timeouts.stage_end(timeouts.connect);
    let tcp = match tokio::time::timeout_at(end.at, tcp_connect).await {
        Ok(result) => {
            on_tcp_connected();
            result.map_err(ConnectError::Tcp)?
        }
        Err(_) => return Err(end.timed_out(ConnectStage::TcpConnect)),
    };
    match tokio::time::timeout_at(end.at, tls_handshake(tcp)).await {
        Ok(result) => result.map_err(ConnectError::Tls),
        Err(_) => Err(end.timed_out(ConnectStage::TlsHandshake)),
    }
}

/// The resolution of [`connect_host`] under its window.
async fn resolve_with<I, Lookup>(timeouts: &Timeouts, lookup: Lookup) -> Result<Vec<SocketAddr>, ConnectError>
where
    Lookup: Future<Output = io::Result<I>>,
    I: Iterator<Item = SocketAddr>,
{
    let end = timeouts.stage_end(timeouts.connect);
    match tokio::time::timeout_at(end.at, lookup).await {
        Ok(Ok(addresses)) => Ok(addresses.collect()),
        Ok(Err(e)) => Err(ConnectError::Resolve(e)),
        Err(_) => Err(end.timed_out(ConnectStage::Resolve)),
    }
}

/// Whether [`connect_host`] tries the next address after `error`.
fn tries_next_address(error: &ConnectError) -> bool {
    match error {
        ConnectError::Tcp(_) => true,
        ConnectError::TimedOut { overall, .. } => !overall,
        _ => false,
    }
}

/// The address loop of [`connect_host`]: `attempt` for each address until one succeeds.
async fn try_addresses<S, Attempt, AttemptFuture>(
    addresses: Vec<SocketAddr>,
    timeouts: &Timeouts,
    mut attempt: Attempt,
) -> Result<(S, SocketAddr), ConnectError>
where
    Attempt: FnMut(SocketAddr) -> AttemptFuture,
    AttemptFuture: Future<Output = Result<S, ConnectError>>,
{
    let mut last = None;
    for address in addresses {
        if last.is_some() && timeouts.deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            break;
        }
        match attempt(address).await {
            Ok(stream) => return Ok((stream, address)),
            Err(e) if tries_next_address(&e) => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or(ConnectError::NoAddress))
}

#[cfg(test)]
mod tests {
    use std::future::pending;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::connection::{Connection, ConnectionOptions};
    use crate::tcp::{self, MessageType};
    use crate::test_support::{client_info, credentials, test_server_config};

    const THIRTY: Duration = Duration::from_secs(30);

    fn address(last: u8) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, last), 64738))
    }

    /// The last octet of a test address, which numbers it from 1.
    fn number(address: SocketAddr) -> u8 {
        match address {
            SocketAddr::V4(v4) => v4.ip().octets()[3],
            SocketAddr::V6(_) => unreachable!("the test addresses are IPv4"),
        }
    }

    fn refused() -> io::Error {
        io::ErrorKind::ConnectionRefused.into()
    }

    async fn sleep_then<T>(after: Duration, value: T) -> T {
        tokio::time::sleep(after).await;
        value
    }

    #[tokio::test(start_paused = true)]
    async fn dial_times_out_in_tcp_connect() {
        let start = Instant::now();
        let hook = AtomicUsize::new(0);
        let result = dial_with(
            &Timeouts::default(),
            pending::<io::Result<()>>(),
            || {
                hook.fetch_add(1, Ordering::SeqCst);
            },
            |()| async { Ok(()) },
        )
        .await;
        assert!(matches!(
            result,
            Err(ConnectError::TimedOut { stage: ConnectStage::TcpConnect, after: THIRTY, overall: false })
        ));
        assert_eq!(start.elapsed(), THIRTY);
        assert_eq!(hook.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn dial_times_out_in_tls_with_one_window() {
        let start = Instant::now();
        let hook = AtomicUsize::new(0);
        let result = dial_with(
            &Timeouts::default(),
            sleep_then(Duration::from_secs(20), Ok(())),
            || {
                hook.fetch_add(1, Ordering::SeqCst);
            },
            |()| pending::<io::Result<()>>(),
        )
        .await;
        assert!(matches!(
            result,
            Err(ConnectError::TimedOut { stage: ConnectStage::TlsHandshake, after: THIRTY, overall: false })
        ));
        assert_eq!(start.elapsed(), THIRTY, "one window for TCP and TLS, not two");
        assert_eq!(hook.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn dial_calls_the_hook_on_tcp_failure() {
        let hook = AtomicUsize::new(0);
        let tls_ran = AtomicUsize::new(0);
        let result = dial_with(
            &Timeouts::default(),
            async { Err::<(), _>(refused()) },
            || {
                hook.fetch_add(1, Ordering::SeqCst);
            },
            |()| {
                tls_ran.fetch_add(1, Ordering::SeqCst);
                async { Ok(()) }
            },
        )
        .await;
        assert!(matches!(result, Err(ConnectError::Tcp(e)) if e.kind() == io::ErrorKind::ConnectionRefused));
        assert_eq!(hook.load(Ordering::SeqCst), 1);
        assert_eq!(tls_ran.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn zero_connect_window_is_one_millisecond() {
        let start = Instant::now();
        let timeouts = Timeouts::default().with_connect(Duration::ZERO);
        let result = dial_with(&timeouts, pending::<io::Result<()>>(), || {}, |()| async { Ok(()) }).await;
        assert!(matches!(result, Err(ConnectError::TimedOut { stage: ConnectStage::TcpConnect, .. })));
        assert_eq!(start.elapsed(), Duration::from_millis(1));
        // A step that is ready on its first poll still completes.
        let ready = dial_with(&timeouts, async { Ok(()) }, || {}, |()| async { Ok(7) }).await;
        assert_eq!(ready.unwrap(), 7);
    }

    /// The outcome of one fake attempt.
    #[derive(Clone, Copy, Debug)]
    enum Fake {
        Refused,
        Blackholed,
        TlsFails,
        Succeeds,
    }

    /// Runs the address loop over fake attempts, one per address, recording which addresses were tried.
    async fn run_fakes(
        fakes: &[Fake],
        timeouts: &Timeouts,
    ) -> (Result<(u8, SocketAddr), ConnectError>, Vec<SocketAddr>) {
        let tried = Mutex::new(Vec::new());
        let addresses: Vec<SocketAddr> = (1..=fakes.len()).map(|i| address(i as u8)).collect();
        let result = try_addresses(addresses, timeouts, |address| {
            tried.lock().unwrap().push(address);
            let fake = fakes[usize::from(number(address)) - 1];
            dial_with(
                timeouts,
                async move {
                    match fake {
                        Fake::Refused => Err(refused()),
                        Fake::Blackholed => pending().await,
                        Fake::TlsFails | Fake::Succeeds => Ok(fake),
                    }
                },
                || {},
                move |fake| async move {
                    match fake {
                        Fake::TlsFails => Err(io::Error::from(io::ErrorKind::InvalidData)),
                        _ => Ok(number(address)),
                    }
                },
            )
        })
        .await;
        (result, tried.into_inner().unwrap())
    }

    #[tokio::test(start_paused = true)]
    async fn addresses_advance_after_tcp_error_and_timeout() {
        let start = Instant::now();
        let (result, tried) = run_fakes(&[Fake::Refused, Fake::Blackholed, Fake::Succeeds], &Timeouts::default()).await;
        let (reached, at) = result.unwrap();
        assert_eq!((reached, at), (3, address(3)));
        assert_eq!(tried, vec![address(1), address(2), address(3)]);
        assert_eq!(start.elapsed(), THIRTY, "the blackholed address took one window");
    }

    #[tokio::test]
    async fn addresses_stop_after_a_tls_error() {
        let (result, tried) = run_fakes(&[Fake::TlsFails, Fake::Succeeds], &Timeouts::default()).await;
        assert!(matches!(result, Err(ConnectError::Tls(_))));
        assert_eq!(tried, vec![address(1)]);
    }

    #[tokio::test]
    async fn the_last_error_is_returned_when_every_address_fails() {
        let (result, tried) = run_fakes(&[Fake::Refused, Fake::Refused], &Timeouts::default()).await;
        assert!(matches!(result, Err(ConnectError::Tcp(_))));
        assert_eq!(tried.len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn addresses_stop_at_the_overall_deadline() {
        let start = Instant::now();
        let timeouts = Timeouts::default().with_deadline(start + Duration::from_secs(45));
        let (result, tried) = run_fakes(&[Fake::Blackholed, Fake::Blackholed, Fake::Blackholed], &timeouts).await;
        assert!(matches!(
            result,
            Err(ConnectError::TimedOut { stage: ConnectStage::TcpConnect, overall: true, after })
                if after == Duration::from_secs(15)
        ));
        assert_eq!(start.elapsed(), Duration::from_secs(45));
        assert_eq!(tried, vec![address(1), address(2)], "the third address is never tried");
    }

    #[tokio::test(start_paused = true)]
    async fn no_address_and_resolve_timeout() {
        let (result, tried) = run_fakes(&[], &Timeouts::default()).await;
        assert!(matches!(result, Err(ConnectError::NoAddress)));
        assert!(tried.is_empty());

        let start = Instant::now();
        let stalled = resolve_with(&Timeouts::default(), pending::<io::Result<std::vec::IntoIter<SocketAddr>>>()).await;
        assert!(matches!(
            stalled,
            Err(ConnectError::TimedOut { stage: ConnectStage::Resolve, after: THIRTY, overall: false })
        ));
        assert_eq!(start.elapsed(), THIRTY);

        let failed = resolve_with(&Timeouts::default(), async {
            Err::<std::vec::IntoIter<SocketAddr>, _>(io::Error::other("no such host"))
        })
        .await;
        assert!(matches!(failed, Err(ConnectError::Resolve(_))));
    }

    #[tokio::test]
    async fn an_invalid_server_name_fails_before_any_connection() {
        let result = connect_host("not a host name", 64738, Arc::new(tls::client_config()), &Timeouts::default()).await;
        assert!(matches!(result, Err(ConnectError::InvalidServerName(name)) if name == "not a host name"));
    }

    /// The real-socket window of the loopback tests (short, like rumble's own test).
    const SHORT: Duration = Duration::from_millis(300);

    #[tokio::test]
    async fn connect_address_against_a_silent_tls_peer() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Accepts and says nothing.
            let (stream, _) = listener.accept().await.unwrap();
            pending::<()>().await;
            drop(stream);
        });
        let hook = AtomicUsize::new(0);
        let start = std::time::Instant::now();
        let result = connect_address(
            address,
            ServerName::try_from("librumble-test.invalid").unwrap(),
            Arc::new(tls::client_config()),
            &Timeouts::default().with_connect(SHORT),
            || {
                hook.fetch_add(1, Ordering::SeqCst);
            },
        )
        .await;
        let elapsed = start.elapsed();
        assert!(matches!(
            result,
            Err(ConnectError::TimedOut { stage: ConnectStage::TlsHandshake, after: SHORT, overall: false })
        ));
        assert!(elapsed >= SHORT && elapsed < SHORT + Duration::from_secs(5), "{elapsed:?}");
        assert_eq!(hook.load(Ordering::SeqCst), 1);
        server.abort();
    }

    #[tokio::test]
    async fn connect_host_reaches_a_tls_server() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = TlsAcceptor::from(Arc::new(test_server_config())).accept(stream).await.unwrap();
            tcp::read_frame(&mut tls).await.unwrap();
            tcp::read_frame(&mut tls).await.unwrap();
            let sync = mumble_proto::tcp::ServerSync { session: Some(42), ..Default::default() };
            crate::message::write_message(&mut tls, MessageType::ServerSync, &sync).await.unwrap();
            tls
        });
        let timeouts = Timeouts::default();
        let (stream, reached) =
            connect_host("127.0.0.1", port, Arc::new(tls::client_config()), &timeouts).await.unwrap();
        assert_eq!(reached, SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        assert!(stream.get_ref().0.nodelay().unwrap());

        let (_connection, outcome) =
            Connection::establish(stream, &client_info(), &credentials(), ConnectionOptions::default(), &timeouts)
                .await
                .unwrap();
        assert_eq!(outcome.session, 42);
        drop(server.await.unwrap());
    }

    #[test]
    fn connect_futures_are_send() {
        fn assert_send<T: Send>(_: T) {}
        let timeouts = Timeouts::default();
        let config = Arc::new(tls::client_config());
        let name = ServerName::try_from("librumble-test.invalid").unwrap();
        assert_send(connect_address(address(1), name, Arc::clone(&config), &timeouts, || {}));
        assert_send(connect_host("librumble-test.invalid", 64738, config, &timeouts));
    }
}
