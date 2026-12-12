//! TCP connect and TLS handshake under the connect window (feature `rustls`).
//!
//! The public functions are thin wrappers over generic cores ([`dial_with`], [`resolve_with`],
//! [`try_addresses`]) that take the TCP connect, the TLS handshake and the attempt as futures, so the time
//! rules are tested with futures that never complete, on Tokio's paused clock.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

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
    connect_host_with(host, port, config, timeouts, |_| std::future::ready(|| {})).await
}

/// Like [`connect_host`], with the caller's connection budget: before each address is tried,
/// `acquire(address)` is awaited; it resolves to that attempt's `on_tcp_connected` hook (see
/// [`connect_address`]), which runs once when the TCP connect completes and is dropped without running when
/// it does not (timeout, cancellation). The reservation the caller makes in `acquire` thus travels into the
/// attempt by ownership, and can be dated at the moment the server has seen the connection.
///
/// The wait for `acquire` is not part of the per-address connect window: it ends only at
/// `timeouts.deadline`, when one is set, with [`ConnectError::TimedOut`] of [`ConnectStage::Budget`] and
/// `overall: true`; without a deadline it waits as long as the budget does. `acquire` is called for an
/// address only when that address is about to be tried: never for a further address after a TLS error or
/// once the overall deadline has passed. The rules of [`connect_host`] for moving to the next address are unchanged.
///
/// Dropping the returned future drops a pending `acquire` future, an unrun hook and the half-built
/// connection, so the caller's reservation must be cancel-safe. `acquire` and the futures it returns need
/// no `Send` bound beyond the hook's: the returned future is `Send` exactly when they are, and a caller on a
/// current-thread runtime may keep `Rc` state in them.
///
/// ```no_run
/// # use std::sync::Arc;
/// # async fn run() -> Result<(), mumble_client::connect::ConnectError> {
/// use mumble_client::connect::{connect_host_with, Timeouts};
/// use mumble_client::tls;
///
/// let (_stream, _address) = connect_host_with(
///     "mumble.example.org",
///     64738,
///     Arc::new(tls::client_config()),
///     &Timeouts::default(),
///     |address| async move {
///         // Wait here for a slot of the connection budget for `address`, then hand the attempt a hook that
///         // dates the slot when the TCP connect completes.
///         let _ = address;
///         || {}
///     },
/// )
/// .await?;
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// As [`connect_host`], and [`ConnectError::TimedOut`] with [`ConnectStage::Budget`] when the overall
/// deadline passes while `acquire` is pending.
pub async fn connect_host_with<Acquire, Reserved, Hook>(
    host: &str,
    port: u16,
    config: Arc<ClientConfig>,
    timeouts: &Timeouts,
    acquire: Acquire,
) -> Result<(TlsStream<TcpStream>, SocketAddr), ConnectError>
where
    Acquire: FnMut(SocketAddr) -> Reserved,
    Reserved: Future<Output = Hook>,
    Hook: FnOnce() + Send,
{
    let server_name =
        ServerName::try_from(host.to_owned()).map_err(|_| ConnectError::InvalidServerName(host.to_owned()))?;
    let addresses = resolve_with(timeouts, tokio::net::lookup_host((host, port))).await?;
    connect_addresses(addresses, timeouts, acquire, |address, hook| {
        connect_address(address, server_name.clone(), Arc::clone(&config), timeouts, hook)
    })
    .await
}

/// The address loop of [`connect_host_with`]: for each address, the caller's `acquire`, then `dial` with the
/// hook it yields.
async fn connect_addresses<S, Acquire, Reserved, Hook, Dial, Dialled>(
    addresses: Vec<SocketAddr>,
    timeouts: &Timeouts,
    mut acquire: Acquire,
    dial: Dial,
) -> Result<(S, SocketAddr), ConnectError>
where
    Acquire: FnMut(SocketAddr) -> Reserved,
    Reserved: Future<Output = Hook>,
    Dial: Fn(SocketAddr, Hook) -> Dialled,
    Dialled: Future<Output = Result<S, ConnectError>>,
{
    let dial = &dial;
    try_addresses(addresses, timeouts, |address| {
        // Called here, synchronously: an `FnMut` closure cannot return a future that borrows `acquire`, and
        // the `Reserved` future it returns is owned by the attempt from now on.
        let reserved = acquire(address);
        async move {
            let hook = wait_for_budget(timeouts, reserved).await?;
            dial(address, hook).await
        }
    })
    .await
}

/// Awaits the caller's reservation, ending at the overall deadline when there is one.
async fn wait_for_budget<Hook>(
    timeouts: &Timeouts,
    reserved: impl Future<Output = Hook>,
) -> Result<Hook, ConnectError> {
    // No stage timeout of its own: the longest window, cut short by the deadline.
    let end = timeouts.stage_end(Duration::MAX);
    tokio::time::timeout_at(end.at, reserved).await.map_err(|_| end.timed_out(ConnectStage::Budget))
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
        assert_send(connect_host("librumble-test.invalid", 64738, Arc::clone(&config), &timeouts));
        assert_send(connect_host_with("librumble-test.invalid", 64738, config, &timeouts, |_| async { || {} }));
    }

    // ---- connect_host_with: the budget hook, on fake attempts -------------------------------------

    /// What a fake budgeted run did, in order.
    type Log = Mutex<Vec<String>>;

    /// Runs the budgeted address loop over fake attempts. `acquire` is the caller's budget; the fake dial
    /// is the one of `run_fakes` with `hook` as the `on_tcp_connected` hook.
    async fn run_budgeted<Reserved, Hook>(
        fakes: &[Fake],
        timeouts: &Timeouts,
        log: &Log,
        acquire: impl FnMut(SocketAddr) -> Reserved,
    ) -> Result<(u8, SocketAddr), ConnectError>
    where
        Reserved: Future<Output = Hook>,
        Hook: FnOnce(),
    {
        let addresses: Vec<SocketAddr> = (1..=fakes.len()).map(|i| address(i as u8)).collect();
        connect_addresses(addresses, timeouts, acquire, |address, hook| {
            log.lock().unwrap().push(format!("dial {}", number(address)));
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
                hook,
                move |fake| async move {
                    match fake {
                        Fake::TlsFails => Err(io::Error::from(io::ErrorKind::InvalidData)),
                        _ => Ok(number(address)),
                    }
                },
            )
        })
        .await
    }

    #[tokio::test]
    async fn budget_is_acquired_before_each_address_in_order() {
        let log = Log::default();
        let result = run_budgeted(&[Fake::Refused, Fake::Refused, Fake::Succeeds], &Timeouts::default(), &log, |a| {
            log.lock().unwrap().push(format!("acquire {}", number(a)));
            std::future::ready(|| {})
        })
        .await;
        assert_eq!(result.unwrap(), (3, address(3)));
        assert_eq!(
            log.into_inner().unwrap(),
            ["acquire 1", "dial 1", "acquire 2", "dial 2", "acquire 3", "dial 3"],
            "each address is acquired once, before its connect starts"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_hook_runs_at_tcp_completion() {
        // The TCP connect takes 7 s; the hook must run at that instant, whether the connect worked or not.
        for outcome in [Ok(()), Err(refused())] {
            let start = Instant::now();
            let ran_at = Mutex::new(Vec::new());
            let succeeds = outcome.is_ok();
            let result = dial_with(
                &Timeouts::default(),
                sleep_then(Duration::from_secs(7), outcome),
                || ran_at.lock().unwrap().push(Instant::now()),
                |()| async { Ok(()) },
            )
            .await;
            assert_eq!(result.is_ok(), succeeds);
            assert_eq!(ran_at.into_inner().unwrap(), [start + Duration::from_secs(7)]);
        }
    }

    /// A hook that records whether it ran and when it was dropped.
    struct HookProbe {
        ran: Arc<AtomicUsize>,
        dropped_at: Arc<Mutex<Option<Instant>>>,
    }

    impl HookProbe {
        fn run(self) {
            self.ran.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Drop for HookProbe {
        fn drop(&mut self) {
            *self.dropped_at.lock().unwrap() = Some(Instant::now());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_hook_is_dropped_unrun_on_a_tcp_timeout() {
        let start = Instant::now();
        let (ran, dropped_at) = (Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(None)));
        let log = Log::default();
        let probe = Mutex::new(Some(HookProbe { ran: Arc::clone(&ran), dropped_at: Arc::clone(&dropped_at) }));
        let result = run_budgeted(&[Fake::Blackholed], &Timeouts::default(), &log, |_| {
            let probe = probe.lock().unwrap().take().unwrap();
            std::future::ready(move || probe.run())
        })
        .await;
        assert!(matches!(result, Err(ConnectError::TimedOut { stage: ConnectStage::TcpConnect, .. })));
        assert_eq!(ran.load(Ordering::SeqCst), 0);
        assert_eq!(*dropped_at.lock().unwrap(), Some(start + THIRTY), "dropped when the window ended");
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_for_budget_ends_at_the_deadline() {
        let start = Instant::now();
        let timeouts = Timeouts::default().with_deadline(start + Duration::from_secs(5));
        let log = Log::default();
        let result = run_budgeted(&[Fake::Succeeds], &timeouts, &log, |_| async {
            pending::<()>().await;
            || {}
        })
        .await;
        assert!(matches!(
            result,
            Err(ConnectError::TimedOut { stage: ConnectStage::Budget, overall: true, after })
                if after == Duration::from_secs(5)
        ));
        assert_eq!(start.elapsed(), Duration::from_secs(5));
        assert!(log.into_inner().unwrap().is_empty(), "nothing was dialled");
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_for_budget_is_not_in_the_connect_window() {
        let start = Instant::now();
        let log = Log::default();
        let result = run_budgeted(&[Fake::Blackholed], &Timeouts::default(), &log, |_| async {
            tokio::time::sleep(Duration::from_secs(40)).await;
            || {}
        })
        .await;
        assert!(matches!(
            result,
            Err(ConnectError::TimedOut { stage: ConnectStage::TcpConnect, after: THIRTY, overall: false })
        ));
        assert_eq!(start.elapsed(), Duration::from_secs(70), "40 s of waiting, then the full 30 s window");
    }

    #[tokio::test(start_paused = true)]
    async fn no_address_is_acquired_after_the_deadline() {
        // The first connect fails at the very instant of the deadline: a second address must not be acquired.
        let start = Instant::now();
        let timeouts = Timeouts::default().with_deadline(start + Duration::from_secs(10));
        let acquired = AtomicUsize::new(0);
        let addresses = vec![address(1), address(2)];
        let result = connect_addresses(
            addresses,
            &timeouts,
            |_| {
                acquired.fetch_add(1, Ordering::SeqCst);
                std::future::ready(|| {})
            },
            |_, hook| {
                dial_with(&timeouts, sleep_then(Duration::from_secs(10), Err::<(), _>(refused())), hook, |()| async {
                    Ok(())
                })
            },
        )
        .await;
        assert!(matches!(result, Err(ConnectError::Tcp(_))));
        assert_eq!(acquired.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_tls_error_stops_before_the_next_acquire() {
        let log = Log::default();
        let result = run_budgeted(&[Fake::TlsFails, Fake::Succeeds], &Timeouts::default(), &log, |a| {
            log.lock().unwrap().push(format!("acquire {}", number(a)));
            std::future::ready(|| {})
        })
        .await;
        assert!(matches!(result, Err(ConnectError::Tls(_))));
        assert_eq!(log.into_inner().unwrap(), ["acquire 1", "dial 1"]);
    }

    /// A TLS server that accepts one connection and keeps it open until the task result is dropped.
    async fn accept_one_tls(listener: TcpListener) -> tokio_rustls::server::TlsStream<TcpStream> {
        let (stream, _) = listener.accept().await.unwrap();
        TlsAcceptor::from(Arc::new(test_server_config())).accept(stream).await.unwrap()
    }

    #[tokio::test]
    async fn connect_host_with_reaches_a_tls_server() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(accept_one_tls(listener));
        let (acquired, hooked) = (Arc::new(Mutex::new(Vec::new())), Arc::new(AtomicUsize::new(0)));
        let (acquired_in, hooked_in) = (Arc::clone(&acquired), Arc::clone(&hooked));
        let (stream, reached) =
            connect_host_with("127.0.0.1", port, Arc::new(tls::client_config()), &Timeouts::default(), move |a| {
                acquired_in.lock().unwrap().push(a);
                let hooked = Arc::clone(&hooked_in);
                async move {
                    move || {
                        hooked.fetch_add(1, Ordering::SeqCst);
                    }
                }
            })
            .await
            .unwrap();
        assert_eq!(reached, SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        assert_eq!(*acquired.lock().unwrap(), [reached]);
        assert_eq!(hooked.load(Ordering::SeqCst), 1);
        drop(stream);
        drop(server.await.unwrap());
    }

    #[tokio::test]
    async fn a_local_acquire_compiles() {
        use std::cell::Cell;
        use std::rc::Rc;

        // State that is not `Send`: no bound of `connect_host_with` asks for it.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(accept_one_tls(listener));
        let acquired = Rc::new(Cell::new(0));
        let acquired_in = Rc::clone(&acquired);
        connect_host_with("127.0.0.1", port, Arc::new(tls::client_config()), &Timeouts::default(), move |_| {
            acquired_in.set(acquired_in.get() + 1);
            std::future::ready(|| {})
        })
        .await
        .unwrap();
        assert_eq!(acquired.get(), 1);
        drop(server.await.unwrap());
    }
}
