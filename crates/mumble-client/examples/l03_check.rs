//! Real-server check of the WP-L03 time rules against a Murmur 1.5 server (`porting/WP-L03.md`, task T8).
//!
//! Steps, chosen with the first argument:
//!
//! - `live` (default): `connect_host`, `Connection::establish` and a `KeepAlive` loop for 30 s. Passes when every
//!   tick is `Tick::Ping` and the count is back to 0 after each pong.
//! - `dead`: the same loop until `Tick::Dead`, printing the time of every pong and tick. Pause the server
//!   (`docker pause`) while it runs; the report gives the time from the last pong to `Dead` (expected: about
//!   25 s, minus one round trip) and from the last tick that saw a pong to `Dead` (20-25 s after the pause).
//! - `order`: on a raw TLS stream, `Version`, `Authenticate` and a `Ping` at once; passes when the answer to the
//!   ping arrives after `ServerSync` and `ServerConfig`, never before.
//! - `preauth`: `Version` and a `Ping` without `Authenticate`; passes when no answer arrives within 10 s.
//!
//! Not a `#[test]`: it needs a running server. Connection details come from environment variables:
//!   `MUMBLE_TEST_HOST`   (required)
//!   `MUMBLE_TEST_PORT`   (default `64738`)
//!
//! Run with: `MUMBLE_TEST_HOST=127.0.0.1 cargo run -p mumble-client --example l03_check -- live`
//!
//! The process exits with a failure status if the step fails.

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use mumble_client::connect::{connect_host, Timeouts};
use mumble_client::connection::{Connection, ConnectionOptions, Event};
use mumble_client::handshake::{pack_version_v2, ClientInfo, Credentials, PROTOCOL_VERSION};
use mumble_client::message::{self, read_message, Message};
use mumble_client::ping::{build_ping_message, KeepAlive, PingStats, Tick};
use mumble_client::tcp::MessageType;
use mumble_client::tls;
use tokio::time::Instant;

type Res<T> = Result<T, Box<dyn Error>>;

/// How long the `live` step runs.
const LIVE: Duration = Duration::from_secs(30);

/// How long the `preauth` step waits for an answer.
const PREAUTH_WAIT: Duration = Duration::from_secs(10);

fn target() -> Res<(String, u16)> {
    let host = std::env::var("MUMBLE_TEST_HOST").map_err(|_| "MUMBLE_TEST_HOST is not set")?;
    let port = std::env::var("MUMBLE_TEST_PORT").ok().map(|p| p.parse()).transpose()?.unwrap_or(64738);
    Ok((host, port))
}

fn client_info() -> ClientInfo {
    ClientInfo {
        release: "librumble-l03-check".to_string(),
        os: std::env::consts::OS.to_string(),
        os_version: std::env::consts::ARCH.to_string(),
        ..Default::default()
    }
}

fn version_message() -> mumble_proto::tcp::Version {
    let (major, minor, patch) = PROTOCOL_VERSION;
    mumble_proto::tcp::Version {
        version_v2: Some(pack_version_v2(major, minor, patch)),
        release: Some("librumble-l03-check".to_string()),
        ..Default::default()
    }
}

/// The `live` and `dead` steps: a connection with a keep-alive loop.
async fn keepalive_loop(until_dead: bool) -> Res<bool> {
    let (host, port) = target()?;
    let timeouts = Timeouts::default();
    let (stream, reached) = connect_host(&host, port, Arc::new(tls::client_config()), &timeouts).await?;
    println!("connected to {reached}");
    let credentials = Credentials { username: "l03-check".to_string(), password: None, tokens: vec![] };
    let (mut connection, outcome) =
        Connection::establish(stream, &client_info(), &credentials, ConnectionOptions::default(), &timeouts).await?;
    println!("session {}", outcome.session);

    let start = Instant::now();
    let mut keepalive = KeepAlive::new(&timeouts);
    let mut timestamp = 0u64;
    let mut last_pong: Option<Instant> = None;
    let mut ok = true;
    let end = start + LIVE;
    loop {
        tokio::select! {
            biased;
            event = connection.next_event() => match event? {
                Event::Message(message) => {
                    if matches!(*message, Message::Ping(_)) {
                        keepalive.observe(&message);
                        last_pong = Some(Instant::now());
                        println!("{:>7.3} s pong, in flight {}", start.elapsed().as_secs_f64(), keepalive.in_flight());
                        ok &= keepalive.in_flight() == 0;
                    }
                }
                Event::Closed => {
                    println!("the server closed the connection");
                    return Ok(false);
                }
            },
            tick = keepalive.tick() => match tick {
                Tick::Ping => {
                    timestamp += 1;
                    connection.send_ping(timestamp, &PingStats::default()).await?;
                    println!("{:>7.3} s tick: ping {timestamp}, in flight {}", start.elapsed().as_secs_f64(), keepalive.in_flight());
                }
                Tick::Dead { unanswered } => {
                    let since_pong = last_pong.map(|at| at.elapsed());
                    println!(
                        "{:>7.3} s tick: dead, {unanswered} unanswered; {since_pong:?} after the last pong",
                        start.elapsed().as_secs_f64()
                    );
                    return Ok(until_dead);
                }
            },
            () = tokio::time::sleep_until(end), if !until_dead => break,
        }
    }
    println!("{} pings sent in {LIVE:?}", timestamp);
    Ok(ok && timestamp > 0)
}

/// The `order` and `preauth` steps: raw frames over a TLS stream.
async fn raw_order(authenticate: bool) -> Res<bool> {
    let (host, port) = target()?;
    let (mut stream, _) = connect_host(&host, port, Arc::new(tls::client_config()), &Timeouts::default()).await?;
    message::write_message(&mut stream, MessageType::Version, &version_message()).await?;
    if authenticate {
        let auth = mumble_proto::tcp::Authenticate {
            username: Some("l03-order".to_string()),
            opus: Some(true),
            ..Default::default()
        };
        message::write_message(&mut stream, MessageType::Authenticate, &auth).await?;
    }
    message::write_message(&mut stream, MessageType::Ping, &build_ping_message(1, &PingStats::default())).await?;

    let wait = if authenticate { Duration::from_secs(25) } else { PREAUTH_WAIT };
    let deadline = Instant::now() + wait;
    let mut seen = Vec::new();
    loop {
        let message = match tokio::time::timeout_at(deadline, read_message(&mut stream)).await {
            Err(_) => break,
            Ok(Err(e)) => {
                println!("read ended: {e}");
                break;
            }
            Ok(Ok(message)) => message,
        };
        let name = format!("{message:?}").split('(').next().unwrap_or_default().to_string();
        println!("received {name}");
        let pong = matches!(message, Message::Ping(_));
        seen.push(name);
        if pong {
            break;
        }
    }
    let position = |name: &str| seen.iter().position(|seen| seen == name);
    let pong = position("Ping");
    if !authenticate {
        println!("answer to a ping before Authenticate: {}", if pong.is_some() { "yes" } else { "none" });
        return Ok(pong.is_none());
    }
    let (sync, config) = (position("ServerSync"), position("ServerConfig"));
    println!("positions: ServerSync {sync:?}, ServerConfig {config:?}, pong {pong:?}");
    Ok(matches!((sync, config, pong), (Some(s), Some(c), Some(p)) if s < p && c < p))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Res<()> {
    let step = std::env::args().nth(1).unwrap_or_else(|| "live".to_string());
    let passed = match step.as_str() {
        "live" => keepalive_loop(false).await?,
        "dead" => keepalive_loop(true).await?,
        "order" => raw_order(true).await?,
        "preauth" => raw_order(false).await?,
        other => return Err(format!("unknown step {other:?}: live, dead, order or preauth").into()),
    };
    println!("[{}] {step}", if passed { "PASS" } else { "FAIL" });
    if passed {
        Ok(())
    } else {
        std::process::exit(1)
    }
}
